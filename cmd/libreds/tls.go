package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/dpnac/libreds/internal/config"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/pubcert"
	"github.com/dpnac/libreds/internal/selftls"
)

// publicCertDir is where the public endpoints' certificates are kept,
// under data_dir.
func publicCertDir(cfg config.Config) string { return filepath.Join(cfg.DataDir, "tls", "public") }

// consoleTLS returns the listener TLS configuration, or nil for plain HTTP
// (local listener, or behind a TLS reverse proxy). The console presents
// its own certificate (automatic or configured), except to the clients
// asking for a public endpoint's name: they get its certificate (Let's
// Encrypt). It also returns the internal CA fingerprint (automatic TLS).
func consoleTLS(ctx context.Context, cfg config.Config, log *slog.Logger) (*tls.Config, string, error) {
	var own func(*tls.ClientHelloInfo) *tls.Certificate
	fingerprint := ""
	switch {
	case cfg.HTTP.TLS.Auto:
		get, fp, err := autoTLS(ctx, cfg, log)
		if err != nil {
			return nil, "", err
		}
		own, fingerprint = get, fp
	case cfg.HTTP.TLS.CertFile != "":
		pair, err := tls.LoadX509KeyPair(cfg.HTTP.TLS.CertFile, cfg.HTTP.TLS.KeyFile)
		if err != nil {
			return nil, "", fmt.Errorf("http.tls: %w", err)
		}
		own = func(*tls.ClientHelloInfo) *tls.Certificate { return &pair }
	default:
		return nil, "", nil
	}
	sel := pubcert.NewSelector(publicCertDir(cfg))
	reload := func() {
		names, err := sel.Reload()
		if err != nil {
			log.Warn("public certificates", "err", err)
		}
		if names != nil {
			log.Info("public certificates loaded", "hostnames", names)
		}
	}
	reload()
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				reload()
			}
		}
	}()
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := sel.Pick(hello); c != nil {
				return c, nil
			}
			return own(hello), nil
		},
	}, fingerprint, nil
}

// autoTLS issues the console certificate from the internal CA and keeps
// it fresh: the leaf is checked daily and reloaded when re-issued.
// When the primary issued a certificate for this console (selftls.IssuedCert,
// installed by the companion of a replica), browsers get it: it chains to
// the CA the computers trust. The clients pinning this console's own CA
// (dcproto.PinnedALPN) keep getting its own certificate.
// It returns the certificate picker and the CA fingerprint.
func autoTLS(ctx context.Context, cfg config.Config, log *slog.Logger) (func(*tls.ClientHelloInfo) *tls.Certificate, string, error) {
	host := ""
	if u, err := url.Parse(cfg.HTTP.PublicURL); err == nil {
		host = u.Host
	}
	dir := filepath.Join(cfg.DataDir, "tls")
	var cert atomic.Pointer[tls.Certificate]
	load := func() (selftls.Files, error) {
		f, err := selftls.Ensure(dir, selftls.LocalNames(ctx, host), time.Now())
		if err != nil {
			return f, fmt.Errorf("automatic TLS: %w", err)
		}
		pair, err := tls.LoadX509KeyPair(f.CertFile, f.KeyFile)
		if err != nil {
			return f, fmt.Errorf("automatic TLS: load certificate: %w", err)
		}
		cert.Store(&pair)
		return f, nil
	}
	f, err := load()
	if err != nil {
		return nil, "", err
	}
	var issued atomic.Pointer[tls.Certificate]
	var issuedNotAfter time.Time
	loadIssued := func() {
		c, err := selftls.LoadIssued(dir, time.Now())
		if err != nil {
			if issued.Swap(nil) != nil {
				log.Warn("console certificate issued by the primary no longer used", "err", err)
			}
			return
		}
		if !c.Leaf.NotAfter.Equal(issuedNotAfter) {
			log.Info("console certificate issued by the primary's internal CA loaded",
				"names", append(slices.Clone(c.Leaf.DNSNames), ipStrings(c.Leaf.IPAddresses)...), "not_after", c.Leaf.NotAfter)
			issuedNotAfter = c.Leaf.NotAfter
		}
		issued.Store(c)
	}
	loadIssued()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				loadIssued()
			}
		}
	}()
	log.Info("automatic TLS: console certificate issued by the internal CA",
		"ca_file", f.CACert, "ca_sha256", f.Fingerprint)
	go func() {
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := load(); err != nil {
					log.Error("automatic TLS renewal failed", "err", err)
				}
			}
		}
	}()
	pick := func(hello *tls.ClientHelloInfo) *tls.Certificate {
		if c := issued.Load(); c != nil && hello != nil && !slices.Contains(hello.SupportedProtos, dcproto.PinnedALPN) &&
			hello.SupportsCertificate(c) == nil {
			return c
		}
		return cert.Load()
	}
	return pick, f.Fingerprint, nil
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

// certPort is the port of the smart card sign-in listener, 0 without one.
func certPort(cfg config.Config, tlsCfg *tls.Config) int {
	if tlsCfg == nil {
		return 0
	}
	return cfg.CertificatePort()
}

// certificateTLS is the console's TLS configuration asking the browsers
// for a client certificate (smart card sign-in). The certificate is not
// verified here (the handler does it against the cards); the handshake
// proves the key. loginCA gives the smart card CA, named to the browsers
// so that they offer the right certificate; nil (a replica): no name, the
// browsers offer them all.
func certificateTLS(ctx context.Context, base *tls.Config, loginCA func(context.Context) (*x509.Certificate, error), log *slog.Logger) *tls.Config {
	var pool atomic.Pointer[x509.CertPool]
	var loaded atomic.Int64
	load := func() *x509.CertPool {
		if loginCA == nil {
			return nil
		}
		if p := pool.Load(); p != nil && time.Since(time.Unix(0, loaded.Load())) < time.Minute {
			return p
		}
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		p := x509.NewCertPool()
		ca, err := loginCA(lctx)
		switch {
		case err != nil:
			log.Warn("smart card CA not loaded for the sign-in listener", "err", err)
			if old := pool.Load(); old != nil {
				return old
			}
		case ca != nil:
			p.AddCert(ca)
		}
		pool.Store(p)
		loaded.Store(time.Now().UnixNano())
		return p
	}
	cfg := base.Clone()
	cfg.ClientAuth = tls.RequestClientCert
	cfg.NextProtos = []string{"h2", "http/1.1"}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: cfg.NextProtos,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			c := cfg.Clone()
			c.ClientCAs = load()
			return c, nil
		},
	}
}
