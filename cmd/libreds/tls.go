package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/dpnac/libreds/internal/config"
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
	var own func() *tls.Certificate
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
		own = func() *tls.Certificate { return &pair }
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
			return own(), nil
		},
	}, fingerprint, nil
}

// autoTLS issues the console certificate from the internal CA and keeps
// it fresh: the leaf is checked daily and reloaded when re-issued.
// It returns the current certificate and the CA fingerprint.
func autoTLS(ctx context.Context, cfg config.Config, log *slog.Logger) (func() *tls.Certificate, string, error) {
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
	return cert.Load, f.Fingerprint, nil
}
