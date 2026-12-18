package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/config"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/pubcert"
	"github.com/dpnac/libreds/internal/selftls"
)

func TestConsoleTLSPicksPublicCertificate(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.HTTP.TLS.Auto = true
	cfg.HTTP.PublicURL = "https://portail.entreprise.fr"

	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "public"},
		DNSNames: []string{"portail.entreprise.fr"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	if _, err := pubcert.Write(publicCertDir(cfg), []dcproto.ConsoleCert{{
		Hostname: "portail.entreprise.fr",
		CertPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})),
	}}, -1, -1); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tlsCfg, fp, err := consoleTLS(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil || tlsCfg == nil || fp == "" {
		t.Fatalf("consoleTLS = %v, %q, %v", tlsCfg, fp, err)
	}
	tlsCfg.NextProtos = []string{"h2", "http/1.1"} // as net/http does
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()
	subject := func(sni string, protos ...string) string {
		t.Helper()
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: protos}) //nolint:gosec // inspects the served certificate.
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.ConnectionState().PeerCertificates[0].Subject.CommonName
	}
	if got := subject("portail.entreprise.fr", "h2", "http/1.1"); got != "public" {
		t.Errorf("browser asking for the public name got %q", got)
	}
	if got := subject("portail.entreprise.fr", dcproto.PinnedALPN, "http/1.1"); got == "public" {
		t.Error("a pinned client got the public certificate")
	}
	if got := subject(""); got == "public" {
		t.Error("a client without SNI got the public certificate")
	}
}

func TestConsoleTLSPrefersIssuedCertificate(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.HTTP.TLS.Auto = true
	cfg.HTTP.PublicURL = "https://dc2.entreprise.lan"
	tlsDir := filepath.Join(cfg.DataDir, "tls")

	// The primary's CA issued this console's certificate.
	primary := filepath.Join(t.TempDir(), "tls")
	pf, err := selftls.Ensure(primary, []string{"dc1.entreprise.lan"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := selftls.Ensure(tlsDir, []string{"dc2.entreprise.lan"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	ic, err := selftls.Issue(primary, []string{"dc2.entreprise.lan", "127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, selftls.IssuedCert), []byte(ic.CertPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, selftls.IssuedKey), []byte(ic.KeyPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tlsCfg, fp, err := consoleTLS(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil || tlsCfg == nil {
		t.Fatalf("consoleTLS = %v, %v", tlsCfg, err)
	}
	if fp == pf.Fingerprint {
		t.Fatal("the console's own CA is the primary's")
	}
	tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()
	caPEM, err := os.ReadFile(pf.CACert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	// A browser trusting the primary's CA, by name and by address.
	for _, sni := range []string{"dc2.entreprise.lan", ""} {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{ServerName: sni, RootCAs: roots, NextProtos: []string{"h2", "http/1.1"}})
		if sni == "" {
			// No SNI: verified against the address.
			c, err = tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: roots})
		}
		if err != nil {
			t.Fatalf("browser (%q): %v", sni, err)
		}
		_ = c.Close()
	}
	// A client pinning this console's own CA keeps its certificate.
	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{ServerName: "dc2.entreprise.lan", InsecureSkipVerify: true, //nolint:gosec // inspects the served certificate.
		NextProtos: []string{dcproto.PinnedALPN, "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	chain := c.ConnectionState().PeerCertificates
	if _, err := chain[0].Verify(x509.VerifyOptions{DNSName: "dc2.entreprise.lan", Roots: roots}); err == nil {
		t.Error("pinned client got the certificate issued by the primary")
	}
	// A name the issued certificate does not cover: the console's own.
	c2, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{ServerName: "autre.entreprise.lan", InsecureSkipVerify: true}) //nolint:gosec // inspects the served certificate.
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, err := c2.ConnectionState().PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots}); err == nil {
		t.Error("uncovered name got the issued certificate")
	}
}

// testCert is a self-signed certificate for name.
func testCert(t *testing.T, name string, ca bool) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: ca, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, c
}

func TestCertificateTLS(t *testing.T) {
	server, _ := testCert(t, "console.example.test", false)
	_, scCA := testCert(t, "LibreDS Smart Card CA", true)
	card, _ := testCert(t, "c.bernard", false)
	base := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{server}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	handshake := func(cfg *tls.Config) (offered [][]byte, peer []*x509.Certificate) {
		t.Helper()
		c, s := net.Pipe()
		done := make(chan []*x509.Certificate, 1)
		go func() {
			srv := tls.Server(s, cfg)
			_ = srv.Handshake()
			done <- srv.ConnectionState().PeerCertificates
			srv.Close()
		}()
		cli := tls.Client(c, &tls.Config{InsecureSkipVerify: true, //nolint:gosec // test certificate.
			GetClientCertificate: func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				offered = cri.AcceptableCAs
				return &card, nil
			}})
		if err := cli.Handshake(); err != nil {
			t.Fatal(err)
		}
		cli.Close()
		return offered, <-done
	}

	// Primary: the smart card CA is named to the browser, the card's
	// certificate reaches the handler.
	cfg := certificateTLS(context.Background(), base, func(context.Context) (*x509.Certificate, error) { return scCA, nil }, log)
	offered, peer := handshake(cfg)
	if len(offered) != 1 || string(offered[0]) != string(scCA.RawSubject) || len(peer) != 1 || peer[0].Subject.CommonName != "c.bernard" {
		t.Fatalf("offered %d CA, peer %v", len(offered), peer)
	}
	// Replica (no CA known): no name, any certificate is asked for.
	offered, peer = handshake(certificateTLS(context.Background(), base, nil, log))
	if len(offered) != 0 || len(peer) != 1 {
		t.Fatalf("replica: offered %d CA, peer %d", len(offered), len(peer))
	}
	if base.ClientAuth != tls.NoClientCert {
		t.Fatal("the console's own configuration changed")
	}
}
