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
