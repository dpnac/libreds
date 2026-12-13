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
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/config"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/pubcert"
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
