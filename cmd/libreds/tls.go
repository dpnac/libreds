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
	"github.com/dpnac/libreds/internal/selftls"
)

// autoTLS issues the console certificate from the internal CA and keeps
// it fresh: the leaf is checked daily and reloaded when re-issued.
// It returns the listener TLS configuration and the CA fingerprint.
func autoTLS(ctx context.Context, cfg config.Config, log *slog.Logger) (*tls.Config, string, error) {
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
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return cert.Load(), nil
		},
	}, f.Fingerprint, nil
}
