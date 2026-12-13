package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dpnac/libreds/internal/dcproto"
)

// hostInfo describes the machine running the console, to prefill the
// setup wizard.
type hostInfo struct {
	Hostname  string   `json:"hostname"`
	Addresses []string `json:"addresses"`
}

func localHost() hostInfo {
	h := hostInfo{Addresses: []string{}}
	if name, err := os.Hostname(); err == nil {
		h.Hostname, _, _ = strings.Cut(strings.ToLower(name), ".")
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.IsGlobalUnicast() {
				h.Addresses = append(h.Addresses, n.IP.String())
			}
		}
	}
	return h
}

// cgnat is the shared address space overlay networks use (NetBird,
// Tailscale): private in practice.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// addressRank orders a controller's candidate addresses: the private one
// the administrator reached the console with, then private ones (LAN,
// VPN, overlay), then public ones, IPv4 before IPv6. The directory should not
// be served on a public address.
func addressRank(a, reached string) int {
	ip, err := netip.ParseAddr(a)
	if err != nil {
		return 9
	}
	private := ip.IsPrivate() || cgnat.Contains(ip)
	r := 3
	switch {
	case a == reached && private:
		return 0
	case private:
		r = 1
	}
	if ip.Is6() {
		r++
	}
	return r
}

// preferAddresses sorts h.Addresses by addressRank.
func (h hostInfo) preferAddresses(reached string) hostInfo {
	if ip, err := netip.ParseAddr(reached); err == nil {
		reached = ip.Unmap().String()
	}
	slices.SortStableFunc(h.Addresses, func(x, y string) int {
		return addressRank(x, reached) - addressRank(y, reached)
	})
	return h
}

// localURL is how a companion on this machine reaches the console.
func (s *Server) localURL() string {
	tlsOn := s.cfg.HTTP.TLS.Auto || s.cfg.HTTP.TLS.CertFile != ""
	if s.cfg.HTTP.TLS.CertFile != "" && s.cfg.HTTP.PublicURL != "" {
		return strings.TrimSuffix(s.cfg.HTTP.PublicURL, "/") // the certificate names it
	}
	host, port, err := net.SplitHostPort(s.cfg.HTTP.Listen)
	if err != nil {
		host, port = "", "443"
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	scheme := "http"
	if tlsOn {
		scheme = "https"
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		return scheme + "://" + host
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

// prepareLocalController lets the companion of this machine enroll by
// itself when the wizard declared it as a controller: a one-time token is
// left in the data directory, where libreds-dc (root) reads it.
func (s *Server) prepareLocalController(ctx context.Context) error {
	me := localHost().Hostname
	cs, err := s.dc.List(ctx)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	for _, c := range cs {
		if c.Hostname != me || c.Status != "planned" {
			continue
		}
		tok, _, err := s.dc.CreateEnrollToken(ctx, c.ID)
		if err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
		le := dcproto.LocalEnrollment{URL: s.localURL(), Token: tok}
		if s.cfg.HTTP.TLS.Auto {
			le.CAFile = filepath.Join(s.cfg.DataDir, "tls", "ca.crt")
		}
		data, err := json.Marshal(le)
		if err != nil {
			return fmt.Errorf("marshal local enrollment: %w", err)
		}
		path := filepath.Join(s.cfg.DataDir, dcproto.LocalEnrollmentFile)
		// The one-time token is meant to be stored: root (libreds-dc)
		// reads it, then deletes the file.
		if err := os.WriteFile(path, data, 0o640); err != nil { //nolint:gosec // see above.
			return fmt.Errorf("write %s: %w", path, err)
		}
		s.log.Info("local controller: the companion will enroll by itself", "hostname", c.Hostname, "file", path)
	}
	return nil
}
