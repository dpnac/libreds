package dcproto

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	neturl "net/url"
	"strings"
	"time"
)

// FetchCA connects to the console and returns, as PEM, the certificate of
// its chain whose SHA-256 is sum. Nothing else of the connection is
// trusted: the TLS handshake is then verified against that certificate.
func FetchCA(ctx context.Context, rawURL, sum string) ([]byte, error) {
	return FetchCAWith(ctx, rawURL, sum, nil)
}

// FetchCAWith is FetchCA through dial (nil: net.Dialer).
func FetchCAWith(ctx context.Context, rawURL, sum string, dial DialFunc) ([]byte, error) {
	sum = strings.ReplaceAll(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(sum)), "sha256:"), ":", "")
	if len(sum) != 64 {
		return nil, errors.New("--ca-sha256: 64 hexadecimal characters expected")
	}
	u, err := neturl.Parse(rawURL)
	if err != nil || u.Scheme != "https" {
		return nil, errors.New("--ca-sha256 needs an https:// URL")
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, err := dial(dctx, "tcp", host)
	if err != nil {
		return nil, fmt.Errorf("connexion à la console %s : %w", host, err)
	}
	conn := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname(), InsecureSkipVerify: true, //nolint:gosec // the chain is checked against the pinned fingerprint below.
		NextProtos: []string{PinnedALPN, "http/1.1"}})
	defer conn.Close() //nolint:errcheck // read-only probe.
	if err := conn.HandshakeContext(dctx); err != nil {
		return nil, fmt.Errorf("connexion à la console %s : %w", host, err)
	}
	for _, c := range conn.ConnectionState().PeerCertificates {
		got := sha256.Sum256(c.Raw)
		if hex.EncodeToString(got[:]) == sum {
			return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), nil
		}
	}
	return nil, errors.New("aucun certificat présenté par la console ne correspond à l'empreinte --ca-sha256 : vérifiez l'URL et l'empreinte affichées dans la console")
}
