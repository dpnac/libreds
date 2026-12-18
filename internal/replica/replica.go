// Package replica lets a LibreDS instance installed on a replica domain
// controller join the primary's instance: the primary's console
// certificate authority is pinned by its fingerprint (confirmed by the
// administrator), then the replica's console relays the API to the
// primary, the single source of truth.
package replica

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/dcproto"
)

// Probe is what the primary's console presents, for the administrator
// to confirm before anything is sent to it.
type Probe struct {
	URL string `json:"url"`
	// CASHA256 is the fingerprint of the last certificate of the chain
	// (LibreDS's internal CA, or the certificate itself).
	CASHA256 string `json:"ca_sha256"`
	Subject  string `json:"subject"`
	caPEM    string
}

// NormalizeURL turns "10.0.0.10", "dc1.entreprise.lan:8443" or a full
// URL into an https:// base URL without path.
func NormalizeURL(primary string) (string, error) {
	p := strings.TrimSpace(primary)
	if !strings.Contains(p, "://") {
		p = "https://" + p
	}
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.User != nil {
		return "", ErrInvalidAddress
	}
	return "https://" + u.Host, nil
}

// ProbePrimary connects to the primary's console and returns its chain's
// last certificate. Nothing is trusted yet.
func ProbePrimary(ctx context.Context, primary string) (Probe, error) {
	base, err := NormalizeURL(primary)
	if err != nil {
		return Probe{}, err
	}
	u, _ := url.Parse(base)
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	// The pinned ALPN asks for the internal certificate, even when the
	// primary's name also has a public one.
	d := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, //nolint:gosec // the administrator confirms the fingerprint.
		NextProtos: []string{dcproto.PinnedALPN, "http/1.1"}}}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := d.DialContext(dctx, "tcp", host)
	if err != nil {
		return Probe{}, fmt.Errorf("connect to %s: %w", host, err)
	}
	defer conn.Close() //nolint:errcheck // read-only probe.
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return Probe{}, errors.New("no certificate presented")
	}
	last := certs[len(certs)-1]
	sum := sha256.Sum256(last.Raw)
	return Probe{
		URL: base, CASHA256: hex.EncodeToString(sum[:]), Subject: last.Subject.CommonName,
		caPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: last.Raw})),
	}, nil
}

// Pin checks the confirmed fingerprint against a fresh probe and returns
// the certificate to trust.
func Pin(ctx context.Context, primary, confirmed string) (Probe, error) {
	p, err := ProbePrimary(ctx, primary)
	if err != nil {
		return p, err
	}
	want := strings.ReplaceAll(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(confirmed)), "sha256:"), ":", "")
	if want == "" || want != p.CASHA256 {
		return p, ErrFingerprint
	}
	return p, nil
}

// ErrInvalidAddress means the primary's address is not a host, host:port or
// https URL.
var ErrInvalidAddress = errors.New("invalid primary address")

// ErrFingerprint means the primary presents another certificate than the one
// confirmed.
var ErrFingerprint = errors.New("the primary's certificate does not match the confirmed fingerprint")

// CAPEM is the pinned certificate (PEM).
func (p Probe) CAPEM() string { return p.caPEM }

// Client returns an HTTP client that trusts only caPEM.
func Client(caPEM string, timeout time.Duration) (*http.Client, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, errors.New("no PEM certificate")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, NextProtos: []string{dcproto.PinnedALPN, "http/1.1"}}
	tr.Proxy = nil // the primary is on the local network
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

// Mode is the replica state of this instance.
type Mode struct {
	PrimaryURL string
	CAPEM      string
	JoinedAt   time.Time
}

// Load returns the replica mode, or nil on a primary (or not set up).
func Load(ctx context.Context, q db.Querier) (*Mode, error) {
	var m Mode
	err := q.QueryRow(ctx, `SELECT primary_url, ca_pem, joined_at FROM replica_of`).Scan(&m.PrimaryURL, &m.CAPEM, &m.JoinedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil //nolint:nilnil // no replica mode.
	}
	if err != nil {
		return nil, fmt.Errorf("load replica mode: %w", err)
	}
	return &m, nil
}

// Save records that this instance is a replica of primaryURL.
func Save(ctx context.Context, q db.Querier, primaryURL, caPEM string) error {
	if _, err := q.Exec(ctx, `
INSERT INTO replica_of (primary_url, ca_pem) VALUES ($1, $2)
ON CONFLICT (singleton) DO UPDATE SET primary_url = $1, ca_pem = $2, joined_at = now()`, primaryURL, caPEM); err != nil {
		return fmt.Errorf("save replica mode: %w", err)
	}
	return nil
}

// ClientCertificateHeader carries, from a replica's console to the
// primary's, the client certificate (DER, base64) the browser presented
// to the replica. The primary reads it only from its replicas.
const ClientCertificateHeader = "X-LibreDS-Client-Certificate"

// Relay forwards requests to the primary. The Host header is kept, so
// that the primary's same-origin checks see the replica's own origin;
// cookies are those of the replica's address. clientIP gives the address
// sent in X-Forwarded-For (the primary trusts it from its replicas);
// onError writes the answer when the primary cannot be reached.
func Relay(m *Mode, clientIP func(*http.Request) string, onError func(http.ResponseWriter, *http.Request, error)) (http.Handler, error) {
	target, err := url.Parse(m.PrimaryURL)
	if err != nil {
		return nil, fmt.Errorf("primary URL: %w", err)
	}
	c, err := Client(m.CAPEM, 0)
	if err != nil {
		return nil, err
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			pr.Out.Header.Set("X-Forwarded-For", clientIP(pr.In))
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			// The client certificate of the smart card sign-in: its key
			// was proven to this console during the handshake.
			pr.Out.Header.Del(ClientCertificateHeader)
			if pr.In.TLS != nil && len(pr.In.TLS.PeerCertificates) > 0 {
				pr.Out.Header.Set(ClientCertificateHeader, base64.StdEncoding.EncodeToString(pr.In.TLS.PeerCertificates[0].Raw))
			}
		},
		ModifyResponse: func(res *http.Response) error {
			// The replica's own middleware already set these.
			for _, h := range localHeaders {
				res.Header.Del(h)
			}
			return nil
		},
		Transport:    c.Transport,
		ErrorHandler: onError,
	}, nil
}

var localHeaders = []string{
	"X-Request-Id", "X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options",
	"Cross-Origin-Opener-Policy", "Permissions-Policy", "Strict-Transport-Security",
}
