// Package selftls issues the console's own TLS certificate from a small
// internal certificate authority kept in the data directory, so that the
// console can be reached over the network without an external PKI.
//
// Browsers show a warning until the CA is trusted; the controller
// companion pins the CA by its fingerprint at enrollment.
package selftls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	caValidity   = 10 * 365 * 24 * time.Hour
	leafValidity = 397 * 24 * time.Hour
	// A leaf is re-issued when it expires within this window.
	renewBefore = 30 * 24 * time.Hour
)

// Files are the paths of the issued material.
type Files struct {
	CACert   string // ca.crt, public
	CertFile string // console.crt: leaf then CA
	KeyFile  string // console.key, 0600
	// Fingerprint is the SHA-256 of the CA certificate (DER), hex.
	Fingerprint string
}

// Ensure loads or creates the CA in dir and a leaf certificate covering
// names (host names and IP addresses). The leaf is re-issued when it is
// close to expiry or does not cover every name.
func Ensure(dir string, names []string, now time.Time) (Files, error) {
	f := Files{
		CACert:   filepath.Join(dir, "ca.crt"),
		CertFile: filepath.Join(dir, LeafCert),
		KeyFile:  filepath.Join(dir, "console.key"),
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return f, fmt.Errorf("create %s: %w", dir, err)
	}
	ca, caKey, err := loadOrCreateCA(dir, now)
	if err != nil {
		return f, err
	}
	sum := sha256.Sum256(ca.Raw)
	f.Fingerprint = hex.EncodeToString(sum[:])

	dns, ips := split(names)
	if leaf, err := loadCert(f.CertFile); err == nil && leafValid(leaf, ca, dns, ips, now) {
		if _, err := os.Stat(f.KeyFile); err == nil {
			return f, nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return f, fmt.Errorf("generate key: %w", err)
	}
	cn := "libreds"
	if len(dns) > 0 {
		cn = dns[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"LibreDS"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(leafValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return f, fmt.Errorf("issue console certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return f, fmt.Errorf("marshal key: %w", err)
	}
	if err := write(f.KeyFile, pemBlock("PRIVATE KEY", keyDER), 0o600); err != nil {
		return f, err
	}
	chain := append(pemBlock("CERTIFICATE", der), pemBlock("CERTIFICATE", ca.Raw)...)
	return f, write(f.CertFile, chain, 0o644)
}

func loadOrCreateCA(dir string, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	certPath, keyPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	cert, cerr := loadCert(certPath)
	key, kerr := loadKey(keyPath)
	if cerr == nil && kerr == nil {
		if now.After(cert.NotAfter) {
			return nil, nil, fmt.Errorf("the internal CA %s has expired: move ca.crt and ca.key away to create a new one", certPath)
		}
		return cert, key, nil
	}
	if !errors.Is(cerr, os.ErrNotExist) || !errors.Is(kerr, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("internal CA in %s is incomplete or unreadable: %w", dir, errors.Join(cerr, kerr))
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "LibreDS CA interne", Organization: []string{"LibreDS"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create CA: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal CA key: %w", err)
	}
	if err := write(keyPath, pemBlock("PRIVATE KEY", keyDER), 0o600); err != nil {
		return nil, nil, err
	}
	if err := write(certPath, pemBlock("CERTIFICATE", der), 0o644); err != nil {
		return nil, nil, err
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA: %w", err)
	}
	return cert, key, nil
}

func leafValid(leaf, ca *x509.Certificate, dns []string, ips []net.IP, now time.Time) bool {
	if now.Add(renewBefore).After(leaf.NotAfter) || leaf.CheckSignatureFrom(ca) != nil {
		return false
	}
	for _, d := range dns {
		if !slices.Contains(leaf.DNSNames, d) {
			return false
		}
	}
	for _, ip := range ips {
		if !slices.ContainsFunc(leaf.IPAddresses, ip.Equal) {
			return false
		}
	}
	return true
}

// split sorts names into DNS names and IP addresses, without duplicates.
func split(names []string) ([]string, []net.IP) {
	var dns []string
	var ips []net.IP
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n == "" {
			continue
		}
		if ip := net.ParseIP(strings.Trim(n, "[]")); ip != nil {
			if !slices.ContainsFunc(ips, ip.Equal) {
				ips = append(ips, ip)
			}
		} else if !slices.Contains(dns, n) {
			dns = append(dns, n)
		}
	}
	return dns, ips
}

func loadCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path built from the configured data directory.
	if err != nil {
		return nil, err //nolint:wrapcheck // callers test os.ErrNotExist.
	}
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: no PEM certificate", path)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return c, nil
}

func loadKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path built from the configured data directory.
	if err != nil {
		return nil, err //nolint:wrapcheck // callers test os.ErrNotExist.
	}
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, fmt.Errorf("%s: no PEM key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an ECDSA key", path)
	}
	return ek, nil
}

func pemBlock(typ string, der []byte) []byte {
	var b bytes.Buffer
	_ = pem.Encode(&b, &pem.Block{Type: typ, Bytes: der})
	return b.Bytes()
}

func write(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("install %s: %w", path, err)
	}
	return nil
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err) // crypto/rand never fails on supported platforms.
	}
	return n.Add(n, big.NewInt(1))
}

// LocalNames returns the names the console is likely reached by: the
// host name, its addresses, the host of publicURL, and loopback names.
func LocalNames(ctx context.Context, publicURLHost string) []string {
	names := []string{}
	if publicURLHost != "" {
		h := publicURLHost
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		names = append(names, h)
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		names = append(names, h)
		lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if cname, err := net.DefaultResolver.LookupCNAME(lctx, h); err == nil {
			names = append(names, cname)
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
				names = append(names, n.IP.String())
			}
		}
	}
	return append(names, "localhost", "127.0.0.1", "::1")
}

// Issued is a certificate issued by the internal CA for another host.
type Issued struct {
	CertPEM  string // leaf then CA
	KeyPEM   string
	NotAfter time.Time
}

// Issue signs a certificate for names with the CA kept in dir, which must
// exist: the console of another controller (replica) then presents a
// certificate the computers already trust.
func Issue(dir string, names []string, now time.Time) (Issued, error) {
	ca, err := loadCert(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return Issued{}, err
	}
	caKey, err := loadKey(filepath.Join(dir, "ca.key"))
	if err != nil {
		return Issued{}, err
	}
	if now.After(ca.NotAfter) {
		return Issued{}, errors.New("internal CA expired")
	}
	dns, ips := split(names)
	if len(dns)+len(ips) == 0 {
		return Issued{}, errors.New("issue certificate: no name")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Issued{}, fmt.Errorf("generate key: %w", err)
	}
	cn := "libreds"
	if len(dns) > 0 {
		cn = dns[0]
	}
	notAfter := now.Add(leafValidity).UTC().Truncate(time.Second)
	if notAfter.After(ca.NotAfter) {
		notAfter = ca.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"LibreDS"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return Issued{}, fmt.Errorf("issue certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return Issued{}, fmt.Errorf("marshal key: %w", err)
	}
	return Issued{
		CertPEM:  string(append(pemBlock("CERTIFICATE", der), pemBlock("CERTIFICATE", ca.Raw)...)),
		KeyPEM:   string(pemBlock("PRIVATE KEY", keyDER)),
		NotAfter: notAfter,
	}, nil
}

// CA returns the internal CA kept in dir (PEM) and the SHA-256 of its DER.
func CA(dir string) (string, string, error) {
	ca, err := loadCert(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(ca.Raw)
	return string(pemBlock("CERTIFICATE", ca.Raw)), hex.EncodeToString(sum[:]), nil
}

// Signed is a certificate the internal CA issued for a key held elsewhere.
type Signed struct {
	CertPEM  string // leaf then CA
	CAPEM    string
	NotAfter time.Time
	// CASHA256 is the SHA-256 of the CA certificate (DER), hex.
	CASHA256 string
}

// Sign issues a server certificate for names and a public key that stays
// on another host (the RADIUS server of a controller), with the CA kept
// in dir.
func Sign(dir string, names []string, pub any, now time.Time) (Signed, error) {
	ca, err := loadCert(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return Signed{}, err
	}
	caKey, err := loadKey(filepath.Join(dir, "ca.key"))
	if err != nil {
		return Signed{}, err
	}
	if now.After(ca.NotAfter) {
		return Signed{}, errors.New("internal CA expired")
	}
	switch pub.(type) {
	case *ecdsa.PublicKey:
	default:
		return Signed{}, fmt.Errorf("sign certificate: unsupported key %T", pub)
	}
	dns, ips := split(names)
	if len(dns) == 0 {
		return Signed{}, errors.New("sign certificate: no host name")
	}
	notAfter := now.Add(leafValidity).UTC().Truncate(time.Second)
	if notAfter.After(ca.NotAfter) {
		notAfter = ca.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: dns[0], Organization: []string{"LibreDS"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		return Signed{}, fmt.Errorf("sign certificate: %w", err)
	}
	sum := sha256.Sum256(ca.Raw)
	caPEM := string(pemBlock("CERTIFICATE", ca.Raw))
	return Signed{
		CertPEM:  string(pemBlock("CERTIFICATE", der)) + caPEM,
		CAPEM:    caPEM,
		NotAfter: notAfter,
		CASHA256: hex.EncodeToString(sum[:]),
	}, nil
}

// Files of the console's own certificate, and of the certificate the
// primary issued for this console.
const (
	LeafCert   = "console.crt"
	IssuedCert = "primary.crt"
	IssuedKey  = "primary.key"
)

// LeafNames returns the DNS names of the console's own certificate in dir
// (LeafCert).
func LeafNames(dir string) ([]string, error) {
	leaf, err := loadCert(filepath.Join(dir, LeafCert))
	if err != nil {
		return nil, err
	}
	return leaf.DNSNames, nil
}

// Covers reports whether the console's own certificate (dir/console.crt,
// served to the clients pinning the internal CA) is valid for host, a
// name or an IP address.
func Covers(dir, host string) bool {
	leaf, err := loadCert(filepath.Join(dir, LeafCert))
	return err == nil && leaf.VerifyHostname(host) == nil
}

// LoadIssued returns the certificate the primary issued for this console
// (dir/primary.crt and .key), when it is present and valid for at least a
// day.
func LoadIssued(dir string, now time.Time) (*tls.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, IssuedCert), filepath.Join(dir, IssuedKey))
	if err != nil {
		return nil, err //nolint:wrapcheck // the caller tells a missing file apart.
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", IssuedCert, err)
	}
	if now.Add(24*time.Hour).After(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return nil, fmt.Errorf("%s expired", IssuedCert)
	}
	pair.Leaf = leaf
	return &pair, nil
}
