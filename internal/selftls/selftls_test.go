package selftls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnsure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	f, err := Ensure(dir, []string{"libreds.entreprise.lan", "10.0.1.5", "localhost", "127.0.0.1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Fingerprint) != 64 {
		t.Fatalf("fingerprint = %q", f.Fingerprint)
	}
	if st, err := os.Stat(f.KeyFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %v, %v", st, err)
	}
	if st, err := os.Stat(filepath.Join(dir, "ca.key")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("CA key mode = %v, %v", st, err)
	}

	// The chain verifies against the CA for every name.
	pair, err := tls.LoadX509KeyPair(f.CertFile, f.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(pair.Certificate) != 2 {
		t.Fatalf("chain length = %d", len(pair.Certificate))
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	ca, err := loadCert(f.CACert)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.IsCA || !ca.IsCA {
		t.Fatal("leaf must not be a CA, the CA must be one")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, name := range []string{"libreds.entreprise.lan", "10.0.1.5", "localhost"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name, CurrentTime: now}); err != nil {
			t.Errorf("verify %s: %v", name, err)
		}
	}

	// Same names: nothing re-issued. New name: new leaf, same CA.
	f2, err := Ensure(dir, []string{"localhost", "libreds.entreprise.lan"}, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	leaf2, _ := loadCert(f2.CertFile)
	if f2.Fingerprint != f.Fingerprint || !leaf2.Equal(leaf) {
		t.Fatal("unchanged names must keep the certificate")
	}
	f3, err := Ensure(dir, []string{"console.entreprise.lan"}, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	leaf3, _ := loadCert(f3.CertFile)
	if f3.Fingerprint != f.Fingerprint || leaf3.Equal(leaf) || leaf3.DNSNames[0] != "console.entreprise.lan" {
		t.Fatalf("new name: fingerprint %v, names %v", f3.Fingerprint == f.Fingerprint, leaf3.DNSNames)
	}

	// Renewed before expiry.
	f4, err := Ensure(dir, []string{"console.entreprise.lan"}, now.Add(leafValidity-renewBefore+2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	leaf4, _ := loadCert(f4.CertFile)
	if leaf4.Equal(leaf3) {
		t.Fatal("leaf close to expiry must be renewed")
	}

	// A half-present CA is an error, never silently replaced.
	if err := os.Remove(filepath.Join(dir, "ca.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(dir, nil, now); err == nil {
		t.Fatal("missing CA key must fail")
	}
}

func TestSplit(t *testing.T) {
	dns, ips := split([]string{"A.Example.LAN.", "a.example.lan", "10.0.0.1", "[::1]", "10.0.0.1", " "})
	if len(dns) != 1 || dns[0] != "a.example.lan" || len(ips) != 2 || !ips[1].Equal(net.IPv6loopback) {
		t.Fatalf("split = %v %v", dns, ips)
	}
}

func TestIssue(t *testing.T) {
	now := time.Now()
	primary := filepath.Join(t.TempDir(), "tls")
	f, err := Ensure(primary, []string{"dc1.entreprise.lan"}, now)
	if err != nil {
		t.Fatal(err)
	}
	// Never creates a CA.
	if _, err := Issue(filepath.Join(t.TempDir(), "none"), []string{"dc2"}, now); err == nil {
		t.Fatal("issued without a CA")
	}
	if _, err := Issue(primary, nil, now); err == nil {
		t.Fatal("issued without a name")
	}
	ic, err := Issue(primary, []string{"dc2", "dc2.entreprise.lan", "10.0.1.6"}, now)
	if err != nil {
		t.Fatal(err)
	}
	// The replica's console: its own CA, plus the issued certificate.
	replica := filepath.Join(t.TempDir(), "tls")
	if _, err := Ensure(replica, []string{"dc2.entreprise.lan"}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIssued(replica, now); err == nil {
		t.Fatal("loaded a missing certificate")
	}
	if err := os.WriteFile(filepath.Join(replica, IssuedCert), []byte(ic.CertPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(replica, IssuedKey), []byte(ic.KeyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadIssued(replica, now)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := loadCert(f.CACert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, name := range []string{"dc2", "dc2.entreprise.lan", "10.0.1.6"} {
		if _, err := c.Leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: roots, CurrentTime: now}); err != nil {
			t.Errorf("verify %s against the primary's CA: %v", name, err)
		}
	}
	if !ic.NotAfter.Equal(c.Leaf.NotAfter) {
		t.Errorf("NotAfter = %v, want %v", c.Leaf.NotAfter, ic.NotAfter)
	}
	if _, err := LoadIssued(replica, ic.NotAfter.Add(-time.Hour)); err == nil {
		t.Error("certificate expiring within a day still used")
	}
}

func TestSign(t *testing.T) {
	now := time.Now()
	dir := filepath.Join(t.TempDir(), "tls")
	f, err := Ensure(dir, []string{"dc1.entreprise.lan"}, now)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(dir, []string{"192.0.2.10"}, &key.PublicKey, now); err == nil {
		t.Fatal("signed without a host name")
	}
	if _, err := Sign(dir, []string{"radius.entreprise.lan"}, "pas une clé", now); err == nil {
		t.Fatal("signed an unsupported key")
	}
	s, err := Sign(dir, []string{"radius.entreprise.lan", "dc1.entreprise.lan"}, &key.PublicKey, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.CASHA256 != f.Fingerprint {
		t.Fatalf("CA %s, want %s", s.CASHA256, f.Fingerprint)
	}
	block, _ := pem.Decode([]byte(s.CertPEM))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(s.CAPEM))
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "radius.entreprise.lan", Roots: pool}); err != nil {
		t.Fatal(err)
	}
	if !key.PublicKey.Equal(leaf.PublicKey) || !leaf.NotAfter.Equal(s.NotAfter) {
		t.Fatalf("leaf = %v", leaf)
	}
}

func TestCovers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	if Covers(dir, "localhost") {
		t.Fatal("covered without a certificate")
	}
	if _, err := Ensure(dir, []string{"dc1.entreprise.lan", "localhost", "192.0.2.10"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"dc1.entreprise.lan": true, "DC1.Entreprise.lan": true, "192.0.2.10": true, "localhost": true,
		"portail.entreprise.fr": false, "192.0.2.11": false,
	} {
		if got := Covers(dir, host); got != want {
			t.Errorf("Covers(%q) = %v", host, got)
		}
	}
}
