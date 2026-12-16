package pubcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
)

// testCert returns a self-signed certificate for host.
func testCert(t *testing.T, host string, notAfter time.Time) dcproto.ConsoleCert {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return dcproto.ConsoleCert{
		Hostname: host,
		CertPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})),
	}
}

func TestWriteLoadSelect(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "public")
	a := testCert(t, "console.example.org", time.Now().Add(90*24*time.Hour))
	b := testCert(t, "old.example.org", time.Now().Add(-time.Minute))
	changed, err := Write(dir, []dcproto.ConsoleCert{a, b}, -1, -1)
	if err != nil || !changed {
		t.Fatalf("Write = %v, %v", changed, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "console.example.org.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	if changed, err := Write(dir, []dcproto.ConsoleCert{a, b}, -1, -1); err != nil || changed {
		t.Fatalf("second Write = %v, %v; want no change", changed, err)
	}

	s := NewSelector(dir)
	names, err := s.Reload()
	if err != nil || len(names) != 2 {
		t.Fatalf("Reload = %v, %v", names, err)
	}
	if names, _ := s.Reload(); names != nil {
		t.Errorf("Reload without change = %v", names)
	}
	tests := []struct {
		name  string
		hello tls.ClientHelloInfo
		want  bool
	}{
		{"match", tls.ClientHelloInfo{ServerName: "console.example.org"}, true},
		{"case and dot", tls.ClientHelloInfo{ServerName: "Console.Example.org."}, true},
		{"other name", tls.ClientHelloInfo{ServerName: "dc1.example.lan"}, false},
		{"no SNI", tls.ClientHelloInfo{}, false},
		{"expired", tls.ClientHelloInfo{ServerName: "old.example.org"}, false},
		{"pinned client", tls.ClientHelloInfo{ServerName: "console.example.org", SupportedProtos: []string{dcproto.PinnedALPN, "http/1.1"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.Pick(&tt.hello) != nil; got != tt.want {
				t.Errorf("Pick = %v, want %v", got, tt.want)
			}
		})
	}

	// Dropping a name removes its files.
	if changed, err := Write(dir, []dcproto.ConsoleCert{a}, -1, -1); err != nil || !changed {
		t.Fatalf("Write(a) = %v, %v", changed, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "old.example.org.crt")); !os.IsNotExist(err) {
		t.Errorf("old certificate kept: %v", err)
	}
	if names, _ := s.Reload(); len(names) != 1 {
		t.Errorf("after removal: %v", names)
	}
}

func TestWriteRejects(t *testing.T) {
	dir := t.TempDir()
	good := testCert(t, "console.example.org", time.Now().Add(time.Hour))
	bad := good
	bad.Hostname = "../etc/passwd"
	if _, err := Write(dir, []dcproto.ConsoleCert{bad}, -1, -1); err == nil {
		t.Error("path in host name accepted")
	}
	mismatch := good
	mismatch.KeyPEM = testCert(t, "x.example.org", time.Now().Add(time.Hour)).KeyPEM
	if _, err := Write(dir, []dcproto.ConsoleCert{mismatch}, -1, -1); err == nil {
		t.Error("mismatched key accepted")
	}
}

func TestSSOMarkers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "public")
	a := testCert(t, "sso.example.org", time.Now().Add(90*24*time.Hour))
	a.Service = "sso"
	b := testCert(t, "console.example.org", time.Now().Add(90*24*time.Hour))
	if _, err := Write(dir, []dcproto.ConsoleCert{a, b}, -1, -1); err != nil {
		t.Fatal(err)
	}
	if got := SSOHosts(dir); len(got) != 1 || !got["sso.example.org"] {
		t.Fatalf("SSOHosts = %v", got)
	}
	if changed, err := Write(dir, []dcproto.ConsoleCert{a, b}, -1, -1); err != nil || changed {
		t.Fatalf("second Write = %v, %v", changed, err)
	}
	// Back to a console name: the marker goes, the certificate stays.
	a.Service = ""
	if changed, err := Write(dir, []dcproto.ConsoleCert{a, b}, -1, -1); err != nil || !changed {
		t.Fatalf("Write = %v, %v", changed, err)
	}
	if got := SSOHosts(dir); len(got) != 0 {
		t.Fatalf("SSOHosts = %v", got)
	}
	if m, err := Load(dir); err != nil || m["sso.example.org"] == nil {
		t.Fatalf("Load = %v, %v", m, err)
	}
	if got := SSOHosts(filepath.Join(dir, "missing")); len(got) != 0 {
		t.Fatalf("missing dir: %v", got)
	}
}
