//go:build linux && (amd64 || arm64)

package p11_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/p11"
	"github.com/dpnac/libreds/internal/p11/p11test"
	"github.com/dpnac/libreds/internal/scenroll"
)

// issue signs a logon certificate for pub as the smart card authority.
func issue(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey, pub any, serial int64) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Claire Bernard"},
		NotBefore: time.Now().Add(time.Duration(serial) * time.Minute), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSoftHSM drives a software token: PIN, key pair on the token,
// certificate written next to it, renewal removing the former key.
func TestSoftHSM(t *testing.T) {
	p11test.Token(t, "Token de test", "1234567890")
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "LibreDS Smart Card CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)

	m, err := p11.Load(p11test.Module)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close() //nolint:errcheck // test.
	if _, err := m.Find("autre"); err == nil {
		t.Fatal("filter matching nothing accepted")
	}
	slot, err := m.Find("")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := m.Open(slot)
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close() //nolint:errcheck // test.
	serial, model, _ := tok.Describe()
	if serial == "" || model == "" || slot.Label != "Token de test" {
		t.Fatalf("describe = %q %q %+v", serial, model, slot)
	}
	if locked, final, _, err := tok.PINState(); err != nil || locked || final {
		t.Fatalf("PIN state = %v %v %v", locked, final, err)
	}
	if err := tok.Login("0000000000"); !errors.Is(err, scenroll.ErrWrongPIN) {
		t.Fatalf("wrong PIN: %v", err)
	}
	if err := tok.Login("1234567890"); err != nil {
		t.Fatal(err)
	}
	if err := tok.ChangePIN("1234567890", "48151623"); err != nil {
		t.Fatal(err)
	}
	if err := tok.Login("48151623"); err != nil {
		t.Fatal(err)
	}
	if c, err := tok.Certificate(); err != nil || c != nil {
		t.Fatalf("certificate on an empty token: %v %v", c, err)
	}

	// A key whose enrollment stops is removed.
	if _, err := tok.GenerateKey(); err != nil {
		t.Fatal(err)
	}
	if err := tok.Discard(); err != nil {
		t.Fatal(err)
	}

	s, err := tok.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if s.Public().(*rsa.PublicKey).N.BitLen() != 2048 {
		t.Fatal("not RSA 2048")
	}
	first := issue(t, ca, caKey, s.Public(), 2)
	if err := tok.Store(first); err != nil {
		t.Fatal(err)
	}
	got, err := tok.Certificate()
	if err != nil || got == nil || !got.Equal(first) {
		t.Fatalf("certificate read back: %v", err)
	}
	// The key signs requests (x509 checks the signature).
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "test"}}, s)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := x509.ParseCertificateRequest(csr); err != nil || r.CheckSignature() != nil {
		t.Fatalf("request signed by the token: %v", err)
	}

	// Renewal: a second key and certificate; the first ones go.
	s2, err := tok.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	second := issue(t, ca, caKey, s2.Public(), 3)
	if err := tok.Store(second); err != nil {
		t.Fatal(err)
	}
	if got, err := tok.Certificate(); err != nil || !got.Equal(second) {
		t.Fatalf("certificate after renewal: %v", err)
	}
	if n := tok.CountObjects(); n != 3 {
		t.Fatalf("objects after renewal = %d, want 3 (certificate, private and public keys)", n)
	}
}
