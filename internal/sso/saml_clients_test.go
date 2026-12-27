package sso

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func testCertificate(t *testing.T, rsaKey bool) (pemText, der64 string) {
	t.Helper()
	var pub, priv any
	if rsaKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv = &k.PublicKey, k
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv = &k.PublicKey, k
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "app.example.test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), base64.StdEncoding.EncodeToString(der)
}

func TestSAMLInputClean(t *testing.T) {
	rsaPEM, rsaDER := testCertificate(t, true)
	ecPEM, _ := testCertificate(t, false)
	str := func(s string) *string { return &s }
	yes := func() *bool { b := true; return &b }
	for _, tc := range []struct {
		name string
		in   SAMLInput
		want map[string]string
	}{
		{"minimal", SAMLInput{EntityID: str("https://app.example.test/saml")}, nil},
		{"no entity", SAMLInput{}, map[string]string{"entity_id": "required"}},
		{"blank entity", SAMLInput{EntityID: str("  ")}, map[string]string{"entity_id": "required"}},
		{"space in entity", SAMLInput{EntityID: str("urn:a b")}, map[string]string{"entity_id": "invalid"}},
		{"long entity", SAMLInput{EntityID: str(strings.Repeat("a", 1025))}, map[string]string{"entity_id": "invalid"}},
		{"bad values", SAMLInput{EntityID: str("urn:app"), NameID: str("x"), Attributes: str("x"), Signing: str("x"), SLOBinding: str("x")},
			map[string]string{"name_id": "invalid", "attributes": "invalid", "signing": "invalid", "slo_binding": "invalid"}},
		{"slo without certificate", SAMLInput{EntityID: str("urn:app"), SLOURL: str("https://app.example.test/slo")}, map[string]string{"certificate": "required_for_slo"}},
		{"bad slo", SAMLInput{EntityID: str("urn:app"), SLOURL: str("javascript:alert(1)"), Certificate: str(rsaPEM)}, map[string]string{"slo_url": "invalid"}},
		{"encrypt without certificate", SAMLInput{EntityID: str("urn:app"), Encrypt: yes()}, map[string]string{"certificate": "required_for_encryption"}},
		{"signed requests without certificate", SAMLInput{EntityID: str("urn:app"), SignedRequests: yes()}, map[string]string{"certificate": "required_for_signed_requests"}},
		{"bad certificate", SAMLInput{EntityID: str("urn:app"), Certificate: str("abc")}, map[string]string{"certificate": "invalid"}},
		{"encrypt to ECDSA", SAMLInput{EntityID: str("urn:app"), Encrypt: yes(), Certificate: str(ecPEM)}, map[string]string{"encrypt": "rsa_required"}},
		{"DER certificate", SAMLInput{EntityID: str("urn:app"), Encrypt: yes(), SignedRequests: yes(), Certificate: str(rsaDER),
			SLOURL: str("https://app.example.test/slo")}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := defaultSAML()
			fe := FieldErrors{}
			tc.in.clean(c, fe)
			if len(fe) != len(tc.want) {
				t.Fatalf("errors = %v, want %v", fe, tc.want)
			}
			for k, v := range tc.want {
				if fe[k] != v {
					t.Errorf("errors = %v, want %v", fe, tc.want)
				}
			}
			if len(fe) == 0 && tc.in.Certificate != nil {
				if !strings.HasPrefix(c.Certificate, "-----BEGIN CERTIFICATE-----") || c.CertificateSubject != "CN=app.example.test" || c.CertificateExpires == nil {
					t.Errorf("certificate = %q %q %v", c.Certificate, c.CertificateSubject, c.CertificateExpires)
				}
			}
		})
	}
}

func TestSessionIndex(t *testing.T) {
	a, b := sessionIndex("s1"), sessionIndex("s2")
	if a == b || a != sessionIndex("s1") || !strings.HasPrefix(a, "_") || strings.Contains(a, "s1") || len(a) != 41 {
		t.Errorf("indexes %q %q", a, b)
	}
}
