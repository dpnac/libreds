package smartcard

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestVerifyLogin(t *testing.T) {
	s, _ := newService(t)
	ctx := context.Background()
	if _, err := s.VerifyLogin(ctx, &x509.Certificate{}); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	if ca, err := s.LoginCA(ctx); err != nil || ca != nil {
		t.Fatalf("LoginCA while off = %v, %v", ca, err)
	}
	enable(t, s)
	_, is := enroll(t, s, userGUID, "", "11111111")
	cert, err := parsePEMCert(is.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.VerifyLogin(ctx, cert)
	if err != nil || got.UserID != userGUID || got.Login != "claire.bernard" || got.CardID != is.Card.ID || got.Kind != KindPIV {
		t.Fatalf("VerifyLogin = %+v, %v", got, err)
	}
	if ca, err := s.LoginCA(ctx); err != nil || ca == nil || ca.Subject.CommonName != "LibreDS Smart Card CA" {
		t.Fatalf("LoginCA = %v, %v", ca, err)
	}

	// A suspended card does not sign in; resumed, it does again.
	if _, err := s.Suspend(ctx, is.Card.ID, "lost"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyLogin(ctx, cert); !errors.Is(err, ErrLoginRefused) {
		t.Fatalf("suspended: %v", err)
	}
	if _, err := s.Resume(ctx, is.Card.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyLogin(ctx, cert); err != nil {
		t.Fatalf("resumed: %v", err)
	}

	// Expired.
	now := s.now
	s.now = func() time.Time { return cert.NotAfter.Add(time.Hour) }
	if _, err := s.VerifyLogin(ctx, cert); !errors.Is(err, ErrLoginRefused) {
		t.Fatalf("expired: %v", err)
	}
	s.now = now

	// Another authority, same serial and names: refused.
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tpl := *cert
	tpl.Raw, tpl.RawTBSCertificate, tpl.Signature = nil, nil, nil
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "LibreDS Smart Card CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, cert.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	forged, _ := x509.ParseCertificate(der)
	if _, err := s.VerifyLogin(ctx, forged); !errors.Is(err, ErrLoginRefused) {
		t.Fatalf("other authority: %v", err)
	}

	// The card renewed: the former certificate no longer signs in.
	_, renewed := enroll(t, s, userGUID, is.Card.ID, "11111111")
	if _, err := s.VerifyLogin(ctx, cert); !errors.Is(err, ErrLoginRefused) {
		t.Fatalf("former certificate: %v", err)
	}
	cert2, _ := parsePEMCert(renewed.Certificate)
	if _, err := s.VerifyLogin(ctx, cert2); err != nil {
		t.Fatalf("renewed: %v", err)
	}
	if _, err := s.Revoke(ctx, renewed.Card.ID, ReasonKeyCompromise); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyLogin(ctx, cert2); !errors.Is(err, ErrLoginRefused) {
		t.Fatalf("revoked: %v", err)
	}

	// A controller's KDC certificate (same authority, client
	// authentication too) belongs to no card.
	if _, err := s.pool.Exec(ctx, `INSERT INTO domain_controllers (id, hostname, role, address) VALUES ('00000000-0000-0000-0000-000000000001', 'dc1', 'primary', '192.0.2.1')`); err != nil {
		t.Fatal(err)
	}
	csr, _ := request(t, 2048)
	kdcPEM, _, err := s.KDCCertificate(ctx, "00000000-0000-0000-0000-000000000001", "dc1.entreprise.lan", "entreprise.lan", csr)
	if err != nil {
		t.Fatal(err)
	}
	kdc, _ := parsePEMCert(kdcPEM)
	if _, err := s.VerifyLogin(ctx, kdc); !errors.Is(err, ErrLoginRefused) {
		t.Fatalf("KDC certificate: %v", err)
	}
}

func TestRADIUSCertificates(t *testing.T) {
	s, _ := newService(t)
	ctx := context.Background()
	if ca, certs, err := s.RADIUSCertificates(ctx); err != nil || ca != "" || certs != nil {
		t.Fatalf("off = %q %v %v", ca, certs, err)
	}
	enable(t, s)
	_, is := enroll(t, s, userGUID, "", "11111111")
	cert, err := parsePEMCert(is.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	ca, certs, err := s.RADIUSCertificates(ctx)
	if err != nil || ca == "" || len(certs) != 1 || certs[0].Login != "claire.bernard" || certs[0].Serial != cert.SerialNumber.Text(16) {
		t.Fatalf("on = %v %v", certs, err)
	}
	// Suspended: no longer listed.
	if _, err := s.Suspend(ctx, is.Card.ID, "lost"); err != nil {
		t.Fatal(err)
	}
	if _, certs, err := s.RADIUSCertificates(ctx); err != nil || len(certs) != 0 {
		t.Fatalf("suspended = %v %v", certs, err)
	}
}
