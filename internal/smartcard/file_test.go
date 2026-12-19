package smartcard

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/directory"
)

func TestFileCertificate(t *testing.T) {
	s, dir := newService(t)
	ctx := context.Background()
	enable(t, s)
	u := dir[userGUID]
	u.Mail = "claire.bernard@entreprise.fr"
	dir[userGUID] = u
	days := 1095
	if _, err := s.UpdateSettings(ctx, SettingsInput{ValidityDays: &days}); err != nil {
		t.Fatal(err)
	}

	// Off by default; a refusal does not use the code.
	e, err := s.NewEnrollment(ctx, userGUID, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Begin(ctx, e.Code, CardInfo{Kind: KindFile, Serial: "p12-0011223344556677"}); !errors.Is(err, ErrFiles) {
		t.Fatalf("files off: %v", err)
	}
	on := true
	if st, err := s.UpdateSettings(ctx, SettingsInput{AllowFiles: &on}); err != nil || !st.AllowFiles {
		t.Fatalf("allow files: %+v, %v", st, err)
	}
	b, err := s.Begin(ctx, e.Code, CardInfo{Kind: KindFile, Serial: "p12-0011223344556677", Model: "Fichier .p12"})
	if err != nil || b.PUK != "" || b.ManagementKey != "" || b.Renewal {
		t.Fatalf("begin = %+v, %v", b, err)
	}
	csr, _ := request(t, 3072)
	is, err := s.Issue(ctx, b.Secret, csr)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parsePEMCert(is.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	// No way to open a session: no UPN, no SID, no smart card logon.
	if CertUPN(c) != "" || len(c.UnknownExtKeyUsage) != 0 {
		t.Fatalf("file certificate maps to an account: UPN %q, usages %v", CertUPN(c), c.UnknownExtKeyUsage)
	}
	for _, e := range c.Extensions {
		if e.Id.Equal(oidNTDSCASecurity) {
			t.Fatal("SID extension in a file certificate")
		}
	}
	if !slices.Equal(c.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageEmailProtection}) ||
		!slices.Equal(c.EmailAddresses, []string{"claire.bernard@entreprise.fr"}) || c.Subject.CommonName != "Claire Bernard" {
		t.Fatalf("certificate: usages %v, mail %v, cn %q", c.ExtKeyUsage, c.EmailAddresses, c.Subject.CommonName)
	}
	if d := c.NotAfter.Sub(c.NotBefore); d > FileMaxValidity+time.Hour {
		t.Fatalf("validity = %v", d)
	}
	if is.Card.CardKind != KindFile || is.Card.Status != StatusActive {
		t.Fatalf("card = %+v", is.Card)
	}

	// It signs in (by the exact certificate) as a file.
	lc, err := s.VerifyLogin(ctx, c)
	if err != nil || lc.Kind != KindFile || lc.UserID != userGUID {
		t.Fatalf("login = %+v, %v", lc, err)
	}
	// It is listed for EAP-TLS.
	_, certs, err := s.RADIUSCertificates(ctx)
	if err != nil || len(certs) != 1 || certs[0].Login != "claire.bernard" {
		t.Fatalf("RADIUS certificates = %v, %v", certs, err)
	}
	// No PUK to unblock.
	if _, err := s.NewUnblock(ctx, is.Card.ID, false); !errors.Is(err, ErrToken) {
		t.Fatalf("unblock a file: %v", err)
	}

	// Renewal: a new key in a new file, same entry, the former certificate
	// superseded; a card cannot take its place.
	e, err = s.NewEnrollment(ctx, userGUID, is.Card.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Begin(ctx, e.Code, CardInfo{Kind: KindPIV, Serial: "12345678"}); !errors.Is(err, ErrCardInUse) {
		t.Fatalf("file renewed as a card: %v", err)
	}
	b2, err := s.Begin(ctx, e.Code, CardInfo{Kind: KindFile, Serial: "p12-8899aabbccddeeff", Model: "Fichier .p12"})
	if err != nil || !b2.Renewal {
		t.Fatalf("renewal = %+v, %v", b2, err)
	}
	csr2, _ := request(t, 3072)
	is2, err := s.Issue(ctx, b2.Secret, csr2)
	if err != nil || is2.Card.ID != is.Card.ID || is2.Card.CardSerial != "p12-8899aabbccddeeff" || is2.Card.CertSerial == is.Card.CertSerial {
		t.Fatalf("renewed = %+v, %v", is2.Card, err)
	}
	if _, err := s.VerifyLogin(ctx, c); !errors.Is(err, ErrLoginRefused) {
		t.Fatalf("former file certificate: %v", err)
	}

	// Without an e-mail address: client authentication only.
	dir[otherGUID] = directory.User{GUID: otherGUID, Login: "hugo.roux", UPN: "hugo.roux@entreprise.fr", Enabled: true}
	e, err = s.NewEnrollment(ctx, otherGUID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	b3, err := s.Begin(ctx, e.Code, CardInfo{Kind: KindFile, Serial: "p12-0102030405060708"})
	if err != nil {
		t.Fatal(err)
	}
	csr3, _ := request(t, 2048)
	is3, err := s.Issue(ctx, b3.Secret, csr3)
	if err != nil {
		t.Fatal(err)
	}
	c3, _ := parsePEMCert(is3.Certificate)
	if !slices.Equal(c3.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) || len(c3.EmailAddresses) != 0 || c3.Subject.CommonName != "hugo.roux" {
		t.Fatalf("certificate without mail: %v %v %q", c3.ExtKeyUsage, c3.EmailAddresses, c3.Subject.CommonName)
	}
}
