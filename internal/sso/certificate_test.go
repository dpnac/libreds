package sso

import (
	"context"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/testdb"
)

func TestSignInCertificate(t *testing.T) {
	pool := testdb.New(t)
	dir := newFakeDir()
	s := newService(t, pool, nil, dir)
	ctx := context.Background()
	u := dir.add("c.bernard", "Mot-de-passe-1")
	// The verifier stands for smartcard.VerifyLogin: serial 1 is the
	// user's card, 100 their certificate file, anything else is refused.
	cards := map[int64]string{1: u.GUID, 2: "00000000-0000-0000-0000-00000000dead", 100: u.GUID}
	cert := func(n int64) *x509.Certificate { return &x509.Certificate{SerialNumber: big.NewInt(n)} }

	if _, _, err := s.SignInCertificate(ctx, cert(1), "192.0.2.10", "test"); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("SSO off: %v", err)
	}
	enable(t, s, true)
	if s.CertificateSignIn() {
		t.Fatal("certificate sign-in without a verifier")
	}
	if _, _, err := s.SignInCertificate(ctx, cert(1), "192.0.2.10", "test"); !errors.Is(err, ErrCertificateDisabled) {
		t.Fatalf("no verifier: %v", err)
	}
	s.SetCertificateVerifier(func(_ context.Context, c *x509.Certificate) (string, bool, error) {
		if id, ok := cards[c.SerialNumber.Int64()]; ok {
			return id, c.SerialNumber.Int64() >= 100, nil
		}
		return "", false, ErrCertificateFailed
	})
	if _, _, err := s.SignInCertificate(ctx, nil, "192.0.2.10", "test"); !errors.Is(err, ErrCertificateFailed) {
		t.Fatalf("no certificate: %v", err)
	}
	if _, _, err := s.SignInCertificate(ctx, cert(9), "192.0.2.10", "test"); !errors.Is(err, ErrCertificateFailed) {
		t.Fatalf("unknown card: %v", err)
	}
	if _, _, err := s.SignInCertificate(ctx, cert(2), "192.0.2.10", "test"); !errors.Is(err, ErrCertificateFailed) {
		t.Fatalf("card of a deleted account: %v", err)
	}

	// MFA is required and the user has no authenticator app: the card is
	// the second factor, the session is complete.
	token, sess, err := s.SignInCertificate(ctx, cert(1), "192.0.2.10", "test")
	if err != nil || sess.Stage != StageFull || !slices.Equal(sess.Methods, []string{MethodCertificate}) {
		t.Fatalf("sign-in = %+v, %v", sess, err)
	}
	if got, err := s.Authenticate(ctx, token); err != nil || got.UserID != u.GUID {
		t.Fatalf("authenticate = %+v, %v", got, err)
	}

	// A certificate file is one factor: with MFA required and no
	// authenticator app, the app is to be set up first.
	if _, sess, err := s.SignInCertificate(ctx, cert(100), "192.0.2.10", "test"); err != nil || sess.Stage != StageEnroll ||
		!slices.Equal(sess.Methods, []string{MethodSoftwareKey}) {
		t.Fatalf("file without TOTP = %+v, %v", sess, err)
	}

	// With an authenticator app, no code is asked for either.
	if _, err := pool.Exec(ctx, `INSERT INTO user_mfa (user_id, user_login, totp_secret, totp_enabled) VALUES ($1, 'c.bernard', '\x00', true)`, u.GUID); err != nil {
		t.Fatalf("mfa row: %v", err)
	}
	if _, sess, err := s.SignInCertificate(ctx, cert(1), "192.0.2.10", "test"); err != nil || sess.Stage != StageFull {
		t.Fatalf("with TOTP = %+v, %v", sess, err)
	}
	// ... but after a file, the code is.
	if _, sess, err := s.SignInCertificate(ctx, cert(100), "192.0.2.10", "test"); err != nil || sess.Stage != StageMFA {
		t.Fatalf("file with TOTP = %+v, %v", sess, err)
	}

	// An account that must change its password uses the form.
	dir.set(u.GUID, func(u *directory.User) { u.MustChangePassword = true })
	if _, _, err := s.SignInCertificate(ctx, cert(1), "192.0.2.10", "test"); !errors.Is(err, ErrCertificatePassword) {
		t.Fatalf("password to change: %v", err)
	}
	dir.set(u.GUID, func(u *directory.User) { u.MustChangePassword = false; u.Enabled = false })
	if _, _, err := s.SignInCertificate(ctx, cert(1), "192.0.2.10", "test"); !errors.Is(err, ErrAccountDisabled) {
		t.Fatalf("disabled account: %v", err)
	}
	if !strongMethod([]string{MethodKerberos, MethodCertificate}) || strongMethod([]string{MethodPassword, MethodKerberos}) ||
		strongMethod([]string{MethodSoftwareKey}) {
		t.Fatal("strongMethod")
	}
}
