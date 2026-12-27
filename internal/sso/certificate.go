package sso

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// Certificate sign-in: the browser presents the certificate of a smart
// card or token (TLS client authentication) and its PIN unlocked the key.
// The card is something the user has and the PIN something they know:
// the sign-in is complete, no other factor is asked for.

// A certificate file (.p12) is something the user has, but it can be
// copied and its password guessed without limit: it counts as one factor
// only, like a password, and the second one is asked for as after a
// password.

// Methods of a certificate sign-in (amr, RFC 8176).
const (
	// MethodCertificate is a smart card or token: a second factor by itself.
	MethodCertificate = "sc"
	// MethodSoftwareKey is a certificate file: one factor.
	MethodSoftwareKey = "swk"
)

// Errors of the certificate sign-in.
var (
	// ErrCertificateDisabled: smart cards are off (or nothing verifies
	// certificates on this console).
	ErrCertificateDisabled = errors.New("sso: certificate sign-in is disabled")
	// ErrCertificateFailed: no certificate, or one that does not sign in.
	ErrCertificateFailed = errors.New("sso: certificate sign-in failed")
	// ErrCertificatePassword: the account must change its password, which
	// takes the form.
	ErrCertificatePassword = errors.New("sso: the password must be changed first")
)

// CertificateVerifier names the account behind a sign-in certificate
// (smartcard.Service.VerifyLogin) and whether its key is a file (software);
// it returns ErrCertificateDisabled or ErrCertificateFailed for the
// expected refusals.
type CertificateVerifier func(ctx context.Context, cert *x509.Certificate) (userID string, software bool, err error)

// SetCertificateVerifier enables the certificate sign-in.
func (s *Service) SetCertificateVerifier(v CertificateVerifier) { s.certVerify = v }

// CertificateSignIn reports whether certificates are checked here.
func (s *Service) CertificateSignIn() bool { return s.certVerify != nil }

// SignInCertificate opens a complete session from a certificate whose key
// the TLS handshake proved.
func (s *Service) SignInCertificate(ctx context.Context, cert *x509.Certificate, ip, ua string) (string, UserSession, error) {
	if _, err := s.enabled(ctx); err != nil {
		return "", UserSession{}, err
	}
	if s.certVerify == nil {
		return "", UserSession{}, ErrCertificateDisabled
	}
	if cert == nil {
		return "", UserSession{}, ErrCertificateFailed
	}
	id, software, err := s.certVerify(ctx, cert)
	if err != nil {
		if errors.Is(err, ErrCertificateFailed) {
			s.log.Info("sso: certificate sign-in refused", "reason", err.Error(), "ip", ip)
		}
		return "", UserSession{}, err
	}
	u, err := s.dir.User(ctx, id)
	if errors.Is(err, directory.ErrNotFound) {
		s.log.Info("sso: certificate sign-in refused", "reason", "unknown account", "ip", ip)
		return "", UserSession{}, ErrCertificateFailed
	}
	if err != nil {
		return "", UserSession{}, fmt.Errorf("load user: %w", err)
	}
	if !usable(u, s.now()) {
		s.recordSignIn(ctx, u, audit.Failure, "account_disabled")
		return "", UserSession{}, ErrAccountDisabled
	}
	if err := s.refuseService(ctx, u); err != nil {
		return "", UserSession{}, err
	}
	method := MethodCertificate
	if software {
		method = MethodSoftwareKey
	}
	tmp := UserSession{UserID: u.GUID, Methods: []string{method}, IP: ip, CreatedAt: s.now()}
	stage, ca, err := s.nextStage(ctx, u, tmp)
	if err != nil {
		return "", UserSession{}, err
	}
	if stage == StagePassword {
		return "", UserSession{}, ErrCertificatePassword
	}
	token, sess, err := s.newSession(ctx, u, stage, ip, ua, method)
	if err != nil {
		return "", UserSession{}, err
	}
	if stage == StageFull {
		s.recordSignInCA(ctx, u, audit.Success, "", tmp.Methods, ca)
	}
	return token, sess, nil
}

// strongMethod: a method that is a second factor by itself.
func strongMethod(methods []string) bool {
	for _, m := range methods {
		switch m {
		case MethodOTP, MethodRecovery, MethodCertificate, MethodPasskey, MethodTAP:
			return true
		}
	}
	return false
}
