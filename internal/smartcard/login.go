package smartcard

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"

	"github.com/dpnac/libreds/internal/dcproto"
)

// ErrLoginRefused is returned for a certificate that does not sign in:
// not from the authority, expired, of a card that is not active, or not
// the certificate the card was given.
var ErrLoginRefused = errors.New("smartcard: certificate refused")

// LoginCard is the card behind a sign-in certificate.
type LoginCard struct {
	CardID string
	UserID string // objectGUID of the account
	Login  string
	UPN    string
	Kind   string // piv, token or file
}

// VerifyLogin checks a certificate presented in a TLS handshake (the
// handshake proved the private key): issued by the smart card authority
// for client authentication, valid now, and exactly the certificate of an
// active card. The card names the account; the certificate's UPN must
// still be the one it was issued for. KDC certificates, signed by the same
// authority, belong to no card and are refused.
func (s *Service) VerifyLogin(ctx context.Context, cert *x509.Certificate) (LoginCard, error) {
	st, ca, err := readSettings(ctx, s.pool)
	if err != nil {
		return LoginCard{}, err
	}
	if !st.Enabled || ca == nil {
		return LoginCard{}, ErrDisabled
	}
	if cert == nil {
		return LoginCard{}, ErrLoginRefused
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots: roots, CurrentTime: s.now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return LoginCard{}, fmt.Errorf("%w: %w", ErrLoginRefused, err)
	}
	upn := CertUPN(cert)
	var der []byte
	c, err := scanCardWith(s.pool.QueryRow(ctx, `SELECT `+cardCols+`, certificate FROM smartcards WHERE cert_serial = $1`,
		serialHex(cert.SerialNumber)), &der)
	if errors.Is(err, ErrNotFound) {
		return LoginCard{}, fmt.Errorf("%w: unknown certificate", ErrLoginRefused)
	}
	if err != nil {
		return LoginCard{}, err
	}
	if !bytes.Equal(der, cert.Raw) {
		return LoginCard{}, fmt.Errorf("%w: not the card's certificate", ErrLoginRefused)
	}
	if c.Status != StatusActive {
		return LoginCard{}, fmt.Errorf("%w: card %s", ErrLoginRefused, c.Status)
	}
	var revoked bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM smartcard_revoked WHERE serial = $1)`, c.CertSerial).Scan(&revoked); err != nil {
		return LoginCard{}, fmt.Errorf("read revocations: %w", err)
	}
	if revoked {
		return LoginCard{}, fmt.Errorf("%w: revoked", ErrLoginRefused)
	}
	// A file's certificate holds no UPN: the exact certificate names it.
	if c.CardKind != KindFile && (upn == "" || !strings.EqualFold(upn, c.UPN)) {
		return LoginCard{}, fmt.Errorf("%w: UPN missing or changed", ErrLoginRefused)
	}
	return LoginCard{CardID: c.ID, UserID: c.UserID, Login: c.Login, UPN: c.UPN, Kind: c.CardKind}, nil
}

// LoginCA returns the authority whose certificates sign in (nil when
// smart cards are off), for the list of authorities a TLS server sends.
func (s *Service) LoginCA(ctx context.Context) (*x509.Certificate, error) {
	st, ca, err := readSettings(ctx, s.pool)
	if err != nil || !st.Enabled {
		return nil, err
	}
	return ca, nil
}

// RADIUSCertificates returns the smart card authority (PEM) and the
// current certificates of the active cards, for EAP-TLS; nothing when
// smart cards are off.
func (s *Service) RADIUSCertificates(ctx context.Context) (string, []dcproto.RADIUSCertificate, error) {
	st, ca, err := readSettings(ctx, s.pool)
	if err != nil || !st.Enabled || ca == nil {
		return "", nil, err
	}
	rows, err := s.pool.Query(ctx, `
SELECT cert_serial, login FROM smartcards
WHERE status = 'active' AND cert_serial <> '' AND (not_after IS NULL OR not_after > $1)
ORDER BY cert_serial`, s.now())
	if err != nil {
		return "", nil, fmt.Errorf("read smart cards: %w", err)
	}
	defer rows.Close()
	certs := []dcproto.RADIUSCertificate{}
	for rows.Next() {
		var c dcproto.RADIUSCertificate
		if err := rows.Scan(&c.Serial, &c.Login); err != nil {
			return "", nil, fmt.Errorf("read smart cards: %w", err)
		}
		c.Serial, c.Login = dcproto.CertificateSerial(c.Serial), strings.ToLower(c.Login)
		if c.Serial != "" {
			certs = append(certs, c)
		}
	}
	if err := rows.Err(); err != nil {
		return "", nil, fmt.Errorf("read smart cards: %w", err)
	}
	return string(pemCert(ca.Raw)), certs, nil
}
