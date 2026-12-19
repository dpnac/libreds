// Package smartcard manages the smart cards (PIV keys) used to log on to
// Windows and Linux: its own certificate authority (RSA, sealed with the
// master key, distinct from the console's TLS CA), the logon certificates
// written on the cards, the KDC certificates of the controllers (PKINIT),
// the revocation list and the life of each card (enrollment, suspension,
// renewal, revocation).
//
// The key pair is made on the card and the PIN never leaves the user's
// computer: libreds-cli sends a certificate request signed by the card.
// The PUK and the PIV management key it sets are random, kept sealed and
// never shown.
package smartcard

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/secretbox"
)

const (
	// CAName is the common name of the authority, also the name of its
	// objects in the directory (NTAuth, AIA, CDP): it must not change,
	// the certificates point to it.
	CAName = "LibreDS Smart Card CA"
	// caValidity is the life of the authority.
	caValidity = 20 * 365 * 24 * time.Hour
	caBits     = 3072
	// KDCValidity is the life of a KDC certificate.
	KDCValidity = 365 * 24 * time.Hour
	// KDCRenew is the time left under which the companion asks for a new KDC
	// certificate.
	KDCRenew = 30 * 24 * time.Hour
	// clockSkew backdates certificates for clocks running late.
	clockSkew = 5 * time.Minute
	// MaxCards is the number of cards a user may hold (not revoked).
	MaxCards = 5
)

// Errors.
var (
	// ErrDisabled: smart cards are not enabled.
	ErrDisabled = errors.New("smartcard: smart cards disabled")
	// ErrNotFound: no such card or enrollment.
	ErrNotFound = errors.New("smartcard: not found")
	// ErrBadRequest: the certificate request cannot be used.
	ErrBadRequest = errors.New("smartcard: invalid certificate request")
	// ErrState: the card or enrollment is not in a state that allows it.
	ErrState = errors.New("smartcard: not allowed in this state")
	// ErrAccount: the account cannot get a card (disabled, no UPN, built-in).
	ErrAccount = errors.New("smartcard: this account cannot get a smart card")
	// ErrTooMany: the user already holds MaxCards cards.
	ErrTooMany = errors.New("smartcard: too many cards")
	// ErrSelfEnroll: users may not enroll their own key.
	ErrSelfEnroll = errors.New("smartcard: self enrollment disabled")
	// ErrSelfUnblock: users may not unblock their own card.
	ErrSelfUnblock = errors.New("smartcard: self unblock disabled")
	// ErrToken: LibreDS keeps no PUK of a token (its middleware unblocks
	// it) nor of a file.
	ErrToken = errors.New("smartcard: no PUK kept for this card")
	// ErrFiles: certificate files are not allowed.
	ErrFiles = errors.New("smartcard: certificate files disabled")
)

// FieldErrors maps JSON fields to error codes.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

// Directory reads the accounts.
type Directory interface {
	User(ctx context.Context, id string) (directory.User, error)
}

// Settings of the smart cards.
type Settings struct {
	Enabled      bool       `json:"enabled"`
	ValidityDays int        `json:"validity_days"`
	SelfEnroll   bool       `json:"self_enroll"`
	SelfUnblock  bool       `json:"self_unblock"`
	AllowFiles   bool       `json:"allow_files"`
	CA           string     `json:"ca,omitempty"`        // PEM
	CASHA256     string     `json:"ca_sha256,omitempty"` // of the DER
	CANotAfter   *time.Time `json:"ca_not_after,omitempty"`
	CRLNumber    int64      `json:"crl_number"`
	CRLUpdatedAt *time.Time `json:"crl_updated_at,omitempty"`
	UpdatedAt    time.Time  `json:"updated_at"`
	UpdatedBy    string     `json:"updated_by,omitempty"`
}

// AuditView is what the audit records.
func (s Settings) AuditView() map[string]any {
	return map[string]any{"enabled": s.Enabled, "validity_days": s.ValidityDays, "self_enroll": s.SelfEnroll, "self_unblock": s.SelfUnblock,
		"allow_files": s.AllowFiles}
}

// SettingsInput changes the settings; nil fields are kept.
type SettingsInput struct {
	Enabled      *bool `json:"enabled"`
	ValidityDays *int  `json:"validity_days"`
	SelfEnroll   *bool `json:"self_enroll"`
	SelfUnblock  *bool `json:"self_unblock"`
	AllowFiles   *bool `json:"allow_files"`
}

// Service implements the smart cards.
type Service struct {
	pool *pgxpool.Pool
	box  *secretbox.Box
	now  func() time.Time
	// Dir reads the accounts (set by main, like radius.Service.Dir).
	Dir func(ctx context.Context) (Directory, error)
	// Domain returns the AD domain (DNS name), for the directory URLs in
	// the certificates.
	Domain func(ctx context.Context) (string, error)
	// Organization returns the organization's name, for the CA subject.
	Organization func(ctx context.Context) (string, error)
	// Publisher opens the directory to publish the authority and the CRL.
	Publisher func(ctx context.Context) (Publisher, error)
	pub       published
}

// New returns a Service.
func New(pool *pgxpool.Pool, box *secretbox.Box) *Service {
	return &Service{pool: pool, box: box, now: time.Now}
}

var caAD = []byte("smartcard-ca")

func readSettings(ctx context.Context, q db.Querier) (Settings, *x509.Certificate, error) {
	var st Settings
	var der []byte
	if err := q.QueryRow(ctx, `
SELECT enabled, validity_days, self_enroll, self_unblock, allow_files, ca_certificate, crl_number, crl_updated_at, updated_at, updated_by
FROM smartcard_settings`).Scan(&st.Enabled, &st.ValidityDays, &st.SelfEnroll, &st.SelfUnblock, &st.AllowFiles, &der, &st.CRLNumber, &st.CRLUpdatedAt,
		&st.UpdatedAt, &st.UpdatedBy); err != nil {
		return st, nil, fmt.Errorf("read smart card settings: %w", err)
	}
	if der == nil {
		return st, nil, nil
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return st, nil, fmt.Errorf("read smart card CA: %w", err)
	}
	st.CA = string(pemCert(der))
	st.CASHA256 = fmt.Sprintf("%x", sha256.Sum256(der))
	na := ca.NotAfter
	st.CANotAfter = &na
	return st, ca, nil
}

// Settings returns the settings and the authority's certificate.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	st, _, err := readSettings(ctx, s.pool)
	return st, err
}

// UpdateSettings changes the settings; enabling creates the authority the
// first time (it is kept when smart cards are disabled again).
func (s *Service) UpdateSettings(ctx context.Context, in SettingsInput) (Settings, error) {
	var after Settings
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, _, err := readSettings(ctx, tx)
		if err != nil {
			return err
		}
		after = before
		if in.Enabled != nil {
			after.Enabled = *in.Enabled
		}
		if in.ValidityDays != nil {
			if *in.ValidityDays < 30 || *in.ValidityDays > 1095 {
				return FieldErrors{"validity_days": "out_of_range"}
			}
			after.ValidityDays = *in.ValidityDays
		}
		if in.SelfEnroll != nil {
			after.SelfEnroll = *in.SelfEnroll
		}
		if in.SelfUnblock != nil {
			after.SelfUnblock = *in.SelfUnblock
		}
		if in.AllowFiles != nil {
			after.AllowFiles = *in.AllowFiles
		}
		if after.Enabled && before.CA == "" {
			if err := s.createCA(ctx, tx); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
UPDATE smartcard_settings SET enabled = $1, validity_days = $2, self_enroll = $3, self_unblock = $4, allow_files = $5, updated_at = now(),
    updated_by = $6`,
			after.Enabled, after.ValidityDays, after.SelfEnroll, after.SelfUnblock, after.AllowFiles, audit.ActorFrom(ctx).Name); err != nil {
			return fmt.Errorf("update smart card settings: %w", err)
		}
		if after, _, err = readSettings(ctx, tx); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "smartcard.settings_update", TargetType: "settings", TargetName: "smartcard",
			Before: before.AuditView(), After: after.AuditView()})
	})
	if err != nil {
		return Settings{}, err //nolint:wrapcheck // wrapped inside.
	}
	return after, nil
}

// createCA makes the authority: RSA 3072, valid 20 years, path length 0.
func (s *Service) createCA(ctx context.Context, tx pgx.Tx) error {
	if s.box == nil {
		return errors.New("smartcard: no key to seal the authority")
	}
	org := ""
	if s.Organization != nil {
		if o, err := s.Organization(ctx); err == nil {
			org = o
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, caBits)
	if err != nil {
		return fmt.Errorf("generate smart card CA key: %w", err)
	}
	now := s.now()
	subject := pkix.Name{CommonName: CAName}
	if org != "" {
		subject.Organization = []string{org}
	}
	ski := sha256.Sum256(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	tmpl := &x509.Certificate{
		SerialNumber:          newSerial(),
		Subject:               subject,
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski[:20],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create smart card CA: %w", err)
	}
	p8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("smart card CA key: %w", err)
	}
	sealed, err := s.box.Seal(p8, caAD)
	if err != nil {
		return fmt.Errorf("seal smart card CA key: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE smartcard_settings SET ca_certificate = $1, ca_key = $2, crl_dirty = true`, der, sealed); err != nil {
		return fmt.Errorf("store smart card CA: %w", err)
	}
	return nil
}

// authority opens the CA; it fails when smart cards are off unless evenOff.
func (s *Service) authority(ctx context.Context, q db.Querier, evenOff bool) (*x509.Certificate, crypto.Signer, Settings, error) {
	st, ca, err := readSettings(ctx, q)
	if err != nil {
		return nil, nil, st, err
	}
	if ca == nil || (!st.Enabled && !evenOff) {
		return nil, nil, st, ErrDisabled
	}
	var sealed []byte
	if err := q.QueryRow(ctx, `SELECT ca_key FROM smartcard_settings`).Scan(&sealed); err != nil {
		return nil, nil, st, fmt.Errorf("read smart card CA key: %w", err)
	}
	if s.box == nil {
		return nil, nil, st, errors.New("smartcard: no key to open the authority")
	}
	p8, err := s.box.Open(sealed, caAD)
	if err != nil {
		return nil, nil, st, fmt.Errorf("open smart card CA key: %w", err)
	}
	k, err := x509.ParsePKCS8PrivateKey(p8)
	if err != nil {
		return nil, nil, st, fmt.Errorf("read smart card CA key: %w", err)
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, nil, st, errors.New("smartcard: CA key cannot sign")
	}
	return ca, signer, st, nil
}

// CACertificate returns the authority's certificate (DER), nil when it
// was never created.
func (s *Service) CACertificate(ctx context.Context) ([]byte, error) {
	var der []byte
	if err := s.pool.QueryRow(ctx, `SELECT ca_certificate FROM smartcard_settings`).Scan(&der); err != nil {
		return nil, fmt.Errorf("read smart card CA: %w", err)
	}
	return der, nil
}

// newSerial returns a random positive 128-bit serial number.
func newSerial() *big.Int {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[0] &= 0x7f
	b[0] |= 0x40 // never shorter: stable hexadecimal width
	return new(big.Int).SetBytes(b)
}

func serialHex(n *big.Int) string { return fmt.Sprintf("%x", n) }
