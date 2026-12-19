package smartcard

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/directory"
)

const (
	// EnrollmentTTL is how long an enrollment code may be used.
	EnrollmentTTL = 15 * time.Minute
	// codeAlphabet has no look-alike characters (0/O, 1/I/L).
	codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	codeLen      = 12
	secretPrefix = "lds_scs_" //nolint:gosec // G101: prefix of generated secrets, not a credential.
	// ManagementKeyLen is the PIV management key: 24 bytes (3DES or
	// AES-192, as the card announces).
	ManagementKeyLen = 24
)

// ErrCardInUse is returned when the card is already enrolled and not
// revoked (or is not the card being renewed).
var ErrCardInUse = errors.New("smartcard: card already enrolled")

// Enrollment is an enrollment code, shown once.
type Enrollment struct {
	ID        string    `json:"id"`
	Code      string    `json:"code"`
	Login     string    `json:"login"`
	Renewal   bool      `json:"renewal"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Kinds of cards.
const (
	// KindPIV is a PIV card libreds-cli drives itself: LibreDS keeps its
	// PUK and management key.
	KindPIV = "piv"
	// KindToken is a card driven through its middleware (Windows smart
	// card key storage provider, PKCS#11): LibreDS keeps no secret of it.
	KindToken = "token"
	// KindFile is a certificate file (.p12) libreds-cli writes, for
	// secondary uses only: its certificate opens no Windows or Linux
	// session. Allowed by the allow_files setting.
	KindFile = "file"
	// FileMaxValidity caps the life of a file's certificate.
	FileMaxValidity = 365 * 24 * time.Hour
)

// CardInfo describes the card libreds-cli found.
type CardInfo struct {
	Kind    string `json:"kind"` // piv (default) or token
	Serial  string `json:"serial"`
	Model   string `json:"model"`
	Version string `json:"version"`
	// Certificate is the LibreDS certificate found on a token (PEM): the
	// token's identifier may differ from one middleware to another, so a
	// renewal also recognizes the card by it.
	Certificate string `json:"certificate,omitempty"`
}

// Begun is what libreds-cli gets when it starts an enrollment: the
// session secret for the next call, the account, and the PIV secrets to
// set on a new card (the current ones on a renewal; no PUK then). A
// token gets no secret.
type Begun struct {
	Secret        string `json:"secret"`
	Login         string `json:"login"`
	UPN           string `json:"upn"`
	DisplayName   string `json:"display_name"`
	Renewal       bool   `json:"renewal"`
	PUK           string `json:"puk,omitempty"`
	ManagementKey string `json:"management_key,omitempty"` // hexadecimal
}

// Issued is the certificate to write in the card's PIV authentication
// slot (9A).
type Issued struct {
	Certificate string `json:"certificate"` // PEM
	CA          string `json:"ca"`          // PEM
	Card        Card   `json:"card"`
}

func hashSecret(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

// NormalizeCode upper-cases a code and drops spaces and dashes.
func NormalizeCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		if r != '-' && r != ' ' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func newCode() (string, error) {
	var b strings.Builder
	max := big.NewInt(int64(len(codeAlphabet)))
	for i := range codeLen {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("enrollment code: %w", err)
		}
		b.WriteByte(codeAlphabet[n.Int64()])
	}
	return b.String(), nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// newPUK returns 8 random digits.
func newPUK() (string, error) {
	var b strings.Builder
	for range 8 {
		n, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return "", fmt.Errorf("PUK: %w", err)
		}
		b.WriteByte("0123456789"[n.Int64()])
	}
	return b.String(), nil
}

func pukAD(id string) []byte  { return []byte("smartcard-puk:" + id) }
func mgmtAD(id string) []byte { return []byte("smartcard-mgmt:" + id) }

// account reads a user and checks it may hold a card.
func (s *Service) account(ctx context.Context, userID string) (directory.User, error) {
	if s.Dir == nil {
		return directory.User{}, errors.New("smartcard: no directory")
	}
	d, err := s.Dir(ctx)
	if err != nil {
		return directory.User{}, err
	}
	u, err := d.User(ctx, userID)
	if errors.Is(err, directory.ErrNotFound) {
		return u, ErrNotFound
	}
	if err != nil {
		return u, fmt.Errorf("read account: %w", err)
	}
	if !u.Enabled || u.Builtin || u.UPN == "" {
		return u, ErrAccount
	}
	return u, nil
}

// NewEnrollment makes a one-time code for libreds-cli: for a new card of
// the user, or to renew one of its cards (renewCard). self: asked by the
// user in Mon espace (allowed by the self_enroll setting).
func (s *Service) NewEnrollment(ctx context.Context, userID, renewCard string, self bool) (Enrollment, error) {
	st, _, err := readSettings(ctx, s.pool)
	if err != nil {
		return Enrollment{}, err
	}
	if !st.Enabled || st.CA == "" {
		return Enrollment{}, ErrDisabled
	}
	if self && !st.SelfEnroll {
		return Enrollment{}, ErrSelfEnroll
	}
	u, err := s.account(ctx, userID)
	if err != nil {
		return Enrollment{}, err
	}
	code, err := newCode()
	if err != nil {
		return Enrollment{}, err
	}
	id, err := randomHex(8)
	if err != nil {
		return Enrollment{}, err
	}
	e := Enrollment{ID: id, Code: code, Login: u.Login, Renewal: renewCard != "", ExpiresAt: s.now().Add(EnrollmentTTL)}
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM smartcard_enrollments WHERE expires_at < now() - interval '1 day'`); err != nil {
			return fmt.Errorf("prune smart card enrollments: %w", err)
		}
		if renewCard != "" {
			c, err := getCard(ctx, tx, renewCard)
			if err != nil {
				return err
			}
			if c.UserID != u.GUID {
				return ErrNotFound
			}
			if c.Status != StatusActive {
				return ErrState
			}
		} else {
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM smartcards WHERE user_id = $1 AND status IN ('active', 'suspended')`, u.GUID).Scan(&n); err != nil {
				return fmt.Errorf("count smart cards: %w", err)
			}
			if n >= MaxCards {
				return ErrTooMany
			}
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO smartcard_enrollments (id, code_hash, user_id, login, card_id, created_by, self, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			id, hashSecret(NormalizeCode(code)), u.GUID, u.Login, nullUUID(renewCard), audit.ActorFrom(ctx).Name, self, e.ExpiresAt); err != nil {
			return fmt.Errorf("create smart card enrollment: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "smartcard.enrollment_create", TargetType: "user", TargetID: u.GUID, TargetName: u.Login,
			After: map[string]any{"enrollment": id, "renewal": e.Renewal, "self": self, "card": renewCard}})
	})
	if err != nil {
		return Enrollment{}, err //nolint:wrapcheck // wrapped inside.
	}
	return e, nil
}

// Begin starts an enrollment with its code (once): libreds-cli announces
// the card and gets the secrets to set on it.
func (s *Service) Begin(ctx context.Context, code string, info CardInfo) (Begun, error) {
	info.Serial, info.Model, info.Version = clean(info.Serial, 32), clean(info.Model, 64), clean(info.Version, 32)
	if info.Serial == "" {
		return Begun{}, FieldErrors{"serial": "required"}
	}
	switch info.Kind {
	case "":
		info.Kind = KindPIV
	case KindPIV, KindToken, KindFile:
	default:
		return Begun{}, FieldErrors{"kind": "invalid"}
	}
	var presented []byte
	if info.Certificate != "" {
		block, _ := pem.Decode([]byte(info.Certificate))
		if block == nil || block.Type != "CERTIFICATE" {
			return Begun{}, FieldErrors{"certificate": "invalid"}
		}
		presented = block.Bytes
	}
	var out Begun
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var id, userID, cardID string
		var renew *string
		var reused bool
		err := tx.QueryRow(ctx, `
SELECT id, user_id, card_id::text FROM smartcard_enrollments
WHERE code_hash = $1 AND purpose = 'enroll' AND status = 'new' AND expires_at > now() FOR UPDATE`, hashSecret(NormalizeCode(code))).Scan(&id, &userID, &renew)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read smart card enrollment: %w", err)
		}
		_, _, st, err := s.authority(ctx, tx, false)
		if err != nil {
			return err
		}
		if info.Kind == KindFile && !st.AllowFiles {
			return ErrFiles
		}
		u, err := s.account(ctx, userID)
		if err != nil {
			return err
		}
		out = Begun{Login: u.Login, UPN: u.UPN, DisplayName: u.DisplayName}
		var other string
		err = tx.QueryRow(ctx, `SELECT id FROM smartcards WHERE card_kind = $1 AND card_serial = $2 AND status IN ('active', 'suspended') LIMIT 1`,
			info.Kind, info.Serial).Scan(&other)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("read smart cards: %w", err)
		}
		if renew != nil {
			c, err := getCard(ctx, tx, *renew)
			if err != nil {
				return err
			}
			if c.Status != StatusActive || c.UserID != u.GUID {
				return ErrState
			}
			if c.CardKind != info.Kind {
				return ErrCardInUse
			}
			if info.Kind == KindToken {
				var der []byte
				if err := tx.QueryRow(ctx, `SELECT certificate FROM smartcards WHERE id = $1`, c.ID).Scan(&der); err != nil {
					return fmt.Errorf("read smart card: %w", err)
				}
				if c.CardSerial != info.Serial && (presented == nil || !bytes.Equal(presented, der)) {
					return ErrCardInUse
				}
				cardID, out.Renewal = c.ID, true
			} else if info.Kind == KindFile {
				// A new key in a new file: nothing to recognize.
				cardID, out.Renewal = c.ID, true
			} else if c.CardSerial != info.Serial {
				return ErrCardInUse
			}
		}
		if renew != nil && info.Kind == KindPIV {
			var sealed []byte
			if err := tx.QueryRow(ctx, `SELECT management_key FROM smartcards WHERE id = $1`, *renew).Scan(&sealed); err != nil {
				return fmt.Errorf("read smart card: %w", err)
			}
			mk, err := s.box.Open(sealed, mgmtAD(*renew))
			if err != nil {
				return fmt.Errorf("open smart card management key: %w", err)
			}
			cardID, out.Renewal, out.ManagementKey = *renew, true, string(mk)
		}
		if renew != nil {
			if _, err := tx.Exec(ctx, `
UPDATE smartcards SET card_model = $2, card_version = $3, card_serial = CASE WHEN card_kind = 'file' THEN $4 ELSE card_serial END,
    updated_at = now() WHERE id = $1`,
				cardID, info.Model, info.Version, info.Serial); err != nil {
				return fmt.Errorf("update smart card: %w", err)
			}
		} else if info.Kind == KindToken || info.Kind == KindFile {
			if other != "" {
				return ErrCardInUse
			}
			if err := tx.QueryRow(ctx, `
INSERT INTO smartcards (user_id, login, upn, card_kind, card_serial, card_model, card_version, enrolled_by)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`, u.GUID, u.Login, u.UPN, info.Kind, info.Serial, info.Model, info.Version,
				audit.ActorFrom(ctx).Name).Scan(&cardID); err != nil {
				return fmt.Errorf("create smart card: %w", err)
			}
		} else {
			if other != "" {
				return ErrCardInUse
			}
			if out.PUK, out.ManagementKey, reused, err = s.previousSecrets(ctx, tx, info.Serial); err != nil {
				return err
			}
			if !reused {
				if out.PUK, err = newPUK(); err != nil {
					return err
				}
				if out.ManagementKey, err = randomHex(ManagementKeyLen); err != nil {
					return err
				}
			}
			if err := tx.QueryRow(ctx, `
INSERT INTO smartcards (user_id, login, upn, card_serial, card_model, card_version, enrolled_by)
VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`, u.GUID, u.Login, u.UPN, info.Serial, info.Model, info.Version, audit.ActorFrom(ctx).Name).
				Scan(&cardID); err != nil {
				return fmt.Errorf("create smart card: %w", err)
			}
			sealedPUK, err := s.box.Seal([]byte(out.PUK), pukAD(cardID))
			if err != nil {
				return fmt.Errorf("seal PUK: %w", err)
			}
			sealedMK, err := s.box.Seal([]byte(out.ManagementKey), mgmtAD(cardID))
			if err != nil {
				return fmt.Errorf("seal management key: %w", err)
			}
			if _, err := tx.Exec(ctx, `UPDATE smartcards SET puk = $2, management_key = $3 WHERE id = $1`, cardID, sealedPUK, sealedMK); err != nil {
				return fmt.Errorf("store smart card secrets: %w", err)
			}
		}
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			return fmt.Errorf("enrollment secret: %w", err)
		}
		out.Secret = secretPrefix + base64.RawURLEncoding.EncodeToString(raw)
		if _, err := tx.Exec(ctx, `UPDATE smartcard_enrollments SET status = 'started', secret_hash = $2, card_id = $3 WHERE id = $1`,
			id, hashSecret(out.Secret), cardID); err != nil {
			return fmt.Errorf("start smart card enrollment: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "smartcard.enrollment_begin", TargetType: "smartcard", TargetID: cardID, TargetName: u.Login,
			After: map[string]any{"enrollment": id, "renewal": out.Renewal, "card_kind": info.Kind, "card_serial": info.Serial,
				"card_model": info.Model, "secrets_reused": reused}})
	})
	if err != nil {
		return Begun{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

// previousSecrets returns the PUK and management key LibreDS set on a
// card before (an enrollment that did not finish, or a revoked card
// given again): the card still has them.
func (s *Service) previousSecrets(ctx context.Context, tx pgx.Tx, serial string) (puk, mgmt string, found bool, err error) {
	var id string
	var sealedPUK, sealedMK []byte
	err = tx.QueryRow(ctx, `
SELECT id, puk, management_key FROM smartcards
WHERE card_kind = 'piv' AND card_serial = $1 AND status IN ('pending', 'revoked') AND puk IS NOT NULL AND management_key IS NOT NULL
ORDER BY updated_at DESC LIMIT 1`, serial).Scan(&id, &sealedPUK, &sealedMK)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, fmt.Errorf("read smart cards: %w", err)
	}
	p, err := s.box.Open(sealedPUK, pukAD(id))
	if err != nil {
		return "", "", false, fmt.Errorf("open smart card PUK: %w", err)
	}
	m, err := s.box.Open(sealedMK, mgmtAD(id))
	if err != nil {
		return "", "", false, fmt.Errorf("open smart card management key: %w", err)
	}
	return string(p), string(m), true, nil
}

// Issue signs the logon certificate for the key made on the card (the
// request is signed by it) and ends the enrollment. On a renewal the
// previous certificate is revoked (superseded): the card's key is new.
func (s *Service) Issue(ctx context.Context, secret string, csrData []byte) (Issued, error) {
	csr, err := ParseRequest(csrData)
	if err != nil {
		return Issued{}, err
	}
	var out Issued
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var id, userID, cardID string
		err := tx.QueryRow(ctx, `
SELECT id, user_id, card_id::text FROM smartcard_enrollments
WHERE secret_hash = $1 AND purpose = 'enroll' AND status = 'started' AND expires_at > now() FOR UPDATE`, hashSecret(secret)).Scan(&id, &userID, &cardID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read smart card enrollment: %w", err)
		}
		ca, key, st, err := s.authority(ctx, tx, false)
		if err != nil {
			return err
		}
		u, err := s.account(ctx, userID)
		if err != nil {
			return err
		}
		before, err := getCard(ctx, tx, cardID)
		if err != nil {
			return err
		}
		domain := ""
		if s.Domain != nil {
			if domain, err = s.Domain(ctx); err != nil {
				return fmt.Errorf("smartcard: domain: %w", err)
			}
		}
		tmpl, err := userTemplate(UserCertRequest{Login: u.Login, UPN: u.UPN, SID: u.SID, DisplayName: u.DisplayName, Domain: domain,
			Mail: u.Mail, File: before.CardKind == KindFile, PublicKey: csr.PublicKey,
			Validity: time.Duration(st.ValidityDays) * 24 * time.Hour}, s.now(), ca.NotAfter)
		if err != nil {
			return err
		}
		der, err := sign(tmpl, ca, csr.PublicKey, key)
		if err != nil {
			return err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("read issued certificate: %w", err)
		}
		if before.CertSerial != "" {
			if err := revokeSerial(ctx, tx, before.CertSerial, cardID, ReasonSuperseded, deref(before.NotAfter)); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
UPDATE smartcards SET status = 'active', reason = '', upn = $2, cert_serial = $3, certificate = $4, not_before = $5, not_after = $6,
    enrolled_by = $7, updated_at = now() WHERE id = $1`,
			cardID, u.UPN, serialHex(cert.SerialNumber), der, cert.NotBefore, cert.NotAfter, audit.ActorFrom(ctx).Name); err != nil {
			return fmt.Errorf("store smart card certificate: %w", err)
		}
		// Enrollments of this card that stopped before their certificate.
		if _, err := tx.Exec(ctx, `DELETE FROM smartcards WHERE card_kind = $1 AND card_serial = $2 AND status = 'pending' AND id <> $3`,
			before.CardKind, before.CardSerial, cardID); err != nil {
			return fmt.Errorf("drop unfinished smart cards: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE smartcard_enrollments SET status = 'done', secret_hash = NULL WHERE id = $1`, id); err != nil {
			return fmt.Errorf("end smart card enrollment: %w", err)
		}
		if out.Card, err = getCard(ctx, tx, cardID); err != nil {
			return err
		}
		out.Certificate, out.CA = string(pemCert(der)), string(pemCert(ca.Raw))
		action := "smartcard.issue"
		if before.CertSerial != "" {
			action = "smartcard.renew"
		}
		return audit.Record(ctx, tx, audit.Entry{Action: action, TargetType: "smartcard", TargetID: cardID, TargetName: u.Login,
			Before: before.AuditView(), After: out.Card.AuditView()})
	})
	if err != nil {
		return Issued{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

// PruneEnrollments drops the cards of enrollments that never got a
// certificate, 30 days after they expired (until then, a new enrollment
// of the card gets the secrets that may already be on it).
func (s *Service) PruneEnrollments(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, `
DELETE FROM smartcards c WHERE c.status = 'pending' AND c.cert_serial = ''
  AND c.updated_at < now() - interval '30 days'
  AND NOT EXISTS (SELECT 1 FROM smartcard_enrollments e WHERE e.card_id = c.id AND e.expires_at > now() - interval '1 day')`); err != nil {
		return fmt.Errorf("prune smart cards: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM smartcard_enrollments WHERE expires_at < now() - interval '1 day'`); err != nil {
		return fmt.Errorf("prune smart card enrollments: %w", err)
	}
	return nil
}

// clean keeps printable ASCII, at most n characters.
func clean(s string, n int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r >= 0x20 && r < 0x7f && b.Len() < n {
			b.WriteRune(r)
		}
	}
	return b.String()
}
