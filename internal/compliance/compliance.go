// Package compliance keeps the audit trail tamper-evident and the logs no
// longer than needed, and answers the requests of the persons (GDPR).
//
// Audit chain: the primary seals every audit event, in the order it sees
// them committed, into a hash chain (audit_seals). Each link covers the
// previous one, the event and a salted hash of its personal fields, so
// that an erasure can replace those fields and drop the salt: the chain
// still verifies and the erased values cannot be guessed. Every day, and
// before each retention purge, the head of the chain is signed (Ed25519)
// into an anchor; the daily ones also go out as audit.anchor events to the
// GELF server and the webhooks. The verification starts from the last
// purge anchor and checks every link, every anchor and the head.
//
// Retention: the audit (and sign-ins), the RADIUS and TACACS+ logs, and
// the deliveries and history (webhooks, GELF queue, resolved alerts,
// updates, backups) are kept for a number of days each.
//
// Requests of the persons: export of what LibreDS keeps about a person,
// and erasure once their account is gone from the directory: their own
// data deleted, their names in the logs replaced by a stable pseudonym.
package compliance

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/secretbox"
)

// Errors.
var (
	ErrNotFound  = errors.New("not found")
	ErrVerifying = errors.New("a verification is under way")
)

// Sealed key names (additional data).
const (
	adAnchor    = "audit-anchor"
	adPseudonym = "audit-pseudonym"
)

// Service runs the audit chain, the retention and the requests.
type Service struct {
	pool *pgxpool.Pool
	box  *secretbox.Box
	// Dir reads the directory (nil: requests only by names).
	Dir Directory
	now func() time.Time

	keyMu     sync.Mutex
	anchorKey ed25519.PrivateKey
	pseudoKey []byte

	verifyMu  sync.Mutex
	verifying bool
}

// New returns a service.
func New(pool *pgxpool.Pool, box *secretbox.Box) *Service {
	return &Service{pool: pool, box: box, now: time.Now}
}

// ensureKeys loads the signing and pseudonym keys, created on first use.
// Never called with the audit_chain row locked by another transaction of
// the caller.
func (s *Service) ensureKeys(ctx context.Context) error {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.anchorKey != nil && s.pseudoKey != nil {
		return nil
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped in the callback.
		var sealedAnchor, sealedPseudo []byte
		if err := tx.QueryRow(ctx, `SELECT anchor_key, pseudonym_key FROM audit_chain FOR UPDATE`).
			Scan(&sealedAnchor, &sealedPseudo); err != nil {
			return fmt.Errorf("load audit keys: %w", err)
		}
		if sealedAnchor == nil {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return fmt.Errorf("anchor key: %w", err)
			}
			if sealedAnchor, err = s.box.Seal(priv.Seed(), []byte(adAnchor)); err != nil {
				return fmt.Errorf("seal anchor key: %w", err)
			}
			if _, err := tx.Exec(ctx, `UPDATE audit_chain SET anchor_key = $1, anchor_public = $2`, sealedAnchor, []byte(pub)); err != nil {
				return fmt.Errorf("store anchor key: %w", err)
			}
		}
		if sealedPseudo == nil {
			k := make([]byte, 32)
			if _, err := rand.Read(k); err != nil {
				return fmt.Errorf("pseudonym key: %w", err)
			}
			var err error
			if sealedPseudo, err = s.box.Seal(k, []byte(adPseudonym)); err != nil {
				return fmt.Errorf("seal pseudonym key: %w", err)
			}
			if _, err := tx.Exec(ctx, `UPDATE audit_chain SET pseudonym_key = $1`, sealedPseudo); err != nil {
				return fmt.Errorf("store pseudonym key: %w", err)
			}
		}
		seed, err := s.box.Open(sealedAnchor, []byte(adAnchor))
		if err != nil {
			return fmt.Errorf("open anchor key: %w", err)
		}
		if len(seed) != ed25519.SeedSize {
			return errors.New("anchor key: bad size")
		}
		pk, err := s.box.Open(sealedPseudo, []byte(adPseudonym))
		if err != nil {
			return fmt.Errorf("open pseudonym key: %w", err)
		}
		s.anchorKey, s.pseudoKey = ed25519.NewKeyFromSeed(seed), pk
		return nil
	})
}

// PublicKey returns the key that verifies the anchors: PEM and its
// fingerprint ("SHA256:" + base64 of the hash of the raw key).
func (s *Service) PublicKey(ctx context.Context) (pemKey, fingerprint string, err error) {
	if err := s.ensureKeys(ctx); err != nil {
		return "", "", err
	}
	pub := s.anchorKey.Public().(ed25519.PublicKey)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", fmt.Errorf("public key: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), keyFingerprint(pub), nil
}

func keyFingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// pseudonym is the stable name given to an erased person: the same for
// the same key (their objectGUID, else their first identifier).
func (s *Service) pseudonym(key string) string {
	m := hmac.New(sha256.New, s.pseudoKey)
	m.Write([]byte("libreds-pseudonym:" + strings.ToLower(key)))
	return "anonyme-" + hex.EncodeToString(m.Sum(nil))[:10]
}

// Run seals the new audit events every interval, and once a day anchors
// the chain, purges what is past its retention and verifies the chain.
// The primary only.
func (s *Service) Run(ctx context.Context, interval time.Duration, warn func(msg string, args ...any)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	var checked time.Time
	for {
		if _, err := s.Seal(ctx); err != nil && ctx.Err() == nil {
			warn("audit events not sealed", "err", err)
		}
		if time.Since(checked) > 10*time.Minute {
			checked = time.Now()
			if err := s.daily(ctx); err != nil && ctx.Err() == nil {
				warn("audit chain upkeep failed", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// daily anchors the chain, purges and verifies when each was last done
// more than a day ago.
func (s *Service) daily(ctx context.Context) error {
	var lastAnchor, verified, purged *time.Time
	var purgeAfter time.Time
	if err := s.pool.QueryRow(ctx, `
SELECT c.last_anchor_at, c.verified_at, r.last_purge_at, r.purge_after FROM audit_chain c, retention_settings r`).
		Scan(&lastAnchor, &verified, &purged, &purgeAfter); err != nil {
		return fmt.Errorf("audit chain state: %w", err)
	}
	day := s.now().Add(-24 * time.Hour)
	var errs []error
	if (purged == nil || purged.Before(day)) && s.now().After(purgeAfter) {
		if _, err := s.Purge(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if lastAnchor == nil || lastAnchor.Before(day) {
		if _, err := s.Anchor(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if verified == nil || verified.Before(day) {
		if err := s.StartVerify(ctx); err != nil && !errors.Is(err, ErrVerifying) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ChainStatus describes the audit chain.
type ChainStatus struct {
	// HeadSeq: links in the chain since the start; FirstSeq: the first
	// one kept (the ones before were purged).
	HeadSeq  int64 `json:"head_seq"`
	FirstSeq int64 `json:"first_seq"`
	// Pending: events not sealed yet.
	Pending int64 `json:"pending"`
	// PublicKey verifies the anchors (PEM), Fingerprint names it.
	PublicKey   string  `json:"public_key"`
	Fingerprint string  `json:"fingerprint"`
	LastAnchor  *Anchor `json:"last_anchor,omitempty"`
	// StartAnchor: the last purge anchor, where the verification starts.
	StartAnchor  *Anchor       `json:"start_anchor,omitempty"`
	Verifying    bool          `json:"verifying"`
	VerifiedAt   *time.Time    `json:"verified_at,omitempty"`
	Verification *Verification `json:"verification,omitempty"`
}

// Overview is the state of the compliance features.
type Overview struct {
	Chain     ChainStatus `json:"chain"`
	Retention Retention   `json:"retention"`
	Requests  DueCounts   `json:"requests"`
}

// Overview returns the chain, the retention and the open requests.
func (s *Service) Overview(ctx context.Context) (Overview, error) {
	var o Overview
	c := &o.Chain
	var err error
	if c.PublicKey, c.Fingerprint, err = s.PublicKey(ctx); err != nil {
		return o, err
	}
	var result []byte
	if err := s.pool.QueryRow(ctx, `
SELECT head_seq, coalesce((SELECT min(seq) FROM audit_seals), head_seq + 1), (SELECT count(*) FROM audit_pending),
    verified_at, verify_result FROM audit_chain`).Scan(&c.HeadSeq, &c.FirstSeq, &c.Pending, &c.VerifiedAt, &result); err != nil {
		return o, fmt.Errorf("audit chain: %w", err)
	}
	if result != nil {
		c.Verification = &Verification{}
		if err := json.Unmarshal(result, c.Verification); err != nil {
			return o, fmt.Errorf("audit chain: %w", err)
		}
	}
	c.Verifying = s.Verifying()
	for kind, dst := range map[string]**Anchor{"daily": &c.LastAnchor, "purge": &c.StartAnchor} {
		as, err := listAnchors(ctx, s.pool, `WHERE kind = $1 ORDER BY id DESC LIMIT 1`, kind)
		if err != nil {
			return o, err
		}
		if len(as) == 1 {
			*dst = &as[0]
		}
	}
	if o.Retention, err = s.Retention(ctx); err != nil {
		return o, err
	}
	o.Requests, err = s.Due(ctx)
	return o, err
}
