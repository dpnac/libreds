package smartcard

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"math/big"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/db"
)

const (
	// CRLValidity is the nextUpdate of a revocation list: the KDCs and
	// Windows refuse every card once it has passed, so it is made again
	// well before (crlRefresh) and at each change.
	CRLValidity = 7 * 24 * time.Hour
	crlRefresh  = 24 * time.Hour
)

// Revocation reasons (RFC 5280 5.3.1), as stored.
const (
	ReasonKeyCompromise = "key_compromise" // lost or stolen card
	ReasonDeparture     = "departure"      // account deleted
	ReasonSuperseded    = "superseded"     // renewed
	ReasonCessation     = "cessation"      // card withdrawn
	ReasonHold          = "hold"           // suspended
)

var reasonCodes = map[string]int{
	ReasonKeyCompromise: 1, ReasonDeparture: 3, ReasonSuperseded: 4, ReasonCessation: 5, ReasonHold: 6,
}

// ValidReason reports whether r is a revocation reason an administrator
// may choose (hold is a suspension).
func ValidReason(r string) bool { _, ok := reasonCodes[r]; return ok && r != ReasonHold }

// CRL returns the current revocation list (DER), made again when it is
// older than a day or something changed. Nil when the authority was never
// created.
func (s *Service) CRL(ctx context.Context) ([]byte, error) {
	// Fast path, without a lock: every agent asks every minute.
	var der []byte
	var dirty bool
	var updated *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT crl, crl_dirty, crl_updated_at FROM smartcard_settings`).Scan(&der, &dirty, &updated); err != nil {
		return nil, fmt.Errorf("read smart card CRL: %w", err)
	}
	if der != nil && !dirty && updated != nil && s.now().Sub(*updated) < crlRefresh {
		return der, nil
	}
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var hasCA bool
		if err := tx.QueryRow(ctx, `SELECT crl, crl_dirty, crl_updated_at, ca_certificate IS NOT NULL FROM smartcard_settings FOR UPDATE`).
			Scan(&der, &dirty, &updated, &hasCA); err != nil {
			return fmt.Errorf("read smart card CRL: %w", err)
		}
		if !hasCA {
			der = nil
			return nil
		}
		if der != nil && !dirty && updated != nil && s.now().Sub(*updated) < crlRefresh {
			return nil
		}
		var err error
		der, err = s.makeCRL(ctx, tx)
		return err
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped inside.
	}
	return der, nil
}

// makeCRL signs a new list with every entry of certificates still valid.
func (s *Service) makeCRL(ctx context.Context, tx pgx.Tx) ([]byte, error) {
	ca, key, _, err := s.authority(ctx, tx, true)
	if err != nil {
		return nil, err
	}
	now := s.now()
	if _, err := tx.Exec(ctx, `DELETE FROM smartcard_revoked WHERE not_after < $1`, now.Add(-24*time.Hour)); err != nil {
		return nil, fmt.Errorf("prune smart card CRL: %w", err)
	}
	rows, err := tx.Query(ctx, `SELECT serial, reason, revoked_at FROM smartcard_revoked ORDER BY revoked_at, serial`)
	if err != nil {
		return nil, fmt.Errorf("read smart card CRL: %w", err)
	}
	var entries []x509.RevocationListEntry
	for rows.Next() {
		var serial, reason string
		var at time.Time
		if err := rows.Scan(&serial, &reason, &at); err != nil {
			rows.Close()
			return nil, fmt.Errorf("read smart card CRL: %w", err)
		}
		n, ok := new(big.Int).SetString(serial, 16)
		if !ok {
			continue
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: at.UTC(), ReasonCode: reasonCodes[reason]})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read smart card CRL: %w", err)
	}
	var number int64
	if err := tx.QueryRow(ctx, `UPDATE smartcard_settings SET crl_number = crl_number + 1 RETURNING crl_number`).Scan(&number); err != nil {
		return nil, fmt.Errorf("smart card CRL number: %w", err)
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                now.Add(-clockSkew),
		NextUpdate:                now.Add(CRLValidity),
		RevokedCertificateEntries: entries,
	}, ca, key)
	if err != nil {
		return nil, fmt.Errorf("sign smart card CRL: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE smartcard_settings SET crl = $1, crl_dirty = false, crl_updated_at = $2`, der, now); err != nil {
		return nil, fmt.Errorf("store smart card CRL: %w", err)
	}
	return der, nil
}

// revokeSerial adds a certificate to the list (or turns a hold into a
// revocation) and marks the list to be made again.
func revokeSerial(ctx context.Context, tx pgx.Tx, serial, cardID, reason string, notAfter time.Time) error {
	if serial == "" {
		return nil
	}
	if _, err := tx.Exec(ctx, `
INSERT INTO smartcard_revoked (serial, card_id, reason, hold, not_after) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (serial) DO UPDATE SET reason = EXCLUDED.reason, hold = EXCLUDED.hold,
    revoked_at = CASE WHEN smartcard_revoked.hold AND NOT EXCLUDED.hold THEN now() ELSE smartcard_revoked.revoked_at END`,
		serial, nullUUID(cardID), reason, reason == ReasonHold, notAfter); err != nil {
		return fmt.Errorf("revoke smart card certificate: %w", err)
	}
	return markCRL(ctx, tx)
}

// unholdSerial takes a suspended certificate off the list.
func unholdSerial(ctx context.Context, tx pgx.Tx, serial string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM smartcard_revoked WHERE serial = $1 AND hold`, serial); err != nil {
		return fmt.Errorf("resume smart card certificate: %w", err)
	}
	return markCRL(ctx, tx)
}

func markCRL(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `UPDATE smartcard_settings SET crl_dirty = true`); err != nil {
		return fmt.Errorf("smart card CRL: %w", err)
	}
	return nil
}

func nullUUID(id string) any {
	if id == "" {
		return nil
	}
	return id
}
