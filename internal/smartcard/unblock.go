package smartcard

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
)

// PIN unblock of a PIV card: a one-time code (from Mon espace after a
// second factor, or given by an administrator) lets libreds-cli, on the
// computer where the card is plugged, reset the PIN the user chooses there
// with the PUK LibreDS keeps sealed, then set a new PUK. The PUK is never
// shown; the PIN never leaves the computer.
//
// The new PUK is kept in puk_next until libreds-cli confirms it is on the
// card. Until then the card holds either: libreds-cli tries both, and a
// later unblock hands out the same pair (never a third value).

// ErrWrongCard is returned when the card presented is not the one the code is for.
var ErrWrongCard = errors.New("smartcard: not the card of this code")

// UnblockCode is an unblock code, shown once.
type UnblockCode struct {
	ID        string    `json:"id"`
	Code      string    `json:"code"`
	Login     string    `json:"login"`
	Card      string    `json:"card"`
	ExpiresAt time.Time `json:"expires_at"`
}

// UnblockBegun is what libreds-cli gets for an unblock code: the session
// secret for the confirmation, the account, the PUK LibreDS knows and the
// one to set (equal when nothing is to change).
type UnblockBegun struct {
	Secret      string `json:"secret"`
	Login       string `json:"login"`
	UPN         string `json:"upn"`
	DisplayName string `json:"display_name"`
	PUK         string `json:"puk"`
	NewPUK      string `json:"new_puk"`
}

// unblockable checks a card can be unblocked by LibreDS.
func unblockable(c Card) error {
	if c.CardKind == KindToken {
		return ErrToken
	}
	if c.Status != StatusActive {
		return ErrState
	}
	return nil
}

// NewUnblock makes a one-time code to unblock a card's PIN. self: asked by
// the user in Mon espace (allowed by the self_unblock setting). It replaces
// the unused codes of the card.
func (s *Service) NewUnblock(ctx context.Context, cardID string, self bool) (UnblockCode, error) {
	st, _, err := readSettings(ctx, s.pool)
	if err != nil {
		return UnblockCode{}, err
	}
	if !st.Enabled || st.CA == "" {
		return UnblockCode{}, ErrDisabled
	}
	if self && !st.SelfUnblock {
		return UnblockCode{}, ErrSelfUnblock
	}
	c, err := getCard(ctx, s.pool, cardID)
	if err != nil {
		return UnblockCode{}, err
	}
	if err := unblockable(c); err != nil {
		return UnblockCode{}, err
	}
	u, err := s.account(ctx, c.UserID)
	if err != nil {
		return UnblockCode{}, err
	}
	code, err := newCode()
	if err != nil {
		return UnblockCode{}, err
	}
	id, err := randomHex(8)
	if err != nil {
		return UnblockCode{}, err
	}
	out := UnblockCode{ID: id, Code: code, Login: u.Login, Card: c.ID, ExpiresAt: s.now().Add(EnrollmentTTL)}
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var hasPUK bool
		if err := tx.QueryRow(ctx, `SELECT puk IS NOT NULL FROM smartcards WHERE id = $1`, c.ID).Scan(&hasPUK); err != nil {
			return fmt.Errorf("read smart card: %w", err)
		}
		if !hasPUK {
			return ErrState
		}
		if _, err := tx.Exec(ctx, `DELETE FROM smartcard_enrollments WHERE expires_at < now() - interval '1 day'
   OR (purpose = 'unblock' AND card_id = $1 AND status IN ('new', 'started'))`, c.ID); err != nil {
			return fmt.Errorf("prune smart card codes: %w", err)
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO smartcard_enrollments (id, code_hash, user_id, login, card_id, created_by, self, expires_at, purpose)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'unblock')`,
			id, hashSecret(NormalizeCode(code)), u.GUID, u.Login, c.ID, audit.ActorFrom(ctx).Name, self, out.ExpiresAt); err != nil {
			return fmt.Errorf("create smart card unblock code: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "smartcard.unblock_create", TargetType: "smartcard", TargetID: c.ID, TargetName: u.Login,
			After: map[string]any{"code": id, "self": self, "card_serial": c.CardSerial}})
	})
	if err != nil {
		return UnblockCode{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

// BeginUnblock trades an unblock code (once) for the card's PUKs; serial is
// the card libreds-cli found, which must be the code's.
func (s *Service) BeginUnblock(ctx context.Context, code, serial string) (UnblockBegun, error) {
	serial = clean(serial, 32)
	if serial == "" {
		return UnblockBegun{}, FieldErrors{"serial": "required"}
	}
	var out UnblockBegun
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var id, cardID string
		var self bool
		err := tx.QueryRow(ctx, `
SELECT id, card_id::text, self FROM smartcard_enrollments
WHERE code_hash = $1 AND purpose = 'unblock' AND status = 'new' AND expires_at > now() FOR UPDATE`,
			hashSecret(NormalizeCode(code))).Scan(&id, &cardID, &self)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read smart card unblock code: %w", err)
		}
		st, _, err := readSettings(ctx, tx)
		if err != nil {
			return err
		}
		if !st.Enabled {
			return ErrDisabled
		}
		if self && !st.SelfUnblock {
			return ErrSelfUnblock
		}
		var sealedPUK, sealedNext []byte
		c, err := scanCardWith(tx.QueryRow(ctx, `SELECT `+cardCols+`, puk, puk_next FROM smartcards WHERE id = $1 FOR UPDATE`, cardID),
			&sealedPUK, &sealedNext)
		if err != nil {
			return err
		}
		if err := unblockable(c); err != nil {
			return err
		}
		if sealedPUK == nil {
			return ErrState
		}
		if c.CardSerial != serial {
			return ErrWrongCard
		}
		u, err := s.account(ctx, c.UserID)
		if err != nil {
			return err
		}
		p, err := s.box.Open(sealedPUK, pukAD(c.ID))
		if err != nil {
			return fmt.Errorf("open smart card PUK: %w", err)
		}
		out = UnblockBegun{Login: u.Login, UPN: u.UPN, DisplayName: u.DisplayName, PUK: string(p)}
		pending := sealedNext != nil
		if pending {
			n, err := s.box.Open(sealedNext, pukAD(c.ID))
			if err != nil {
				return fmt.Errorf("open smart card PUK: %w", err)
			}
			out.NewPUK = string(n)
		} else {
			if out.NewPUK, err = newPUK(); err != nil {
				return err
			}
			sealed, err := s.box.Seal([]byte(out.NewPUK), pukAD(c.ID))
			if err != nil {
				return fmt.Errorf("seal PUK: %w", err)
			}
			if _, err := tx.Exec(ctx, `UPDATE smartcards SET puk_next = $2 WHERE id = $1`, c.ID, sealed); err != nil {
				return fmt.Errorf("store smart card PUK: %w", err)
			}
		}
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			return fmt.Errorf("unblock secret: %w", err)
		}
		out.Secret = secretPrefix + base64.RawURLEncoding.EncodeToString(raw)
		if _, err := tx.Exec(ctx, `UPDATE smartcard_enrollments SET status = 'started', secret_hash = $2 WHERE id = $1`,
			id, hashSecret(out.Secret)); err != nil {
			return fmt.Errorf("start smart card unblock: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "smartcard.unblock_begin", TargetType: "smartcard", TargetID: c.ID, TargetName: u.Login,
			After: map[string]any{"code": id, "self": self, "card_serial": c.CardSerial, "puk_change_pending": pending}})
	})
	if err != nil {
		return UnblockBegun{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

// FinishUnblock records that the PIN was reset and the new PUK is on the
// card: it becomes the card's PUK.
func (s *Service) FinishUnblock(ctx context.Context, secret string) (Card, error) {
	var out Card
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var id, cardID string
		var self bool
		err := tx.QueryRow(ctx, `
SELECT id, card_id::text, self FROM smartcard_enrollments
WHERE secret_hash = $1 AND purpose = 'unblock' AND status = 'started' AND expires_at > now() FOR UPDATE`,
			hashSecret(secret)).Scan(&id, &cardID, &self)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read smart card unblock: %w", err)
		}
		// Whatever the card's state now: the new PUK is on it.
		if _, err := tx.Exec(ctx, `
UPDATE smartcards SET puk = puk_next, puk_next = NULL, updated_at = now() WHERE id = $1 AND puk_next IS NOT NULL`, cardID); err != nil {
			return fmt.Errorf("store smart card PUK: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE smartcard_enrollments SET status = 'done', secret_hash = NULL WHERE id = $1`, id); err != nil {
			return fmt.Errorf("end smart card unblock: %w", err)
		}
		if out, err = getCard(ctx, tx, cardID); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "smartcard.unblock", TargetType: "smartcard", TargetID: cardID, TargetName: out.Login,
			After: map[string]any{"code": id, "self": self, "card_serial": out.CardSerial}})
	})
	if err != nil {
		return Card{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}
