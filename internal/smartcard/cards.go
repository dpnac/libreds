package smartcard

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/directory"
)

// Card statuses.
const (
	StatusPending   = "pending"
	StatusActive    = "active"
	StatusSuspended = "suspended"
	StatusRevoked   = "revoked"
)

// Card is a smart card given to a user.
type Card struct {
	ID          string     `json:"id"`
	UserID      string     `json:"user_id"`
	Login       string     `json:"login"`
	UPN         string     `json:"upn"`
	Status      string     `json:"status"`
	CardKind    string     `json:"card_kind"` // piv or token
	CardSerial  string     `json:"card_serial"`
	CardModel   string     `json:"card_model"`
	CardVersion string     `json:"card_version"`
	CertSerial  string     `json:"cert_serial"`
	NotBefore   *time.Time `json:"not_before,omitempty"`
	NotAfter    *time.Time `json:"not_after,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	EnrolledBy  string     `json:"enrolled_by"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// AuditView is what the audit records (no certificate, no secret).
func (c Card) AuditView() map[string]any {
	return map[string]any{"login": c.Login, "status": c.Status, "card_kind": c.CardKind, "card_serial": c.CardSerial, "card_model": c.CardModel,
		"cert_serial": c.CertSerial, "reason": c.Reason}
}

const cardCols = `id, user_id, login, upn, status, card_kind, card_serial, card_model, card_version, cert_serial,
	not_before, not_after, reason, enrolled_by, created_at, updated_at`

func scanCard(row pgx.Row) (Card, error) {
	return scanCardWith(row)
}

// scanCardWith reads cardCols followed by extra columns.
func scanCardWith(row pgx.Row, extra ...any) (Card, error) {
	var c Card
	err := row.Scan(append([]any{&c.ID, &c.UserID, &c.Login, &c.UPN, &c.Status, &c.CardKind, &c.CardSerial, &c.CardModel, &c.CardVersion, &c.CertSerial,
		&c.NotBefore, &c.NotAfter, &c.Reason, &c.EnrolledBy, &c.CreatedAt, &c.UpdatedAt}, extra...)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrNotFound
	}
	if err != nil {
		return c, fmt.Errorf("read smart card: %w", err)
	}
	return c, nil
}

func getCard(ctx context.Context, q db.Querier, id string) (Card, error) {
	if !validUUID(id) {
		return Card{}, ErrNotFound
	}
	return scanCard(q.QueryRow(ctx, `SELECT `+cardCols+` FROM smartcards WHERE id = $1`, id))
}

// Cards lists the cards, of one user when userID is not empty. Pending
// cards of finished or expired enrollments are not listed.
func (s *Service) Cards(ctx context.Context, userID string) ([]Card, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+cardCols+` FROM smartcards
WHERE ($1 = '' OR user_id = $1)
  AND (status <> 'pending' OR EXISTS (SELECT 1 FROM smartcard_enrollments e WHERE e.card_id = smartcards.id AND e.expires_at > now()))
ORDER BY login, created_at`, userID)
	if err != nil {
		return nil, fmt.Errorf("list smart cards: %w", err)
	}
	defer rows.Close()
	out := []Card{}
	for rows.Next() {
		c, err := scanCard(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx rows error.
}

// Card returns one card.
func (s *Service) Card(ctx context.Context, id string) (Card, error) { return getCard(ctx, s.pool, id) }

// change applies a status change to a card in one transaction, with its
// audit entry.
func (s *Service) change(ctx context.Context, id, action string, f func(tx pgx.Tx, c *Card) error) (Card, error) {
	var after Card
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := scanCard(tx.QueryRow(ctx, `SELECT `+cardCols+` FROM smartcards WHERE id = $1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		after = before
		if err := f(tx, &after); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE smartcards SET status = $2, reason = $3, updated_at = now() WHERE id = $1`,
			id, after.Status, after.Reason); err != nil {
			return fmt.Errorf("update smart card: %w", err)
		}
		if after, err = getCard(ctx, tx, id); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: action, TargetType: "smartcard", TargetID: id, TargetName: after.Login,
			Before: before.AuditView(), After: after.AuditView()})
	})
	if err != nil {
		return Card{}, err //nolint:wrapcheck // wrapped inside.
	}
	return after, nil
}

// Suspend puts an active card on hold: refused at logon until resumed.
func (s *Service) Suspend(ctx context.Context, id, reason string) (Card, error) {
	if !validUUID(id) {
		return Card{}, ErrNotFound
	}
	return s.change(ctx, id, "smartcard.suspend", func(tx pgx.Tx, c *Card) error {
		if c.Status != StatusActive {
			return ErrState
		}
		c.Status, c.Reason = StatusSuspended, reason
		return revokeSerial(ctx, tx, c.CertSerial, c.ID, ReasonHold, deref(c.NotAfter))
	})
}

// Resume takes a suspended card off hold.
func (s *Service) Resume(ctx context.Context, id string) (Card, error) {
	if !validUUID(id) {
		return Card{}, ErrNotFound
	}
	return s.change(ctx, id, "smartcard.resume", func(tx pgx.Tx, c *Card) error {
		if c.Status != StatusSuspended {
			return ErrState
		}
		c.Status, c.Reason = StatusActive, ""
		return unholdSerial(ctx, tx, c.CertSerial)
	})
}

// Revoke withdraws a card for good (lost, stolen, given back…); a pending
// card is simply cancelled.
func (s *Service) Revoke(ctx context.Context, id, reason string) (Card, error) {
	if !validUUID(id) {
		return Card{}, ErrNotFound
	}
	if !ValidReason(reason) {
		return Card{}, FieldErrors{"reason": "invalid"}
	}
	return s.change(ctx, id, "smartcard.revoke", func(tx pgx.Tx, c *Card) error {
		if c.Status == StatusRevoked {
			return ErrState
		}
		c.Status, c.Reason = StatusRevoked, reason
		if _, err := tx.Exec(ctx, `UPDATE smartcard_enrollments SET expires_at = now() WHERE card_id = $1 AND status <> 'done'`, c.ID); err != nil {
			return fmt.Errorf("cancel smart card enrollment: %w", err)
		}
		return revokeSerial(ctx, tx, c.CertSerial, c.ID, reason, deref(c.NotAfter))
	})
}

// RevokeCertificates follows the account's life (dirsvc): a disabled
// account's cards are suspended, a deleted account's revoked; a password
// reset changes nothing (the card is another credential).
func (s *Service) RevokeCertificates(ctx context.Context, u directory.User, reason string) (int, error) {
	var status []string
	switch reason {
	case "disabled":
		status = []string{StatusActive}
	case "deleted":
		status = []string{StatusActive, StatusSuspended, StatusPending}
	default:
		return 0, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT id, status FROM smartcards WHERE user_id = $1 AND status = ANY($2)`, u.GUID, status)
	if err != nil {
		return 0, fmt.Errorf("list smart cards: %w", err)
	}
	type card struct{ id, status string }
	var cards []card
	for rows.Next() {
		var c card
		if err := rows.Scan(&c.id, &c.status); err != nil {
			rows.Close()
			return 0, fmt.Errorf("list smart cards: %w", err)
		}
		cards = append(cards, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("list smart cards: %w", err)
	}
	n := 0
	for _, c := range cards {
		if reason == "disabled" {
			_, err = s.Suspend(ctx, c.id, "account_disabled")
		} else {
			_, err = s.Revoke(ctx, c.id, ReasonDeparture)
		}
		switch {
		case err == nil:
			n++
		case !errors.Is(err, ErrState):
			return n, err
		}
	}
	return n, nil
}

func deref(t *time.Time) time.Time {
	if t == nil {
		return time.Now().Add(KDCValidity)
	}
	return *t
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
	}
	return true
}
