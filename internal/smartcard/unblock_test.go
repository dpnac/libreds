package smartcard

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/audit"
)

func TestUnblock(t *testing.T) {
	s, _ := newService(t)
	ctx := context.Background()
	enable(t, s)
	b, is := enroll(t, s, userGUID, "", "12345678")
	card := is.Card.ID

	// First unblock: the enrollment PUK and a new one.
	u, err := s.NewUnblock(ctx, card, true)
	if err != nil || u.Login != "claire.bernard" || u.Card != card {
		t.Fatalf("code = %+v, %v", u, err)
	}
	if _, err := s.BeginUnblock(ctx, u.Code, "87654321"); !errors.Is(err, ErrWrongCard) {
		t.Fatalf("other card: %v", err)
	}
	if _, err := s.BeginUnblock(ctx, "AAAA-BBBB-CCCC", "12345678"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown code: %v", err)
	}
	// An unblock code is no enrollment code, and the other way round.
	if _, err := s.Begin(ctx, u.Code, CardInfo{Serial: "12345678"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unblock code used to enroll: %v", err)
	}
	e, err := s.NewEnrollment(ctx, userGUID, card, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.BeginUnblock(ctx, e.Code, "12345678"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("enrollment code used to unblock: %v", err)
	}

	got, err := s.BeginUnblock(ctx, strings.ToLower(u.Code), "12345678")
	if err != nil || got.PUK != b.PUK || len(got.NewPUK) != 8 || got.NewPUK == b.PUK || got.Login != "claire.bernard" ||
		!strings.HasPrefix(got.Secret, secretPrefix) {
		t.Fatalf("begun = %+v, %v", got, err)
	}
	if _, err := s.BeginUnblock(ctx, u.Code, "12345678"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("code used twice: %v", err)
	}

	// Not confirmed: the next unblock gives the same pair.
	u2, err := s.NewUnblock(ctx, card, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.FinishUnblock(ctx, got.Secret); !errors.Is(err, ErrNotFound) {
		t.Fatalf("secret of a replaced code: %v", err)
	}
	again, err := s.BeginUnblock(ctx, u2.Code, "12345678")
	if err != nil || again.PUK != got.PUK || again.NewPUK != got.NewPUK {
		t.Fatalf("again = %+v, %v", again, err)
	}
	c, err := s.FinishUnblock(ctx, again.Secret)
	if err != nil || c.ID != card || c.Status != StatusActive {
		t.Fatalf("finish = %+v, %v", c, err)
	}
	if _, err := s.FinishUnblock(ctx, again.Secret); !errors.Is(err, ErrNotFound) {
		t.Fatalf("finished twice: %v", err)
	}

	// Confirmed: the new PUK is the card's, and a later unblock rotates it.
	u3, err := s.NewUnblock(ctx, card, true)
	if err != nil {
		t.Fatal(err)
	}
	third, err := s.BeginUnblock(ctx, u3.Code, "12345678")
	if err != nil || third.PUK != got.NewPUK || third.NewPUK == got.NewPUK {
		t.Fatalf("third = %+v, %v", third, err)
	}

	// The audit never holds a PUK.
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action LIKE 'smartcard.unblock%'`).Scan(&n); err != nil || n != 7 {
		t.Fatalf("unblock audit entries = %d, %v", n, err)
	}
	var leak int
	for _, p := range []string{b.PUK, got.NewPUK, third.NewPUK} {
		if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE before::text LIKE '%'||$1||'%' OR after::text LIKE '%'||$1||'%'`, p).Scan(&leak); err != nil || leak != 0 {
			t.Fatalf("PUK in the audit: %d, %v", leak, err)
		}
	}

	// Self unblock can be turned off; suspended cards and tokens cannot.
	off := false
	if _, err := s.UpdateSettings(ctx, SettingsInput{SelfUnblock: &off}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NewUnblock(ctx, card, true); !errors.Is(err, ErrSelfUnblock) {
		t.Fatalf("self unblock while off: %v", err)
	}
	if _, err := s.BeginUnblock(ctx, u3.Code, "12345678"); !errors.Is(err, ErrNotFound) {
		t.Fatal("code reused")
	}
	if _, err := s.NewUnblock(ctx, card, false); err != nil {
		t.Fatalf("administrator while self unblock is off: %v", err)
	}
	if _, err := s.Suspend(audit.WithActor(ctx, audit.Actor{Name: "admin"}), card, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NewUnblock(ctx, card, false); !errors.Is(err, ErrState) {
		t.Fatalf("suspended card: %v", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE smartcards SET status = 'active', card_kind = 'token' WHERE id = $1`, card); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NewUnblock(ctx, card, false); !errors.Is(err, ErrToken) {
		t.Fatalf("token: %v", err)
	}
	if _, err := s.NewUnblock(ctx, "not-a-card", false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown card: %v", err)
	}
}
