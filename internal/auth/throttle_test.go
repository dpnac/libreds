package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/config"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/testdb"
)

// about compares durations read back from the database (microseconds).
func about(d, want time.Duration) bool { return d > want-time.Millisecond && d <= want }

func TestThrottleDelay(t *testing.T) {
	for n, want := range map[int]time.Duration{0: 0, 1: time.Second, 2: 2 * time.Second, 3: 4 * time.Second,
		6: 32 * time.Second, 7: time.Minute, 9: time.Minute, 100: time.Minute} {
		if got := ThrottleDelay(n); got != want {
			t.Errorf("ThrottleDelay(%d) = %s, want %s", n, got, want)
		}
	}
}

// Wrong passwords slow down, then block, the source that types them; the
// administrator signs in from elsewhere. A guessing spread over many
// sources hits the wide cap.
func TestLoginThrottle(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	box, err := secretbox.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s := NewService(pool, box, config.Auth{MaxFailures: 10, LockoutDuration: 15 * time.Minute, MinPasswordLength: 12})
	clock := time.Now()
	s.now = func() time.Time { return clock }
	const pass = "Mot-de-passe-solide-1"
	if _, err := CreateAccount(ctx, pool, NewAccount{Username: "admin1", Password: pass}, 12); err != nil {
		t.Fatal(err)
	}
	attacker, office := "198.51.100.7", "192.0.2.10"
	login := func(name, password, source string) error {
		t.Helper()
		_, _, err := s.Login(ctx, name, password, source)
		return err
	}
	throttled := func(err error) *ThrottledError {
		var te *ThrottledError
		if !errors.As(err, &te) {
			return nil
		}
		return te
	}

	if err := login("admin1", "faux", attacker); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	// Too early: refused before the password is checked, even the right one.
	if te := throttled(login("admin1", pass, attacker)); te == nil || te.Blocked || !about(te.RetryAfter, time.Second) {
		t.Fatalf("second attempt at once = %+v", te)
	}
	// Another address is not slowed down.
	if err := login("admin1", pass, office); err != nil {
		t.Fatalf("from the office: %v", err)
	}
	// MaxFailures wrong passwords block the source for LockoutDuration.
	for i := 2; i <= 10; i++ {
		clock = clock.Add(ThrottleMaxDelay)
		if err := login("admin1", "faux", attacker); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	clock = clock.Add(ThrottleMaxDelay)
	if te := throttled(login("admin1", pass, attacker)); te == nil || !te.Blocked || !about(te.RetryAfter, 14*time.Minute) {
		t.Fatalf("blocked source = %+v", te)
	}
	if err := login("admin1", pass, office); err != nil {
		t.Fatalf("from the office while the attacker is blocked: %v", err)
	}
	clock = clock.Add(15 * time.Minute)
	if err := login("admin1", pass, attacker); err != nil {
		t.Fatalf("after the block: %v", err)
	}

	// An unknown name gets the same answers.
	if err := login("inconnu", "faux", attacker); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown name: %v", err)
	}
	if te := throttled(login("inconnu", "faux", attacker)); te == nil || !about(te.RetryAfter, time.Second) {
		t.Fatalf("unknown name, at once = %+v", te)
	}

	// The wide cap: WideMaxFailures from many sources in an hour block
	// the name everywhere (the failures above are more than an hour old).
	clock = clock.Add(time.Hour)
	for i := range WideMaxFailures {
		src := "203.0.113." + string(rune('0'+i%10)) + string(rune('0'+i/10))
		if err := login("admin1", "faux", src); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("spread failure %d: %v", i, err)
		}
	}
	if te := throttled(login("admin1", pass, office)); te == nil || !te.Blocked {
		t.Fatalf("wide cap = %+v", te)
	}
	clock = clock.Add(15*time.Minute + time.Second)
	if err := login("admin1", pass, office); err != nil {
		t.Fatalf("after the wide cap: %v", err)
	}
}
