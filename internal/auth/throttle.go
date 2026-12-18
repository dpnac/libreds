package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Wrong console passwords are counted per name typed and source address
// (see migration 0031) rather than per account, so that a third party
// cannot keep an administrator out by typing wrong passwords:
//   - after each failure, the next attempt from the same source waits
//     1 s, 2 s, 4 s… up to ThrottleMaxDelay;
//   - Config.MaxFailures failures from a source block it for this name
//     for Config.LockoutDuration;
//   - WideMaxFailures failures within an hour from all sources block the
//     name everywhere for Config.LockoutDuration.
// Unknown names are counted the same way: the answers do not tell
// whether an account exists.

const (
	// ThrottleMaxDelay caps the delay between two attempts from a source.
	ThrottleMaxDelay = time.Minute
	// WideMaxFailures is the cap of wrong passwords per hour for a name,
	// from all sources.
	WideMaxFailures = 50
	// allSources is the source of the wide cap's block.
	allSources = "*"
	// maxThrottleName bounds the stored name.
	maxThrottleName = 200
)

// ThrottledError is returned when a sign-in is refused before its password
// is checked: wait RetryAfter.
type ThrottledError struct {
	RetryAfter time.Duration
	// Blocked: the source (or every source) is blocked, not only slowed.
	Blocked bool
}

func (e *ThrottledError) Error() string {
	return fmt.Sprintf("auth: sign-in throttled for %s", e.RetryAfter.Round(time.Second))
}

// ThrottleDelay is the wait after the n-th consecutive failure.
func ThrottleDelay(n int) time.Duration {
	if n < 1 {
		return 0
	}
	if n > 7 {
		return ThrottleMaxDelay
	}
	return min(time.Duration(1<<(n-1))*time.Second, ThrottleMaxDelay)
}

func throttleName(name string) string {
	if len(name) > maxThrottleName {
		return name[:maxThrottleName]
	}
	return name
}

// throttled tells how long a sign-in of name from source must wait.
func (s *Service) throttled(ctx context.Context, tx pgx.Tx, name, source string) (*ThrottledError, error) {
	rows, err := tx.Query(ctx, `
SELECT source, next_attempt_at, blocked_until FROM login_throttle
WHERE username = $1 AND source IN ($2, $3) FOR UPDATE`, throttleName(name), source, allSources)
	if err != nil {
		return nil, fmt.Errorf("load sign-in throttle: %w", err)
	}
	defer rows.Close()
	now := s.now()
	var out *ThrottledError
	for rows.Next() {
		var (
			src     string
			next    time.Time
			blocked *time.Time
		)
		if err := rows.Scan(&src, &next, &blocked); err != nil {
			return nil, fmt.Errorf("load sign-in throttle: %w", err)
		}
		switch {
		case blocked != nil && blocked.After(now):
			if out == nil || !out.Blocked || blocked.Sub(now) > out.RetryAfter {
				out = &ThrottledError{RetryAfter: blocked.Sub(now), Blocked: true}
			}
		case src == source && next.After(now) && out == nil:
			out = &ThrottledError{RetryAfter: next.Sub(now)}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load sign-in throttle: %w", err)
	}
	return out, nil
}

// throttleFailure counts a wrong password of name from source.
func (s *Service) throttleFailure(ctx context.Context, tx pgx.Tx, name, source string) error {
	name = throttleName(name)
	now := s.now()
	var failures int
	if err := tx.QueryRow(ctx, `
INSERT INTO login_throttle (username, source, failures, last_failure_at) VALUES ($1, $2, 1, $3)
ON CONFLICT (username, source) DO UPDATE SET failures = login_throttle.failures + 1, last_failure_at = $3
RETURNING failures`, name, source, now).Scan(&failures); err != nil {
		return fmt.Errorf("count sign-in failure: %w", err)
	}
	if failures >= s.cfg.MaxFailures {
		if _, err := tx.Exec(ctx, `
UPDATE login_throttle SET failures = 0, next_attempt_at = $3, blocked_until = $4 WHERE username = $1 AND source = $2`,
			name, source, now, now.Add(s.cfg.LockoutDuration)); err != nil {
			return fmt.Errorf("block sign-in source: %w", err)
		}
	} else if _, err := tx.Exec(ctx, `
UPDATE login_throttle SET next_attempt_at = $3 WHERE username = $1 AND source = $2`,
		name, source, now.Add(ThrottleDelay(failures))); err != nil {
		return fmt.Errorf("delay sign-in source: %w", err)
	}

	// The wide cap, over all sources.
	if _, err := tx.Exec(ctx, `DELETE FROM login_failures WHERE at < $1`, now.Add(-time.Hour)); err != nil {
		return fmt.Errorf("expire sign-in failures: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO login_failures (username, at) VALUES ($1, $2)`, name, now); err != nil {
		return fmt.Errorf("record sign-in failure: %w", err)
	}
	var lastHour int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM login_failures WHERE username = $1`, name).Scan(&lastHour); err != nil {
		return fmt.Errorf("count sign-in failures: %w", err)
	}
	if lastHour >= WideMaxFailures {
		if _, err := tx.Exec(ctx, `
INSERT INTO login_throttle (username, source, last_failure_at, blocked_until) VALUES ($1, $2, $3, $4)
ON CONFLICT (username, source) DO UPDATE SET last_failure_at = $3, blocked_until = $4`,
			name, allSources, now, now.Add(s.cfg.LockoutDuration)); err != nil {
			return fmt.Errorf("block sign-in name: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM login_failures WHERE username = $1`, name); err != nil {
			return fmt.Errorf("reset sign-in failures: %w", err)
		}
	}
	// Names nobody typed for a day are forgotten.
	if _, err := tx.Exec(ctx, `
DELETE FROM login_throttle WHERE last_failure_at < $1 AND (blocked_until IS NULL OR blocked_until < $2)`,
		now.Add(-24*time.Hour), now); err != nil {
		return fmt.Errorf("expire sign-in throttle: %w", err)
	}
	return nil
}

// throttleSuccess forgets the failures of name from source.
func (s *Service) throttleSuccess(ctx context.Context, tx pgx.Tx, name, source string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM login_throttle WHERE username = $1 AND source = $2`, throttleName(name), source); err != nil {
		return fmt.Errorf("reset sign-in throttle: %w", err)
	}
	return nil
}
