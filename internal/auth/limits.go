package auth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
)

// Bounds of the console session settings, in minutes.
const (
	MinSessionTTL  = 60
	MaxSessionTTL  = 24 * 60
	MinIdleTimeout = 5
	MaxIdleTimeout = 8 * 60
)

// limitsCacheFor is how long a console keeps the session settings before
// reading them again (another console may have changed them).
const limitsCacheFor = 30 * time.Second

// Limits are the lifetime and idle timeout of console sessions.
type Limits struct {
	SessionTTL  time.Duration
	IdleTimeout time.Duration
	// FromConfig: the value is the configuration file's (no setting).
	TTLFromConfig  bool
	IdleFromConfig bool
}

// LimitsView is Limits for the API and the audit, in minutes.
type LimitsView struct {
	SessionTTL     int  `json:"session_ttl_minutes"`
	IdleTimeout    int  `json:"idle_timeout_minutes"`
	TTLFromConfig  bool `json:"session_ttl_default"`
	IdleFromConfig bool `json:"idle_timeout_default"`
}

// View returns l in minutes.
func (l Limits) View() LimitsView {
	return LimitsView{
		SessionTTL: int(l.SessionTTL.Minutes()), IdleTimeout: int(l.IdleTimeout.Minutes()),
		TTLFromConfig: l.TTLFromConfig, IdleFromConfig: l.IdleFromConfig,
	}
}

// LimitErrors maps a field to its error code (range, idle_over_ttl).
type LimitErrors map[string]string

func (e LimitErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(e)) }

type limitsCache struct {
	mu     sync.Mutex
	limits Limits
	read   time.Time
}

// Limits returns the session settings in force, read again at most every
// 30 seconds; the configuration file's values when they cannot be read.
func (s *Service) Limits(ctx context.Context) Limits {
	c := &s.limits
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.read.IsZero() && s.now().Sub(c.read) < limitsCacheFor {
		return c.limits
	}
	l, err := s.loadLimits(ctx, s.pool)
	if err != nil {
		if c.read.IsZero() {
			return s.configLimits()
		}
		return c.limits
	}
	c.limits, c.read = l, s.now()
	return l
}

func (s *Service) configLimits() Limits {
	return Limits{SessionTTL: s.cfg.SessionTTL, IdleTimeout: s.cfg.IdleTimeout, TTLFromConfig: true, IdleFromConfig: true}
}

func (s *Service) loadLimits(ctx context.Context, q db.Querier) (Limits, error) {
	var ttl, idle *int
	err := q.QueryRow(ctx, `SELECT session_ttl_minutes, idle_timeout_minutes FROM console_session_settings`).Scan(&ttl, &idle)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Limits{}, fmt.Errorf("load console session settings: %w", err)
	}
	l := s.configLimits()
	if ttl != nil {
		l.SessionTTL, l.TTLFromConfig = time.Duration(*ttl)*time.Minute, false
	}
	if idle != nil {
		l.IdleTimeout, l.IdleFromConfig = time.Duration(*idle)*time.Minute, false
	}
	return l, nil
}

// SetLimits changes the session settings (nil: the configuration file's
// value) in tx, with an audit entry when something changes.
func (s *Service) SetLimits(ctx context.Context, tx pgx.Tx, ttl, idle *int) (Limits, error) {
	before, err := s.loadLimits(ctx, tx)
	if err != nil {
		return Limits{}, err
	}
	fe := LimitErrors{}
	if ttl != nil && (*ttl < MinSessionTTL || *ttl > MaxSessionTTL) {
		fe["session_ttl_minutes"] = "range"
	}
	if idle != nil && (*idle < MinIdleTimeout || *idle > MaxIdleTimeout) {
		fe["idle_timeout_minutes"] = "range"
	}
	if len(fe) > 0 {
		return Limits{}, fe
	}
	after := s.configLimits()
	if ttl != nil {
		after.SessionTTL, after.TTLFromConfig = time.Duration(*ttl)*time.Minute, false
	}
	if idle != nil {
		after.IdleTimeout, after.IdleFromConfig = time.Duration(*idle)*time.Minute, false
	}
	if after.IdleTimeout > after.SessionTTL {
		return Limits{}, LimitErrors{"idle_timeout_minutes": "idle_over_ttl"}
	}
	if after == before {
		return after, nil
	}
	a := audit.ActorFrom(ctx)
	if _, err := tx.Exec(ctx, `
UPDATE console_session_settings SET session_ttl_minutes = $1, idle_timeout_minutes = $2,
    updated_at = now(), updated_by = $3`, ttl, idle, a.Name); err != nil {
		return Limits{}, fmt.Errorf("store console session settings: %w", err)
	}
	if err := audit.Record(ctx, tx, audit.Entry{
		Action: "settings.sessions", TargetType: "settings", TargetName: "console_sessions",
		Before: before.View(), After: after.View(),
	}); err != nil {
		return Limits{}, err
	}
	// This console sees the change at once (others within 30 seconds).
	s.limits.mu.Lock()
	s.limits.read = time.Time{}
	s.limits.mu.Unlock()
	return after, nil
}
