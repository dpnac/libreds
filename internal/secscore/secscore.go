// Package secscore computes the security score: checks of the accounts,
// the computers and the configuration (accounts without a second factor,
// inactive accounts, too many administrators, computers without LAPS, a
// single domain controller, no backup…). Each check is worth a number of
// points (its impact) and links to the page that corrects it; the score
// is the share of the points earned. A snapshot is kept every day for the
// trend.
package secscore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/sso"
	"github.com/dpnac/libreds/internal/updates"
)

// Categories.
const (
	CategoryIdentities     = "identities"
	CategoryAdmins         = "admins"
	CategoryDevices        = "devices"
	CategoryInfrastructure = "infrastructure"
	CategoryOperations     = "operations"
)

// Categories in the order of the console.
var Categories = []string{CategoryIdentities, CategoryAdmins, CategoryDevices, CategoryInfrastructure, CategoryOperations}

// Statuses of a check.
const (
	StatusPass    = "pass"
	StatusPartial = "partial"
	StatusFail    = "fail"
	// StatusNotApplicable: nothing to check (no single sign-on, no
	// computer…); the check does not count.
	StatusNotApplicable = "not_applicable"
	// StatusError: the data could not be read; the check does not count.
	StatusError = "error"
)

// Resolutions recorded by an administrator.
const (
	// ResolutionAlternate: handled otherwise (another tool, a measure
	// outside LibreDS): the check earns its points.
	ResolutionAlternate = "alternate"
	// ResolutionAccepted: the risk is accepted: no points, out of the
	// list of actions.
	ResolutionAccepted = "accepted"
)

// Errors.
var (
	ErrUnknownCheck = errors.New("unknown check")
	ErrInvalid      = errors.New("invalid resolution")
)

// maxItems: affected items listed per check.
const maxItems = 50

// Item is an account, a computer or a controller a check found at fault.
type Item struct {
	ID     string     `json:"id,omitempty"`
	Name   string     `json:"name"`
	Detail string     `json:"detail,omitempty"`
	At     *time.Time `json:"at,omitempty"`
}

// Resolution is how an administrator settled a check.
type Resolution struct {
	Kind   string    `json:"kind"`
	Reason string    `json:"reason"`
	By     string    `json:"by"`
	At     time.Time `json:"at"`
}

// Check is the result of one check.
type Check struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	// Impact is what the check is worth; Points what it earns now.
	Impact int     `json:"impact"`
	Status string  `json:"status"`
	Points float64 `json:"points"`
	// Affected of Total items are at fault (Total 0: a setting).
	Affected int    `json:"affected"`
	Total    int    `json:"total"`
	Items    []Item `json:"items"`
	// ItemsHidden: items exist but the caller may not see them.
	ItemsHidden bool `json:"items_hidden,omitempty"`
	// Details are the values checked (password length…).
	Details map[string]any `json:"details,omitempty"`
	// Link is the page of the console that corrects it.
	Link       string      `json:"link"`
	Resolution *Resolution `json:"resolution,omitempty"`
	Error      string      `json:"error,omitempty"`

	// itemsPermission: the permission needed to see the items.
	itemsPermission string
}

// ItemsPermission is the permission needed to see the items of c.
func (c Check) ItemsPermission() string { return c.itemsPermission }

// Counts reports whether the check is part of the score.
func (c Check) Counts() bool { return c.Status != StatusNotApplicable && c.Status != StatusError }

// CategoryScore sums the checks of a category.
type CategoryScore struct {
	ID        string  `json:"id"`
	Points    float64 `json:"points"`
	MaxPoints int     `json:"max_points"`
}

// Report is the score and its checks.
type Report struct {
	// Score from 0 to 100: Points out of MaxPoints.
	Score      int             `json:"score"`
	Points     float64         `json:"points"`
	MaxPoints  int             `json:"max_points"`
	Categories []CategoryScore `json:"categories"`
	Checks     []Check         `json:"checks"`
	ComputedAt time.Time       `json:"computed_at"`
}

// Day is a daily snapshot.
type Day struct {
	Day       string             `json:"day"`
	Score     int                `json:"score"`
	Points    float64            `json:"points"`
	MaxPoints int                `json:"max_points"`
	Checks    map[string]float64 `json:"checks"`
}

// Service computes the score. Each source may be nil: its checks are then
// not applicable.
type Service struct {
	pool *pgxpool.Pool

	Users           func(ctx context.Context) ([]directory.User, error)
	Groups          func(ctx context.Context) ([]directory.Group, error)
	PasswordPolicy  func(ctx context.Context) (directory.PasswordPolicy, error)
	SSO             func(ctx context.Context) (sso.Settings, error)
	MFA             func(ctx context.Context, users []directory.User) ([]sso.UserMFA, error)
	ConsoleAccounts func(ctx context.Context) ([]auth.AccountMFA, error)
	Controllers     func(ctx context.Context) ([]dc.Controller, error)
	Updates         func() updates.Status
	// Version of the console, compared to the agents and controllers.
	Version string

	now func() time.Time

	mu       sync.Mutex
	cached   []Check
	cachedAt time.Time
}

// cacheFor: a computed report is reused this long (the directory is read
// in full).
const cacheFor = time.Minute

// keepDays: daily snapshots kept.
const keepDays = 400

// New returns a service.
func New(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool, now: time.Now}
}

// Report returns the score, computed at most a minute ago unless fresh.
func (s *Service) Report(ctx context.Context, fresh bool) (Report, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if fresh || s.cached == nil || now.Sub(s.cachedAt) > cacheFor {
		s.cached, s.cachedAt = s.compute(ctx), now
	}
	res, err := s.resolutions(ctx)
	if err != nil {
		return Report{}, err
	}
	checks := make([]Check, len(s.cached))
	for i, c := range s.cached {
		c.Items = slices.Clone(c.Items)
		if r, ok := res[c.ID]; ok {
			c.Resolution = &r
			if r.Kind == ResolutionAlternate && c.Counts() {
				c.Points = float64(c.Impact)
			}
		}
		checks[i] = c
	}
	return summarize(checks, s.cachedAt), nil
}

func summarize(checks []Check, at time.Time) Report {
	r := Report{Checks: checks, ComputedAt: at.UTC()}
	byCat := map[string]*CategoryScore{}
	for _, id := range Categories {
		cs := &CategoryScore{ID: id}
		byCat[id] = cs
	}
	for _, c := range checks {
		if !c.Counts() {
			continue
		}
		r.Points += c.Points
		r.MaxPoints += c.Impact
		if cs := byCat[c.Category]; cs != nil {
			cs.Points += c.Points
			cs.MaxPoints += c.Impact
		}
	}
	for _, id := range Categories {
		cs := byCat[id]
		cs.Points = round1(cs.Points)
		r.Categories = append(r.Categories, *cs)
	}
	r.Points = round1(r.Points)
	if r.MaxPoints > 0 {
		r.Score = int(math.Round(100 * r.Points / float64(r.MaxPoints)))
	}
	return r
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

// Known reports whether id names a check.
func Known(id string) bool {
	return slices.ContainsFunc(definitions, func(d definition) bool { return d.id == id })
}

func (s *Service) resolutions(ctx context.Context) (map[string]Resolution, error) {
	rows, err := s.pool.Query(ctx, `SELECT check_id, kind, reason, created_by, created_at FROM security_score_resolutions`)
	if err != nil {
		return nil, fmt.Errorf("security score resolutions: %w", err)
	}
	defer rows.Close()
	out := map[string]Resolution{}
	for rows.Next() {
		var id string
		var r Resolution
		if err := rows.Scan(&id, &r.Kind, &r.Reason, &r.By, &r.At); err != nil {
			return nil, fmt.Errorf("security score resolutions: %w", err)
		}
		r.At = r.At.UTC()
		out[id] = r
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("security score resolutions: %w", err)
	}
	return out, nil
}

// Resolve records how a check is settled.
func (s *Service) Resolve(ctx context.Context, id, kind, reason string) (Resolution, error) {
	if !Known(id) {
		return Resolution{}, ErrUnknownCheck
	}
	if kind != ResolutionAlternate && kind != ResolutionAccepted {
		return Resolution{}, fmt.Errorf("%w: kind", ErrInvalid)
	}
	if n := len([]rune(reason)); n == 0 || n > 500 {
		return Resolution{}, fmt.Errorf("%w: reason", ErrInvalid)
	}
	actor := audit.ActorFrom(ctx).Name
	var r Resolution
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var before *Resolution
		var b Resolution
		err := tx.QueryRow(ctx, `SELECT kind, reason, created_by, created_at FROM security_score_resolutions WHERE check_id = $1`, id).
			Scan(&b.Kind, &b.Reason, &b.By, &b.At)
		switch {
		case err == nil:
			before = &b
		case !errors.Is(err, pgx.ErrNoRows):
			return fmt.Errorf("read resolution: %w", err)
		}
		if err := tx.QueryRow(ctx, `
INSERT INTO security_score_resolutions (check_id, kind, reason, created_by) VALUES ($1, $2, $3, $4)
ON CONFLICT (check_id) DO UPDATE SET kind = $2, reason = $3, created_by = $4, created_at = now()
RETURNING kind, reason, created_by, created_at`, id, kind, reason, actor).Scan(&r.Kind, &r.Reason, &r.By, &r.At); err != nil {
			return fmt.Errorf("record resolution: %w", err)
		}
		r.At = r.At.UTC()
		e := audit.Entry{Action: "security_score.resolve", TargetType: "security_check", TargetID: id, TargetName: id,
			After: map[string]any{"kind": r.Kind, "reason": r.Reason}}
		if before != nil {
			e.Before = map[string]any{"kind": before.Kind, "reason": before.Reason}
		}
		return audit.Record(ctx, tx, e)
	})
	return r, err //nolint:wrapcheck // wrapped in the callback.
}

// Unresolve forgets how a check was settled.
func (s *Service) Unresolve(ctx context.Context, id string) error {
	if !Known(id) {
		return ErrUnknownCheck
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped in the callback.
		var b Resolution
		err := tx.QueryRow(ctx, `DELETE FROM security_score_resolutions WHERE check_id = $1 RETURNING kind, reason`, id).
			Scan(&b.Kind, &b.Reason)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("forget resolution: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "security_score.unresolve", TargetType: "security_check",
			TargetID: id, TargetName: id, Before: map[string]any{"kind": b.Kind, "reason": b.Reason}})
	})
}

// History returns the daily snapshots of the last days, oldest first.
func (s *Service) History(ctx context.Context, days int) ([]Day, error) {
	rows, err := s.pool.Query(ctx, `
SELECT to_char(day, 'YYYY-MM-DD'), score, points::float8, max_points, checks FROM security_score_history
WHERE day > $1::date - $2::int ORDER BY day`, s.today(), days)
	if err != nil {
		return nil, fmt.Errorf("security score history: %w", err)
	}
	defer rows.Close()
	out := []Day{}
	for rows.Next() {
		var d Day
		var checks []byte
		if err := rows.Scan(&d.Day, &d.Score, &d.Points, &d.MaxPoints, &checks); err != nil {
			return nil, fmt.Errorf("security score history: %w", err)
		}
		d.Checks = map[string]float64{}
		_ = json.Unmarshal(checks, &d.Checks)
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("security score history: %w", err)
	}
	return out, nil
}

func (s *Service) today() string { return s.now().Format(time.DateOnly) }

// Snapshot records today's score, replacing an earlier one of the day,
// and forgets the snapshots older than keepDays.
func (s *Service) Snapshot(ctx context.Context) (Report, error) {
	r, err := s.Report(ctx, true)
	if err != nil {
		return Report{}, err
	}
	checks := map[string]float64{}
	for _, c := range r.Checks {
		if c.Counts() {
			checks[c.ID] = c.Points
		}
	}
	day := s.today()
	if _, err := s.pool.Exec(ctx, `
INSERT INTO security_score_history (day, score, points, max_points, checks, computed_at) VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (day) DO UPDATE SET score = $2, points = $3, max_points = $4, checks = $5, computed_at = $6`,
		day, r.Score, r.Points, r.MaxPoints, checks, r.ComputedAt); err != nil {
		return Report{}, fmt.Errorf("record security score: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM security_score_history WHERE day <= $1::date - $2::int`, day, keepDays); err != nil {
		return Report{}, fmt.Errorf("forget security scores: %w", err)
	}
	return r, nil
}

// Run records a snapshot once a day (checked every interval). The primary
// only.
func (s *Service) Run(ctx context.Context, interval time.Duration, warn func(msg string, args ...any)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		var n int
		err := s.pool.QueryRow(ctx, `SELECT count(*) FROM security_score_history WHERE day = $1`, s.today()).Scan(&n)
		if err == nil && n == 0 {
			_, err = s.Snapshot(ctx)
		}
		if err != nil && ctx.Err() == nil {
			warn("security score not recorded", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
