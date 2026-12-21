// Package health watches LibreDS and the bricks it drives and raises
// alerts: controller unreachable, replication or SYSVOL failing,
// certificate expiring, backup or task failed, e-mail or webhook failing,
// single sign-on down, export failing… An alert is recorded when it
// appears, followed while it lasts, and resolved when it is gone; both
// changes go to the GELF "health" stream.
package health

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/gelf"
	"github.com/dpnac/libreds/internal/sso"
	"github.com/dpnac/libreds/internal/updates"
)

// Severities.
const (
	Critical = "critical"
	Warning  = "warning"
	Info     = "info"
)

// Alert is one problem.
type Alert struct {
	Key string `json:"key"`
	// Kind names the problem (the console has a text for each), Subject
	// what it is about (a controller, a name…).
	Kind       string         `json:"kind"`
	Subject    string         `json:"subject,omitempty"`
	Severity   string         `json:"severity"`
	Domain     string         `json:"domain"`
	Message    string         `json:"message"`
	Details    map[string]any `json:"details,omitempty"`
	RaisedAt   time.Time      `json:"raised_at"`
	SeenAt     time.Time      `json:"seen_at"`
	ResolvedAt *time.Time     `json:"resolved_at,omitempty"`

	// after: the condition must last this long before it is raised.
	after time.Duration
}

func newAlert(kind, subject, severity, domain, message string, details map[string]any) Alert {
	key := kind
	if subject != "" {
		key += ":" + subject
	}
	return Alert{Key: key, Kind: kind, Subject: subject, Severity: severity, Domain: domain, Message: message, Details: details}
}

// Service checks the health and keeps the alerts.
type Service struct {
	pool *pgxpool.Pool
	// Controllers lists the domain controllers (nil: none checked).
	Controllers func(ctx context.Context) ([]dc.Controller, error)
	// Version of the console, compared to the controllers'.
	Version string
	// Updates returns the last check of new versions (nil: none).
	Updates func() updates.Status
	// SSO returns the single sign-on settings and state (nil: none).
	SSO func(ctx context.Context) (sso.Settings, error)
	// GELF receives the changes (nil: none).
	GELF *gelf.Service
	now  func() time.Time

	mu sync.Mutex
	// pending: conditions seen but not lasting long enough yet.
	pending map[string]time.Time
}

// New returns a service.
func New(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool, now: time.Now, pending: map[string]time.Time{}}
}

// Thresholds.
const (
	// unreachableAfter: a controller silent for longer is unreachable
	// (its companion calls every minute).
	unreachableAfter = 5 * time.Minute
	certWarning      = 14 * 24 * time.Hour
	certCritical     = 3 * 24 * time.Hour
	// backupMissing: no successful backup for this long.
	backupMissing = 7 * 24 * time.Hour
	// deviceSilent: a computer not seen for longer is listed.
	deviceSilent = 72 * time.Hour
	// webhookFailures: consecutive failures before an alert.
	webhookFailures = 3
	// keepResolved: resolved alerts listed and kept.
	keepResolved = 7 * 24 * time.Hour
	// maxNames listed in an aggregated alert.
	maxNames = 20
)

// Check returns the problems present now.
func (s *Service) Check(ctx context.Context) ([]Alert, error) {
	var out []Alert
	var errs []error
	for _, check := range []func(context.Context) ([]Alert, error){
		s.controllers, s.certificates, s.backups, s.tasks, s.mail, s.webhooks, s.devices, s.radius,
		s.singleSignOn, s.export, s.updates,
	} {
		as, err := check(ctx)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, as...)
	}
	return out, errors.Join(errs...)
}

// Sync checks, records the new alerts, follows the present ones and
// resolves the others. A failed check resolves nothing of its own: the
// alerts are kept as they are.
func (s *Service) Sync(ctx context.Context) error {
	found, checkErr := s.Check(ctx)
	now := s.now()
	present := map[string]Alert{}
	s.mu.Lock()
	seen := map[string]bool{}
	for _, a := range found {
		seen[a.Key] = true
		if a.after > 0 {
			first, ok := s.pending[a.Key]
			if !ok {
				s.pending[a.Key] = now
				continue
			}
			if now.Sub(first) < a.after {
				continue
			}
		}
		present[a.Key] = a
	}
	for k := range s.pending {
		if !seen[k] {
			delete(s.pending, k)
		}
	}
	s.mu.Unlock()

	var raised, resolved []Alert
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		open, err := s.list(ctx, tx, `WHERE resolved_at IS NULL FOR UPDATE`)
		if err != nil {
			return err
		}
		openBy := map[string]Alert{}
		for _, a := range open {
			openBy[a.Key] = a
		}
		for _, a := range present {
			details, err := marshal(a.Details)
			if err != nil {
				return err
			}
			old, wasOpen := openBy[a.Key]
			if _, err := tx.Exec(ctx, `
INSERT INTO health_alerts (key, kind, subject, severity, domain, message, details, raised_at, seen_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
ON CONFLICT (key) DO UPDATE SET kind = $2, subject = $3, severity = $4, domain = $5, message = $6, details = $7,
    seen_at = $8,
    raised_at = CASE WHEN health_alerts.resolved_at IS NULL THEN health_alerts.raised_at ELSE $8 END,
    resolved_at = NULL`,
				a.Key, a.Kind, a.Subject, a.Severity, a.Domain, a.Message, details, now); err != nil {
				return fmt.Errorf("record health alert: %w", err)
			}
			if !wasOpen || old.Severity != a.Severity {
				a.RaisedAt = now
				raised = append(raised, a)
			}
		}
		// A check that failed says nothing about what it covers: resolve
		// nothing then.
		for _, a := range open {
			if _, ok := present[a.Key]; ok || checkErr != nil {
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE health_alerts SET resolved_at = $2 WHERE key = $1`, a.Key, now); err != nil {
				return fmt.Errorf("resolve health alert: %w", err)
			}
			a.ResolvedAt = &now
			resolved = append(resolved, a)
		}
		_, err = tx.Exec(ctx, `DELETE FROM health_alerts WHERE resolved_at < $1`, now.Add(-keepResolved))
		if err != nil {
			return fmt.Errorf("prune health alerts: %w", err)
		}
		return nil
	})
	if err != nil {
		return err //nolint:wrapcheck // wrapped inside.
	}
	for _, a := range raised {
		s.emit(ctx, a, false)
	}
	for _, a := range resolved {
		s.emit(ctx, a, true)
	}
	return checkErr
}

func marshal(v map[string]any) ([]byte, error) {
	if len(v) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("health alert details: %w", err)
	}
	return b, nil
}

// levels maps a severity to a GELF (syslog) level.
var levels = map[string]int{Critical: gelf.LevelCritical, Warning: gelf.LevelWarning, Info: gelf.LevelInfo}

func (s *Service) emit(ctx context.Context, a Alert, resolved bool) {
	state, level, short := "raised", levels[a.Severity], a.Message
	if resolved {
		state, level, short = "resolved", gelf.LevelNotice, "resolved: "+a.Message
	}
	f := map[string]any{
		"alert": a.Key, "alert_kind": a.Kind, "subject": a.Subject, "severity": a.Severity, "domain": a.Domain,
		"state": state,
	}
	if d, err := marshal(a.Details); err == nil && d != nil {
		f["details"] = json.RawMessage(d)
	}
	if resolved {
		f["duration_seconds"] = int(a.ResolvedAt.Sub(a.RaisedAt).Seconds())
	}
	s.GELF.Emit(ctx, gelf.StreamHealth, "", gelf.Message{Short: short, Level: level, Fields: f})
}

// List returns the open alerts, most severe first, then the ones resolved
// within the last 24 hours.
func (s *Service) List(ctx context.Context) ([]Alert, error) {
	as, err := s.list(ctx, s.pool, `WHERE resolved_at IS NULL OR resolved_at > now() - interval '24 hours'`)
	if err != nil {
		return nil, err
	}
	rank := map[string]int{Critical: 0, Warning: 1, Info: 2}
	sort.SliceStable(as, func(i, j int) bool {
		a, b := as[i], as[j]
		if (a.ResolvedAt == nil) != (b.ResolvedAt == nil) {
			return a.ResolvedAt == nil
		}
		if a.ResolvedAt == nil && rank[a.Severity] != rank[b.Severity] {
			return rank[a.Severity] < rank[b.Severity]
		}
		if a.ResolvedAt != nil {
			return a.ResolvedAt.After(*b.ResolvedAt)
		}
		return a.RaisedAt.After(b.RaisedAt)
	})
	return as, nil
}

func (s *Service) list(ctx context.Context, q db.Querier, where string) ([]Alert, error) {
	rows, err := q.Query(ctx, `
SELECT key, kind, subject, severity, domain, message, details, raised_at, seen_at, resolved_at
FROM health_alerts `+where)
	if err != nil {
		return nil, fmt.Errorf("list health alerts: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Alert, error) {
		var a Alert
		var details []byte
		if err := r.Scan(&a.Key, &a.Kind, &a.Subject, &a.Severity, &a.Domain, &a.Message, &details, &a.RaisedAt,
			&a.SeenAt, &a.ResolvedAt); err != nil {
			return a, err //nolint:wrapcheck // wrapped below.
		}
		if details != nil {
			_ = json.Unmarshal(details, &a.Details)
		}
		return a, nil
	})
	if err != nil {
		return nil, fmt.Errorf("list health alerts: %w", err)
	}
	return out, nil
}

// Run checks every interval until ctx ends, after a first wait that
// lets the companions and the single sign-on come back after a restart.
func (s *Service) Run(ctx context.Context, first, interval time.Duration, warn func(msg string, args ...any)) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(first):
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := s.Sync(ctx); err != nil && ctx.Err() == nil {
			warn("health check incomplete", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
