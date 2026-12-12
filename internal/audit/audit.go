// Package audit records administrative actions: who did what, when, and
// the state before and after. Events are written in the same transaction
// as the change they describe, so a change cannot exist without its trace.
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/db"
)

// Outcome of an audited action.
type Outcome string

// Outcomes.
const (
	Success Outcome = "success"
	Failure Outcome = "failure"
)

// Actor identifies who performed an action.
type Actor struct {
	ID        string // empty for the system or an unauthenticated caller
	Name      string
	IP        string
	UserAgent string
	RequestID string
}

// System is the actor for background work.
var System = Actor{Name: "system"}

// Event is one audit record.
type Event struct {
	ID         int64           `json:"id"`
	OccurredAt time.Time       `json:"occurred_at"`
	ActorID    string          `json:"actor_id,omitempty"`
	ActorName  string          `json:"actor_name"`
	ActorIP    string          `json:"actor_ip,omitempty"`
	UserAgent  string          `json:"user_agent,omitempty"`
	RequestID  string          `json:"request_id,omitempty"`
	Action     string          `json:"action"`
	TargetType string          `json:"target_type,omitempty"`
	TargetID   string          `json:"target_id,omitempty"`
	TargetName string          `json:"target_name,omitempty"`
	Outcome    Outcome         `json:"outcome"`
	Before     json.RawMessage `json:"before,omitempty"`
	After      json.RawMessage `json:"after,omitempty"`
	Details    json.RawMessage `json:"details,omitempty"`
}

// Entry is what callers provide to Record.
type Entry struct {
	Action     string
	TargetType string
	TargetID   string
	TargetName string
	Outcome    Outcome
	// Before and After are marshalled to JSON. They must never contain
	// secrets: pass redacted views of the objects.
	Before  any
	After   any
	Details any
}

type actorKey struct{}

// WithActor attaches the actor to ctx.
func WithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, a)
}

// ActorFrom returns the actor attached to ctx, or System.
func ActorFrom(ctx context.Context) Actor {
	if a, ok := ctx.Value(actorKey{}).(Actor); ok {
		return a
	}
	return System
}

// Record inserts an audit event for the actor in ctx.
func Record(ctx context.Context, q db.Querier, e Entry) error {
	a := ActorFrom(ctx)
	if e.Outcome == "" {
		e.Outcome = Success
	}
	before, err := marshal(e.Before)
	if err != nil {
		return fmt.Errorf("audit %s: before: %w", e.Action, err)
	}
	after, err := marshal(e.After)
	if err != nil {
		return fmt.Errorf("audit %s: after: %w", e.Action, err)
	}
	details, err := marshal(e.Details)
	if err != nil {
		return fmt.Errorf("audit %s: details: %w", e.Action, err)
	}
	var actorID any
	if a.ID != "" {
		actorID = a.ID
	}
	_, err = q.Exec(ctx, `
INSERT INTO audit_events (actor_id, actor_name, actor_ip, user_agent, request_id,
    action, target_type, target_id, target_name, outcome, before, after, details)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		actorID, a.Name, a.IP, truncate(a.UserAgent, 512), a.RequestID,
		e.Action, e.TargetType, e.TargetID, e.TargetName, string(e.Outcome), before, after, details)
	if err != nil {
		return fmt.Errorf("audit %s: %w", e.Action, err)
	}
	return nil
}

func marshal(v any) ([]byte, error) {
	if v == nil {
		return nil, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	return b, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// Filter narrows a List query. Zero values mean no constraint.
type Filter struct {
	Action     string // exact action, or prefix ending in "." (e.g. "auth.")
	ActorID    string
	TargetType string
	TargetID   string
	Outcome    Outcome
	Since      time.Time
	Until      time.Time
	Query      string // substring of actor, target name or action
	// BeforeID returns events older than this ID (cursor pagination).
	BeforeID int64
	Limit    int
}

// List returns events newest first.
func List(ctx context.Context, q db.Querier, f Filter) ([]Event, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	var (
		where []string
		args  []any
	)
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if f.Action != "" {
		if strings.HasSuffix(f.Action, ".") {
			add("starts_with(action, $%d)", f.Action)
		} else {
			add("action = $%d", f.Action)
		}
	}
	if f.ActorID != "" {
		add("actor_id = $%d", f.ActorID)
	}
	if f.TargetType != "" {
		add("target_type = $%d", f.TargetType)
	}
	if f.TargetID != "" {
		add("target_id = $%d", f.TargetID)
	}
	if f.Outcome != "" {
		add("outcome = $%d", string(f.Outcome))
	}
	if !f.Since.IsZero() {
		add("occurred_at >= $%d", f.Since)
	}
	if !f.Until.IsZero() {
		add("occurred_at < $%d", f.Until)
	}
	if f.Query != "" {
		args = append(args, "%"+escapeLike(f.Query)+"%")
		n := len(args)
		where = append(where, fmt.Sprintf("(actor_name ILIKE $%d OR target_name ILIKE $%d OR action ILIKE $%d)", n, n, n))
	}
	if f.BeforeID > 0 {
		add("id < $%d", f.BeforeID)
	}
	sql := `SELECT id, occurred_at, coalesce(actor_id::text, ''), actor_name, actor_ip, user_agent, request_id,
    action, target_type, target_id, target_name, outcome, before, after, details
FROM audit_events`
	if len(where) > 0 {
		sql += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, f.Limit)
	sql += fmt.Sprintf(" ORDER BY id DESC LIMIT $%d", len(args))

	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	events, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Event, error) {
		var e Event
		var outcome string
		err := row.Scan(&e.ID, &e.OccurredAt, &e.ActorID, &e.ActorName, &e.ActorIP, &e.UserAgent, &e.RequestID,
			&e.Action, &e.TargetType, &e.TargetID, &e.TargetName, &outcome, &e.Before, &e.After, &e.Details)
		e.Outcome = Outcome(outcome)
		return e, err //nolint:wrapcheck // wrapped by the caller below.
	})
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	return events, nil
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
