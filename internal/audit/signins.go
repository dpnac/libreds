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

// Sign-in sources: where an account signed in.
const (
	// SourceConsole is the administration console (accounts).
	SourceConsole = "console"
	// SourceSSO is the single sign-on of directory users (sign-in page,
	// Mon espace).
	SourceSSO = "sso"
	// SourceApp is an application answered by the single sign-on.
	SourceApp = "app"
)

// signInActions maps each source to the audit action it reads.
var signInActions = map[string]string{
	SourceConsole: "auth.login",
	SourceSSO:     "sso.sign_in",
	SourceApp:     "sso.app_access",
}

// SignInSources lists the valid sources.
func SignInSources() []string { return []string{SourceConsole, SourceSSO, SourceApp} }

// SignIn is one entry of the sign-in log, read from the audit.
type SignIn struct {
	ID         int64     `json:"id"`
	OccurredAt time.Time `json:"occurred_at"`
	Source     string    `json:"source"`
	// Account is the name typed or the account's login; AccountID the
	// console account (UUID) or the directory user (GUID), empty for an
	// unknown name.
	Account   string   `json:"account"`
	AccountID string   `json:"account_id,omitempty"`
	IP        string   `json:"ip,omitempty"`
	UserAgent string   `json:"user_agent,omitempty"`
	Outcome   Outcome  `json:"outcome"`
	Reason    string   `json:"reason,omitempty"`
	Methods   []string `json:"methods,omitempty"`
	AppID     string   `json:"app_id,omitempty"`
	AppName   string   `json:"app_name,omitempty"`
	// SessionEnded: too many wrong codes ended the pending sign-in.
	SessionEnded bool `json:"session_ended,omitempty"`
	// ConditionalAccess: the rules that applied (single sign-on).
	ConditionalAccess []SignInRule `json:"conditional_access,omitempty"`
}

// SignInRule is what a conditional access rule did at a sign-in (see
// sso.CAResult, which writes it).
type SignInRule struct {
	Rule    string `json:"rule"`
	Name    string `json:"name"`
	Action  string `json:"action"`
	Report  bool   `json:"report,omitempty"`
	Outcome string `json:"outcome"`
}

// SignInFilter narrows SignIns. Zero values mean no constraint.
type SignInFilter struct {
	Source    string
	Outcome   Outcome
	AccountID string
	Query     string // substring of the account name or the address
	Since     time.Time
	Until     time.Time
	BeforeID  int64
	Limit     int
}

func signInWhere(f SignInFilter) ([]string, []any) {
	var (
		where []string
		args  []any
	)
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if a, ok := signInActions[f.Source]; ok {
		add("action = $%d", a)
	} else {
		add("action = ANY($%d)", []string{signInActions[SourceConsole], signInActions[SourceSSO], signInActions[SourceApp]})
	}
	if f.Outcome != "" {
		add("outcome = $%d", string(f.Outcome))
	}
	if f.AccountID != "" {
		add("target_id = $%d", f.AccountID)
	}
	if f.Query != "" {
		args = append(args, "%"+escapeLike(f.Query)+"%")
		n := len(args)
		where = append(where, fmt.Sprintf("(target_name ILIKE $%d OR actor_ip ILIKE $%d OR details->>'app' ILIKE $%d)", n, n, n))
	}
	if !f.Since.IsZero() {
		add("occurred_at >= $%d", f.Since)
	}
	if !f.Until.IsZero() {
		add("occurred_at < $%d", f.Until)
	}
	return where, args
}

// SignIns returns sign-ins newest first.
func SignIns(ctx context.Context, q db.Querier, f SignInFilter) ([]SignIn, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	where, args := signInWhere(f)
	if f.BeforeID > 0 {
		args = append(args, f.BeforeID)
		where = append(where, fmt.Sprintf("id < $%d", len(args)))
	}
	args = append(args, f.Limit)
	sql := `SELECT id, occurred_at, action, target_id, target_name, actor_ip, user_agent, outcome, details
FROM audit_events WHERE ` + strings.Join(where, " AND ") + fmt.Sprintf(" ORDER BY id DESC LIMIT $%d", len(args))
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("list sign-ins: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (SignIn, error) {
		var (
			e       SignIn
			action  string
			outcome string
			details []byte
		)
		if err := row.Scan(&e.ID, &e.OccurredAt, &action, &e.AccountID, &e.Account, &e.IP, &e.UserAgent, &outcome, &details); err != nil {
			return e, err //nolint:wrapcheck // wrapped by the caller below.
		}
		e.Outcome = Outcome(outcome)
		for src, a := range signInActions {
			if a == action {
				e.Source = src
			}
		}
		fillSignIn(&e, details)
		return e, nil
	})
	if err != nil {
		return nil, fmt.Errorf("list sign-ins: %w", err)
	}
	return out, nil
}

// fillSignIn reads the details of a sign-in event. The console records
// one method ("password", "totp", "recovery_code"); the single sign-on
// the list of the session's methods.
func fillSignIn(e *SignIn, raw []byte) {
	if len(raw) == 0 {
		return
	}
	var d struct {
		Reason   string       `json:"reason"`
		Method   string       `json:"method"`
		Methods  []string     `json:"methods"`
		ClientID string       `json:"client_id"`
		App      string       `json:"app"`
		Session  string       `json:"session"`
		CA       []SignInRule `json:"ca"`
	}
	if json.Unmarshal(raw, &d) != nil {
		return
	}
	e.Reason, e.AppID, e.AppName = d.Reason, d.ClientID, d.App
	e.Methods = d.Methods
	if d.Method != "" {
		e.Methods = []string{d.Method}
	}
	e.SessionEnded = d.Session == "ended"
	e.ConditionalAccess = d.CA
}

// RepeatedFailure groups failed sign-ins of one name from one address.
type RepeatedFailure struct {
	Account  string    `json:"account"`
	IP       string    `json:"ip"`
	Failures int       `json:"failures"`
	LastAt   time.Time `json:"last_at"`
}

// SignInSummary counts the sign-ins of a period and lists the names and
// addresses with repeated failures (at least minFailures).
type SignInSummary struct {
	Since    time.Time         `json:"since"`
	Success  int               `json:"success"`
	Failure  int               `json:"failure"`
	Repeated []RepeatedFailure `json:"repeated"`
}

// SummarizeSignIns counts the sign-ins since a time.
func SummarizeSignIns(ctx context.Context, q db.Querier, since time.Time, minFailures, maxRepeated int) (SignInSummary, error) {
	s := SignInSummary{Since: since, Repeated: []RepeatedFailure{}}
	where, args := signInWhere(SignInFilter{Since: since})
	cond := strings.Join(where, " AND ")
	err := q.QueryRow(ctx, `SELECT count(*) FILTER (WHERE outcome = 'success'), count(*) FILTER (WHERE outcome = 'failure')
FROM audit_events WHERE `+cond, args...).Scan(&s.Success, &s.Failure)
	if err != nil {
		return s, fmt.Errorf("count sign-ins: %w", err)
	}
	args = append(args, minFailures, maxRepeated)
	rows, err := q.Query(ctx, fmt.Sprintf(`SELECT lower(target_name), actor_ip, count(*), max(occurred_at)
FROM audit_events WHERE %s AND outcome = 'failure'
GROUP BY lower(target_name), actor_ip HAVING count(*) >= $%d
ORDER BY count(*) DESC, max(occurred_at) DESC LIMIT $%d`, cond, len(args)-1, len(args)), args...)
	if err != nil {
		return s, fmt.Errorf("repeated sign-in failures: %w", err)
	}
	rep, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (RepeatedFailure, error) {
		var r RepeatedFailure
		err := row.Scan(&r.Account, &r.IP, &r.Failures, &r.LastAt)
		return r, err //nolint:wrapcheck // wrapped by the caller below.
	})
	if err != nil {
		return s, fmt.Errorf("repeated sign-in failures: %w", err)
	}
	if rep != nil {
		s.Repeated = rep
	}
	return s, nil
}
