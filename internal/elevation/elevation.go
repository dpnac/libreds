// Package elevation gives temporary administrator rights on enrolled
// computers: members of a rule's groups ask, from Mon espace, for sudo
// (Linux) or the local Administrators group (Windows) on the rule's
// computers for a few hours, with a reason; an administrator holding
// elevation.approve accepts or refuses. The hours start at the approval;
// the agents apply the grant and take it back at its end, on their own
// clock when the console is out of reach.
package elevation

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/devices"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/mail"
)

// Limits.
const (
	// MaxHours bounds the duration of an elevation.
	MaxHours = 8
	// AnswerWithin: a request not answered in time expires.
	AnswerWithin = 24 * time.Hour
	maxNameLen   = 64
	maxDescLen   = 256
	maxReasonLen = 500
	maxNoteLen   = 500
	maxGroups    = 50
	maxHosts     = 500
	listLimit    = 500
	mailTimeout  = 2 * time.Minute
)

// answerInterval is AnswerWithin for PostgreSQL.
var answerInterval = fmt.Sprintf("%d seconds", int(AnswerWithin.Seconds()))

// Audit target types.
const (
	TargetRule    = "elevation_rule"
	TargetRequest = "elevation"
)

// Request statuses.
const (
	Pending   = "pending"
	Active    = "active"
	Denied    = "denied"
	Expired   = "expired"
	Revoked   = "revoked"
	Cancelled = "cancelled"
)

// Errors.
var (
	ErrNotFound    = errors.New("elevation: not found")
	ErrNameTaken   = errors.New("elevation: rule name taken")
	ErrNotEligible = errors.New("elevation: the account may not ask for this elevation")
	ErrOpen        = errors.New("elevation: a request for this rule is already pending or active")
	// ErrState: the request is not in a state that allows the action.
	ErrState = errors.New("elevation: request already decided or ended")
	// ErrSelfApproval: nobody approves their own request.
	ErrSelfApproval = errors.New("elevation: own request")
	// ErrLogin: the account's name cannot be written in sudoers.
	ErrLogin = errors.New("elevation: unsupported account name")
)

// FieldErrors maps an input field to a validation code.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

// Rule lets the members of groups ask for an elevation on computers.
type Rule struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Groups      []string  `json:"groups"`
	AllHosts    bool      `json:"all_hosts"`
	Hosts       []string  `json:"hosts"` // device ids
	NoPassword  bool      `json:"no_password"`
	MaxHours    int       `json:"max_hours"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// RuleInput creates or replaces a rule.
type RuleInput struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Groups      []string `json:"groups"`
	AllHosts    bool     `json:"all_hosts"`
	Hosts       []string `json:"hosts"`
	NoPassword  bool     `json:"no_password"`
	// MaxHours defaults to 4.
	MaxHours int `json:"max_hours"`
	// Enabled defaults to true.
	Enabled *bool `json:"enabled"`
}

// Request is an elevation asked for by an account.
type Request struct {
	ID         string    `json:"id"`
	RuleID     string    `json:"rule_id"` // empty once the rule is deleted
	RuleName   string    `json:"rule_name"`
	AllHosts   bool      `json:"all_hosts"`
	Hosts      []string  `json:"hosts"`
	NoPassword bool      `json:"no_password"`
	UserID     string    `json:"user_id"`
	UserLogin  string    `json:"user_login"`
	UserName   string    `json:"user_name"`
	Reason     string    `json:"reason"`
	Hours      int       `json:"hours"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
	// AnswerBy: a pending request expires then.
	AnswerBy  *time.Time `json:"answer_by,omitempty"`
	DecidedBy string     `json:"decided_by"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
	Note      string     `json:"note"`
	// ExpiresAt: end of an approved elevation.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	EndedBy   string     `json:"ended_by"`
}

func (r Request) auditView() map[string]any {
	v := map[string]any{"rule": r.RuleName, "user": r.UserLogin, "hours": r.Hours, "reason": r.Reason,
		"status": r.Status, "all_hosts": r.AllHosts, "hosts": r.Hosts, "no_password": r.NoPassword}
	if r.Note != "" {
		v["note"] = r.Note
	}
	if r.ExpiresAt != nil {
		v["expires_at"] = r.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return v
}

func targetName(r Request) string { return r.UserLogin + " · " + r.RuleName }

// NewRequest asks for an elevation.
type NewRequest struct {
	RuleID string `json:"rule_id"`
	Hours  int    `json:"hours"`
	Reason string `json:"reason"`
}

// Approver is who decides: a console administrator, or a service account
// (ID "svc:…").
type Approver struct {
	ID   string
	Name string
}

// Filter selects requests.
type Filter struct {
	// Status: one status, "open" (pending and active) or empty for all.
	Status string
	UserID string
}

// Directory is what the store needs of the directory (dirsvc.Service).
type Directory interface {
	User(ctx context.Context, id string) (directory.User, error)
	Groups(ctx context.Context) ([]directory.Group, error)
	// UserGroups returns the groups of a user, nested ones included.
	UserGroups(ctx context.Context, u directory.User) ([]directory.Group, error)
}

// Mailer sends e-mails (mail.Service).
type Mailer interface {
	Send(ctx context.Context, m mail.Message) error
}

// Store keeps the rules and the requests.
type Store struct {
	pool *pgxpool.Pool
	dir  Directory
	now  func() time.Time
	// Mail tells the approvers of a new request and the requester of the
	// decision; nil: no e-mail.
	Mail Mailer
	// ConsoleURL is the console's address, linked from the e-mails.
	ConsoleURL string

	mailing sync.WaitGroup
}

// New returns a Store.
func New(pool *pgxpool.Pool, dir Directory) *Store {
	return &Store{pool: pool, dir: dir, now: time.Now}
}

// SetDirectory replaces the directory (tests that recreate it).
func (s *Store) SetDirectory(dir Directory) { s.dir = dir }

// SetClock replaces the clock (tests).
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// ------------------------------------------------------------ validation

func cleanText(v string, maxLen int, required bool) (string, string) {
	v = strings.TrimSpace(v)
	switch {
	case v == "" && required:
		return v, "required"
	case utf8.RuneCountInString(v) > maxLen:
		return v, "too_long"
	case strings.ContainsFunc(v, unicode.IsControl):
		return v, "invalid"
	}
	return v, ""
}

// loginRE: the names written in sudoers (user@domain, or the name alone)
// and looked up on Windows (DOMAIN\name).
var loginRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// SafeLogin tells whether an account name can be given an elevation.
func SafeLogin(login string) bool { return loginRE.MatchString(strings.ToLower(login)) }

func usable(u directory.User, now time.Time) bool {
	return u.Enabled && (u.Expires == nil || u.Expires.IsZero() || u.Expires.After(now))
}

func validUUID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, r := range id {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
				return false
			}
		}
	}
	return true
}

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// ------------------------------------------------------------ rules

const ruleCols = `id::text, name, description, groups, all_hosts, hosts, no_password, max_hours, enabled, created_at, updated_at`

func scanRule(row pgx.Row) (Rule, error) {
	var r Rule
	err := row.Scan(&r.ID, &r.Name, &r.Description, &r.Groups, &r.AllHosts, &r.Hosts, &r.NoPassword, &r.MaxHours, &r.Enabled, &r.CreatedAt, &r.UpdatedAt)
	return r, err //nolint:wrapcheck // wrapped by callers.
}

func collectRules(rows pgx.Rows, err error) ([]Rule, error) {
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped by callers.
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Rule, error) { return scanRule(r) }) //nolint:wrapcheck // wrapped by callers.
}

// Rules lists the rules by name.
func (s *Store) Rules(ctx context.Context) ([]Rule, error) {
	rs, err := collectRules(s.pool.Query(ctx, `SELECT `+ruleCols+` FROM elevation_rules ORDER BY lower(name)`))
	if err != nil {
		return nil, fmt.Errorf("list elevation rules: %w", err)
	}
	return rs, nil
}

// check validates a rule: groups must exist in the directory (their
// canonical name is kept) and hosts must be enrolled devices.
func (s *Store) check(ctx context.Context, in RuleInput) (Rule, error) {
	fe := FieldErrors{}
	r := Rule{AllHosts: in.AllHosts, NoPassword: in.NoPassword, MaxHours: in.MaxHours,
		Enabled: in.Enabled == nil || *in.Enabled, Groups: []string{}, Hosts: []string{}}
	var code string
	if r.Name, code = cleanText(in.Name, maxNameLen, true); code != "" {
		fe["name"] = code
	}
	if r.Description, code = cleanText(in.Description, maxDescLen, false); code != "" {
		fe["description"] = "invalid"
	}
	if r.MaxHours == 0 {
		r.MaxHours = 4
	}
	if r.MaxHours < 1 || r.MaxHours > MaxHours {
		fe["max_hours"] = "invalid"
	}
	switch {
	case len(in.Groups) == 0:
		fe["groups"] = "required"
	case len(in.Groups) > maxGroups:
		fe["groups"] = "too_many"
	}
	if !r.AllHosts {
		switch {
		case len(in.Hosts) == 0:
			fe["hosts"] = "required"
		case len(in.Hosts) > maxHosts:
			fe["hosts"] = "too_many"
		}
	}
	if len(fe) > 0 {
		return r, fe
	}
	groups, err := s.dir.Groups(ctx)
	if err != nil {
		return r, fmt.Errorf("list groups: %w", err)
	}
	for _, name := range in.Groups {
		name = strings.TrimSpace(name)
		i := slices.IndexFunc(groups, func(g directory.Group) bool { return strings.EqualFold(g.Name, name) })
		switch {
		case i < 0:
			fe["groups"] = "not_found"
		case !slices.ContainsFunc(r.Groups, func(g string) bool { return strings.EqualFold(g, groups[i].Name) }):
			r.Groups = append(r.Groups, groups[i].Name)
		}
	}
	if !r.AllHosts {
		for _, h := range in.Hosts {
			if !slices.Contains(r.Hosts, h) {
				r.Hosts = append(r.Hosts, h)
			}
		}
		var n int
		if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM devices WHERE id = ANY($1)`, r.Hosts).Scan(&n); err != nil {
			return r, fmt.Errorf("check hosts: %w", err)
		}
		if n != len(r.Hosts) {
			fe["hosts"] = "not_found"
		}
	}
	if len(fe) > 0 {
		return r, fe
	}
	return r, nil
}

// CreateRule adds a rule.
func (s *Store) CreateRule(ctx context.Context, in RuleInput) (Rule, error) {
	r, err := s.check(ctx, in)
	if err != nil {
		return Rule{}, err
	}
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		r, err = scanRule(tx.QueryRow(ctx, `
INSERT INTO elevation_rules (name, description, groups, all_hosts, hosts, no_password, max_hours, enabled)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING `+ruleCols,
			r.Name, r.Description, r.Groups, r.AllHosts, r.Hosts, r.NoPassword, r.MaxHours, r.Enabled))
		if isUnique(err) {
			return ErrNameTaken
		}
		if err != nil {
			return fmt.Errorf("create elevation rule: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "elevation_rule.create", TargetType: TargetRule, TargetID: r.ID, TargetName: r.Name, After: r})
	})
	if err != nil {
		return Rule{}, err //nolint:wrapcheck // wrapped inside.
	}
	return r, nil
}

// UpdateRule replaces a rule. Disabling it ends its open requests;
// elevations granted before keep what they were given otherwise.
func (s *Store) UpdateRule(ctx context.Context, id string, in RuleInput) (Rule, error) {
	if !validUUID(id) {
		return Rule{}, ErrNotFound
	}
	r, err := s.check(ctx, in)
	if err != nil {
		return Rule{}, err
	}
	var ended []Request
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := scanRule(tx.QueryRow(ctx, `SELECT `+ruleCols+` FROM elevation_rules WHERE id = $1 FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read elevation rule: %w", err)
		}
		r, err = scanRule(tx.QueryRow(ctx, `
UPDATE elevation_rules SET name = $2, description = $3, groups = $4, all_hosts = $5, hosts = $6, no_password = $7,
max_hours = $8, enabled = $9, updated_at = now() WHERE id = $1 RETURNING `+ruleCols,
			id, r.Name, r.Description, r.Groups, r.AllHosts, r.Hosts, r.NoPassword, r.MaxHours, r.Enabled))
		if isUnique(err) {
			return ErrNameTaken
		}
		if err != nil {
			return fmt.Errorf("update elevation rule: %w", err)
		}
		if err := audit.Record(ctx, tx, audit.Entry{Action: "elevation_rule.update", TargetType: TargetRule, TargetID: r.ID,
			TargetName: r.Name, Before: before, After: r}); err != nil {
			return err //nolint:wrapcheck // wrapped inside.
		}
		if !r.Enabled {
			ended, err = s.endOpen(ctx, tx, "rule_id = $2", "rule_disabled", id)
		}
		return err
	})
	if err != nil {
		return Rule{}, err //nolint:wrapcheck // wrapped inside.
	}
	s.mailEnded(ctx, ended)
	return r, nil
}

// DeleteRule removes a rule and ends its open requests.
func (s *Store) DeleteRule(ctx context.Context, id string) error {
	if !validUUID(id) {
		return ErrNotFound
	}
	var ended []Request
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		r, err := scanRule(tx.QueryRow(ctx, `SELECT `+ruleCols+` FROM elevation_rules WHERE id = $1 FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read elevation rule: %w", err)
		}
		if ended, err = s.endOpen(ctx, tx, "rule_id = $2", "rule_deleted", id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM elevation_rules WHERE id = $1`, id); err != nil {
			return fmt.Errorf("delete elevation rule: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "elevation_rule.delete", TargetType: TargetRule, TargetID: r.ID, TargetName: r.Name, Before: r})
	})
	if err != nil {
		return err //nolint:wrapcheck // wrapped inside.
	}
	s.mailEnded(ctx, ended)
	return nil
}

// Eligible returns the enabled rules the account may ask for: one of
// their groups is among the account's groups, nested ones included.
func (s *Store) Eligible(ctx context.Context, u directory.User) ([]Rule, error) {
	rs, err := collectRules(s.pool.Query(ctx, `SELECT `+ruleCols+` FROM elevation_rules WHERE enabled ORDER BY lower(name)`))
	if err != nil {
		return nil, fmt.Errorf("list elevation rules: %w", err)
	}
	if len(rs) == 0 || !usable(u, s.now()) {
		return []Rule{}, nil
	}
	groups, err := s.dir.UserGroups(ctx, u)
	if err != nil {
		return nil, fmt.Errorf("groups of %s: %w", u.Login, err)
	}
	member := map[string]bool{}
	for _, g := range groups {
		member[strings.ToLower(g.Name)] = true
	}
	out := []Rule{}
	for _, r := range rs {
		if slices.ContainsFunc(r.Groups, func(g string) bool { return member[strings.ToLower(g)] }) {
			out = append(out, r)
		}
	}
	return out, nil
}

// ------------------------------------------------------------ requests

const requestCols = `id::text, COALESCE(rule_id::text, ''), rule_name, all_hosts, hosts, no_password, user_id, user_login, user_name,
reason, hours, status, created_at, decided_by, decided_at, note, expires_at, ended_at, ended_by`

func (s *Store) scanRequest(row pgx.Row) (Request, error) {
	var r Request
	err := row.Scan(&r.ID, &r.RuleID, &r.RuleName, &r.AllHosts, &r.Hosts, &r.NoPassword, &r.UserID, &r.UserLogin, &r.UserName,
		&r.Reason, &r.Hours, &r.Status, &r.CreatedAt, &r.DecidedBy, &r.DecidedAt, &r.Note, &r.ExpiresAt, &r.EndedAt, &r.EndedBy)
	if err != nil {
		return r, err //nolint:wrapcheck // wrapped by callers.
	}
	// What the sweep has not recorded yet is shown as it is.
	now := s.now()
	switch r.Status {
	case Pending:
		by := r.CreatedAt.Add(AnswerWithin)
		r.AnswerBy = &by
		if !now.Before(by) {
			r.Status, r.EndedAt = Expired, &by
		}
	case Active:
		if r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
			r.Status, r.EndedAt = Expired, r.ExpiresAt
		}
	}
	return r, nil
}

func (s *Store) collectRequests(rows pgx.Rows, err error) ([]Request, error) {
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped by callers.
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Request, error) { return s.scanRequest(r) }) //nolint:wrapcheck // wrapped by callers.
}

// Requests lists requests, newest first.
func (s *Store) Requests(ctx context.Context, f Filter) ([]Request, error) {
	where, args := []string{"true"}, []any{}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	switch f.Status {
	case "":
	case "open":
		where = append(where, "status IN ('pending', 'active')")
	case Pending, Active, Denied, Expired, Revoked, Cancelled:
		where = append(where, "status = "+arg(f.Status))
	default:
		return nil, FieldErrors{"status": "invalid"}
	}
	if f.UserID != "" {
		where = append(where, "user_id = "+arg(strings.ToLower(f.UserID)))
	}
	rs, err := s.collectRequests(s.pool.Query(ctx, `SELECT `+requestCols+` FROM elevation_requests WHERE `+
		strings.Join(where, " AND ")+fmt.Sprintf(` ORDER BY created_at DESC, id LIMIT %d`, listLimit), args...))
	if err != nil {
		return nil, fmt.Errorf("list elevation requests: %w", err)
	}
	// Open filters see the state as it is now.
	if f.Status == "open" || f.Status == Pending || f.Status == Active {
		rs = slices.DeleteFunc(rs, func(r Request) bool {
			return f.Status == "open" && r.Status != Pending && r.Status != Active || f.Status != "open" && r.Status != f.Status
		})
	}
	return rs, nil
}

// Get returns one request.
func (s *Store) Get(ctx context.Context, id string) (Request, error) {
	if !validUUID(id) {
		return Request{}, ErrNotFound
	}
	r, err := s.scanRequest(s.pool.QueryRow(ctx, `SELECT `+requestCols+` FROM elevation_requests WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Request{}, ErrNotFound
	}
	if err != nil {
		return Request{}, fmt.Errorf("read elevation request: %w", err)
	}
	return r, nil
}

// Ask records a request of the account u.
func (s *Store) Ask(ctx context.Context, u directory.User, in NewRequest) (Request, error) {
	fe := FieldErrors{}
	reason, code := cleanText(in.Reason, maxReasonLen, true)
	if code != "" {
		fe["reason"] = code
	}
	if in.Hours < 1 || in.Hours > MaxHours {
		fe["hours"] = "invalid"
	}
	if !validUUID(in.RuleID) {
		fe["rule_id"] = "required"
	}
	if len(fe) > 0 {
		return Request{}, fe
	}
	if !SafeLogin(u.Login) {
		return Request{}, ErrLogin
	}
	rules, err := s.Eligible(ctx, u)
	if err != nil {
		return Request{}, err
	}
	i := slices.IndexFunc(rules, func(r Rule) bool { return strings.EqualFold(r.ID, in.RuleID) })
	if i < 0 {
		return Request{}, ErrNotEligible
	}
	rule := rules[i]
	if in.Hours > rule.MaxHours {
		return Request{}, FieldErrors{"hours": "too_long"}
	}
	var r Request
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		// A request left unanswered no longer blocks a new one.
		if _, err := s.sweep(ctx, tx, "user_id = $2", strings.ToLower(u.GUID)); err != nil {
			return err
		}
		var err error
		r, err = s.scanRequest(tx.QueryRow(ctx, `
INSERT INTO elevation_requests (rule_id, rule_name, all_hosts, hosts, no_password, user_id, user_login, user_name, reason, hours, created_at)
SELECT id, name, all_hosts, hosts, no_password, $2, $3, $4, $5, $6, $7 FROM elevation_rules WHERE id = $1 AND enabled
RETURNING `+requestCols, rule.ID, strings.ToLower(u.GUID), strings.ToLower(u.Login), u.DisplayName, reason, in.Hours, s.now()))
		switch {
		case isUnique(err):
			return ErrOpen
		case errors.Is(err, pgx.ErrNoRows):
			return ErrNotEligible
		case err != nil:
			return fmt.Errorf("create elevation request: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "elevation.request", TargetType: TargetRequest, TargetID: r.ID,
			TargetName: targetName(r), After: r.auditView()})
	})
	if err != nil {
		return Request{}, err //nolint:wrapcheck // wrapped inside.
	}
	s.mailApprovers(ctx, r)
	return r, nil
}

// decide changes a request under lock. change returns the new status,
// or an error.
func (s *Store) decide(ctx context.Context, id, action string, change func(tx pgx.Tx, r Request) (Request, error)) (Request, error) {
	if !validUUID(id) {
		return Request{}, ErrNotFound
	}
	var out Request
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := s.sweep(ctx, tx, "id = $2", id); err != nil {
			return err
		}
		r, err := s.scanRequest(tx.QueryRow(ctx, `SELECT `+requestCols+` FROM elevation_requests WHERE id = $1 FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read elevation request: %w", err)
		}
		before := r.auditView()
		if out, err = change(tx, r); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: action, TargetType: TargetRequest, TargetID: out.ID,
			TargetName: targetName(out), Before: before, After: out.auditView()})
	})
	if err != nil {
		return Request{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

// isRequester tells whether the approver is the account that asked: the
// console account linked to it, or one with the same name.
func (s *Store) isRequester(ctx context.Context, q db.Querier, a Approver, r Request) (bool, error) {
	if strings.EqualFold(a.Name, r.UserLogin) {
		return true, nil
	}
	if !validUUID(a.ID) {
		return false, nil
	}
	var guid string
	err := q.QueryRow(ctx, `SELECT directory_guid FROM accounts WHERE id = $1`, a.ID).Scan(&guid)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, fmt.Errorf("read approver: %w", err)
	}
	return guid != "" && strings.EqualFold(guid, r.UserID), nil
}

func (s *Store) notRequester(ctx context.Context, q db.Querier, a Approver, r Request) error {
	self, err := s.isRequester(ctx, q, a, r)
	switch {
	case err != nil:
		return err
	case self:
		return ErrSelfApproval
	}
	return nil
}

func (s *Store) update(ctx context.Context, tx pgx.Tx, query string, args ...any) (Request, error) {
	r, err := s.scanRequest(tx.QueryRow(ctx, `UPDATE elevation_requests SET `+query+` RETURNING `+requestCols, args...))
	if err != nil {
		return r, fmt.Errorf("update elevation request: %w", err)
	}
	return r, nil
}

// Approve grants a pending request: the elevation starts now. The account
// must still be usable and eligible.
func (s *Store) Approve(ctx context.Context, id string, a Approver, note string) (Request, error) {
	note, code := cleanText(note, maxNoteLen, false)
	if code != "" {
		return Request{}, FieldErrors{"note": code}
	}
	r, err := s.decide(ctx, id, "elevation.approve", func(tx pgx.Tx, r Request) (Request, error) {
		if r.Status != Pending {
			return r, ErrState
		}
		if err := s.notRequester(ctx, tx, a, r); err != nil {
			return r, err
		}
		u, err := s.dir.User(ctx, r.UserID)
		if errors.Is(err, directory.ErrNotFound) {
			return r, ErrNotEligible
		}
		if err != nil {
			return r, fmt.Errorf("read account: %w", err)
		}
		rules, err := s.Eligible(ctx, u)
		if err != nil {
			return r, err
		}
		if !slices.ContainsFunc(rules, func(x Rule) bool { return x.ID == r.RuleID }) || !SafeLogin(u.Login) {
			return r, ErrNotEligible
		}
		now := s.now()
		return s.update(ctx, tx, `status = 'active', decided_by = $2, decided_at = $3, note = $4, expires_at = $5,
user_login = $6 WHERE id = $1`, r.ID, a.Name, now, note, now.Add(time.Duration(r.Hours)*time.Hour), strings.ToLower(u.Login))
	})
	if err != nil {
		return Request{}, err
	}
	s.mailRequester(ctx, r)
	return r, nil
}

// Deny refuses a pending request.
func (s *Store) Deny(ctx context.Context, id string, a Approver, note string) (Request, error) {
	note, code := cleanText(note, maxNoteLen, false)
	if code != "" {
		return Request{}, FieldErrors{"note": code}
	}
	r, err := s.decide(ctx, id, "elevation.deny", func(tx pgx.Tx, r Request) (Request, error) {
		if r.Status != Pending {
			return r, ErrState
		}
		if err := s.notRequester(ctx, tx, a, r); err != nil {
			return r, err
		}
		return s.update(ctx, tx, `status = 'denied', decided_by = $2, decided_at = $3, note = $4 WHERE id = $1`, r.ID, a.Name, s.now(), note)
	})
	if err != nil {
		return Request{}, err
	}
	s.mailRequester(ctx, r)
	return r, nil
}

// Revoke ends an active elevation before its time.
func (s *Store) Revoke(ctx context.Context, id string, a Approver, note string) (Request, error) {
	note, code := cleanText(note, maxNoteLen, false)
	if code != "" {
		return Request{}, FieldErrors{"note": code}
	}
	r, err := s.decide(ctx, id, "elevation.revoke", func(tx pgx.Tx, r Request) (Request, error) {
		if r.Status != Active {
			return r, ErrState
		}
		if note == "" {
			note = r.Note
		}
		return s.update(ctx, tx, `status = 'revoked', ended_at = $2, ended_by = $3, note = $4 WHERE id = $1`, r.ID, s.now(), a.Name, note)
	})
	if err != nil {
		return Request{}, err
	}
	s.mailRequester(ctx, r)
	return r, nil
}

// Cancel withdraws a pending request, or ends an active elevation, of the
// account userID.
func (s *Store) Cancel(ctx context.Context, userID, id string) (Request, error) {
	return s.decide(ctx, id, "elevation.cancel", func(tx pgx.Tx, r Request) (Request, error) {
		if !strings.EqualFold(r.UserID, userID) {
			return r, ErrNotFound
		}
		if r.Status != Pending && r.Status != Active {
			return r, ErrState
		}
		return s.update(ctx, tx, `status = 'cancelled', ended_at = $2, ended_by = user_login WHERE id = $1`, r.ID, s.now())
	})
}

// ------------------------------------------------------------ end of life

// sweep records the requests left unanswered and the elevations that
// ran out (matching filter, whose arguments start at $2), as the system.
func (s *Store) sweep(ctx context.Context, tx pgx.Tx, filter string, args ...any) (int, error) {
	if filter == "" {
		filter = "true"
	}
	now := s.now()
	rs, err := s.collectRequests(tx.Query(ctx, `
UPDATE elevation_requests SET status = 'expired', ended_by = 'system',
ended_at = CASE WHEN status = 'pending' THEN created_at + $1::interval ELSE expires_at END
WHERE ((status = 'pending' AND created_at + $1::interval <= `+fmt.Sprintf("$%d", len(args)+2)+`)
    OR (status = 'active' AND expires_at <= `+fmt.Sprintf("$%d", len(args)+2)+`)) AND (`+filter+`)
RETURNING `+requestCols, append(append([]any{answerInterval}, args...), now)...))
	if err != nil {
		return 0, fmt.Errorf("expire elevation requests: %w", err)
	}
	sys := audit.WithActor(ctx, audit.Actor{Name: audit.System.Name, RequestID: audit.ActorFrom(ctx).RequestID})
	for _, r := range rs {
		was := Active
		if r.DecidedAt == nil {
			was = Pending
		}
		if err := audit.Record(sys, tx, audit.Entry{Action: "elevation.expire", TargetType: TargetRequest, TargetID: r.ID,
			TargetName: targetName(r), After: r.auditView(), Details: map[string]any{"was": was}}); err != nil {
			return 0, err //nolint:wrapcheck // wrapped inside.
		}
	}
	return len(rs), nil
}

// Sweep records what ended since the last one.
func (s *Store) Sweep(ctx context.Context) (int, error) {
	n := 0
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		n, err = s.sweep(ctx, tx, "")
		return err
	})
	return n, err //nolint:wrapcheck // wrapped inside.
}

// Run sweeps every interval until ctx ends.
func (s *Store) Run(ctx context.Context, interval time.Duration, logf func(msg string, args ...any)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if _, err := s.Sweep(ctx); err != nil && ctx.Err() == nil {
			logf("elevation sweep failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// endOpen ends the open requests matching filter ($2…): pending ones are
// cancelled, active ones revoked.
func (s *Store) endOpen(ctx context.Context, tx pgx.Tx, filter, reason string, args ...any) ([]Request, error) {
	if _, err := s.sweep(ctx, tx, filter, args...); err != nil {
		return nil, err
	}
	rs, err := s.collectRequests(tx.Query(ctx, `
UPDATE elevation_requests SET status = CASE WHEN status = 'pending' THEN 'cancelled' ELSE 'revoked' END,
ended_at = $1, ended_by = `+fmt.Sprintf("$%d", len(args)+2)+`
WHERE status IN ('pending', 'active') AND (`+filter+`) RETURNING `+requestCols,
		append(append([]any{s.now()}, args...), audit.ActorFrom(ctx).Name)...))
	if err != nil {
		return nil, fmt.Errorf("end elevation requests: %w", err)
	}
	for _, r := range rs {
		if err := audit.Record(ctx, tx, audit.Entry{Action: "elevation.end", TargetType: TargetRequest, TargetID: r.ID,
			TargetName: targetName(r), After: r.auditView(), Details: map[string]any{"reason": reason}}); err != nil {
			return nil, err //nolint:wrapcheck // wrapped inside.
		}
	}
	return rs, nil
}

// RevokeCertificates implements dirsvc.CertificateRevoker: a disabled or
// deleted account loses its elevations and its pending requests.
func (s *Store) RevokeCertificates(ctx context.Context, u directory.User, reason string) (int, error) {
	if reason != "disabled" && reason != "deleted" {
		return 0, nil
	}
	var n int
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		rs, err := s.endOpen(ctx, tx, "user_id = $2", "account_"+reason, strings.ToLower(u.GUID))
		n = len(rs)
		return err
	})
	return n, err //nolint:wrapcheck // wrapped inside.
}

// ------------------------------------------------------------ servers

// ActiveGrants returns the elevations in force (devices.ElevationSource).
func (s *Store) ActiveGrants(ctx context.Context) ([]devices.ElevationGrant, error) {
	rows, err := s.pool.Query(ctx, `SELECT user_login, no_password, all_hosts, hosts, expires_at FROM elevation_requests
WHERE status = 'active' AND expires_at > $1 ORDER BY user_login, expires_at`, s.now())
	if err != nil {
		return nil, fmt.Errorf("list elevations: %w", err)
	}
	gs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (devices.ElevationGrant, error) {
		var g devices.ElevationGrant
		err := r.Scan(&g.User, &g.NoPassword, &g.AllHosts, &g.Hosts, &g.Until)
		return g, err //nolint:wrapcheck // wrapped below.
	})
	if err != nil {
		return nil, fmt.Errorf("list elevations: %w", err)
	}
	return gs, nil
}

// PendingCount returns the number of requests waiting for an answer.
func (s *Store) PendingCount(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM elevation_requests WHERE status = 'pending' AND created_at > $1`,
		s.now().Add(-AnswerWithin)).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count elevation requests: %w", err)
	}
	return n, nil
}
