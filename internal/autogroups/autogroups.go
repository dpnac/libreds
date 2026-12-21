// Package autogroups manages the members of directory groups from rules
// on the accounts' attributes and OU (automatic membership, as the
// dynamic groups of Entra ID): LibreDS adds the accounts that match and
// removes every other member. The members of a managed group are not
// changed by hand; the rules are evaluated again when an account or an OU
// changes, and every few minutes for the changes made outside LibreDS.
package autogroups

import (
	"context"
	"errors"
	"fmt"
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
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/dirsvc"
)

// Attributes a condition tests.
const (
	AttrDepartment   = "department"
	AttrTitle        = "title"
	AttrCompany      = "company"
	AttrOffice       = "office"
	AttrCity         = "city"
	AttrCountry      = "country"
	AttrEmployeeType = "employee_type"
	// AttrMailDomain is the domain of the account's address.
	AttrMailDomain = "mail_domain"
	// AttrOU: the account is in one of the OUs (GUIDs), sub-OUs included.
	AttrOU = "ou"
	// AttrState: enabled (and not expired) or disabled.
	AttrState = "state"
)

// Operators.
const (
	OpEquals     = "equals"
	OpNotEquals  = "not_equals"
	OpStartsWith = "starts_with"
	OpContains   = "contains"
	OpIn         = "in"
	OpNotIn      = "not_in"
	OpEmpty      = "empty"
	OpNotEmpty   = "not_empty"
	OpUnder      = "under"
	OpNotUnder   = "not_under"
)

// Account states.
const (
	StateEnabled  = "enabled"
	StateDisabled = "disabled"
)

// Ways to combine the conditions.
const (
	MatchAll = "all"
	MatchAny = "any"
)

var textOps = []string{OpEquals, OpNotEquals, OpStartsWith, OpContains, OpIn, OpNotIn, OpEmpty, OpNotEmpty}

// operators lists the operators of each attribute.
var operators = map[string][]string{
	AttrDepartment:   textOps,
	AttrTitle:        textOps,
	AttrCompany:      textOps,
	AttrOffice:       textOps,
	AttrCity:         textOps,
	AttrCountry:      textOps,
	AttrEmployeeType: textOps,
	AttrMailDomain:   {OpEquals, OpNotEquals, OpIn, OpNotIn, OpEmpty, OpNotEmpty},
	AttrOU:           {OpUnder, OpNotUnder},
	AttrState:        {OpEquals},
}

// Limits.
const (
	maxConditions = 20
	maxValues     = 50
	maxValueLen   = 256
	maxDescLen    = 500
	// listedMembers bounds the accounts named in a result and the audit.
	listedMembers = 200
	// memberBatch bounds the members changed by one LDAP request.
	memberBatch = 500
	// kickDelay groups the changes made together (an import).
	kickDelay = 3 * time.Second
)

// TargetGroup is the audit target type.
const TargetGroup = "auto_group"

// ErrNotFound is returned when a group has no rule.
var ErrNotFound = errors.New("autogroups: no rule for this group")

// Sync errors, kept in the rule's last_error.
const (
	errGroupMissing = "group_missing"
	errPrivileged   = "privileged"
	errBuiltin      = "builtin"
	errUnknownOU    = "unknown_ou"
	errNoAccounts   = "no_accounts"
	errDirectory    = "directory"
)

// Condition tests one attribute of an account.
type Condition struct {
	Attribute string   `json:"attribute"`
	Operator  string   `json:"operator"`
	Values    []string `json:"values"`
}

// Rule decides the members of one group.
type Rule struct {
	GroupID     string      `json:"group_id"`
	GroupName   string      `json:"group_name"`
	Description string      `json:"description"`
	Enabled     bool        `json:"enabled"`
	Match       string      `json:"match"`
	Conditions  []Condition `json:"conditions"`
	// Members is the group's current number of members (List only; -1
	// when the group is gone).
	Members     int        `json:"members"`
	LastRunAt   *time.Time `json:"last_run_at,omitempty"`
	LastAdded   int        `json:"last_added"`
	LastRemoved int        `json:"last_removed"`
	LastError   string     `json:"last_error"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// Input creates or changes a rule; nil fields are left unchanged.
type Input struct {
	// GroupID is read on creation and for a preview only.
	GroupID     *string      `json:"group_id"`
	Description *string      `json:"description"`
	Enabled     *bool        `json:"enabled"`
	Match       *string      `json:"match"`
	Conditions  *[]Condition `json:"conditions"`
}

// Member is an account (or another object) added to or removed from a
// group.
type Member struct {
	ID   string `json:"id,omitempty"`
	DN   string `json:"dn"`
	Name string `json:"name"`
	// Kind is user, or other for a group or a computer.
	Kind string `json:"kind"`
}

// Result is what an evaluation changes (or would change) in a group.
type Result struct {
	GroupID   string `json:"group_id"`
	GroupName string `json:"group_name"`
	// Matching is the number of accounts the rule selects.
	Matching     int      `json:"matching"`
	AddedCount   int      `json:"added_count"`
	RemovedCount int      `json:"removed_count"`
	Added        []Member `json:"added"`
	Removed      []Member `json:"removed"`
	// Error is a sync error code (group_missing, privileged, builtin,
	// unknown_ou, no_accounts, directory); nothing was changed.
	Error string `json:"error,omitempty"`
}

// Directory is the directory service (dirsvc.Service).
type Directory interface {
	Users(ctx context.Context) ([]directory.User, error)
	Groups(ctx context.Context) ([]directory.Group, error)
	Group(ctx context.Context, id string) (directory.Group, error)
	GroupParents(ctx context.Context, g directory.Group) ([]directory.Group, error)
	OUs(ctx context.Context) ([]directory.OU, error)
	ApplyManagedMembers(ctx context.Context, id string, add, remove []string) error
}

// Service stores the rules and applies them.
type Service struct {
	pool *pgxpool.Pool
	dir  Directory
	kick chan struct{}
	// mu: one evaluation at a time.
	mu  sync.Mutex
	now func() time.Time
}

// New returns a Service.
func New(pool *pgxpool.Pool, dir Directory) *Service {
	return &Service{pool: pool, dir: dir, kick: make(chan struct{}, 1), now: time.Now}
}

// SetDirectory replaces the directory service (tests).
func (s *Service) SetDirectory(dir Directory) { s.dir = dir }

// ------------------------------------------------------------------ rules

const ruleCols = `group_guid, group_name, description, enabled, match, conditions, last_run_at, last_added, last_removed,
last_error, created_at, updated_at`

func scanRule(row pgx.Row) (Rule, error) {
	var r Rule
	err := row.Scan(&r.GroupID, &r.GroupName, &r.Description, &r.Enabled, &r.Match, &r.Conditions, &r.LastRunAt,
		&r.LastAdded, &r.LastRemoved, &r.LastError, &r.CreatedAt, &r.UpdatedAt)
	if r.Conditions == nil {
		r.Conditions = []Condition{}
	}
	for i := range r.Conditions {
		if r.Conditions[i].Values == nil {
			r.Conditions[i].Values = []string{}
		}
	}
	return r, err //nolint:wrapcheck // wrapped by the callers.
}

func (s *Service) rules(ctx context.Context, q db.Querier, where string, args ...any) ([]Rule, error) {
	rows, err := q.Query(ctx, `SELECT `+ruleCols+` FROM auto_groups `+where+` ORDER BY lower(group_name)`, args...)
	if err != nil {
		return nil, fmt.Errorf("list automatic memberships: %w", err)
	}
	rs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Rule, error) { return scanRule(row) })
	if err != nil {
		return nil, fmt.Errorf("list automatic memberships: %w", err)
	}
	return rs, nil
}

// List returns the rules with their groups' current number of members.
func (s *Service) List(ctx context.Context) ([]Rule, error) {
	rs, err := s.rules(ctx, s.pool, "")
	if err != nil || len(rs) == 0 {
		return rs, err
	}
	gs, err := s.dir.Groups(ctx)
	if err != nil {
		return nil, fmt.Errorf("list groups: %w", err)
	}
	for i := range rs {
		rs[i].Members = -1
		for _, g := range gs {
			if strings.EqualFold(g.GUID, rs[i].GroupID) {
				rs[i].Members = len(g.Members)
				rs[i].GroupName = g.Name
			}
		}
	}
	return rs, nil
}

// Get returns the rule of a group.
func (s *Service) Get(ctx context.Context, groupID string) (Rule, error) {
	r, err := scanRule(s.pool.QueryRow(ctx, `SELECT `+ruleCols+` FROM auto_groups WHERE group_guid = $1`, strings.ToLower(groupID)))
	if errors.Is(err, pgx.ErrNoRows) {
		return Rule{}, ErrNotFound
	}
	if err != nil {
		return Rule{}, fmt.Errorf("get automatic membership: %w", err)
	}
	return r, nil
}

// ManagedGroups implements dirsvc.ManagedGroups.
func (s *Service) ManagedGroups(ctx context.Context) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT group_guid FROM auto_groups WHERE enabled`)
	if err != nil {
		return nil, fmt.Errorf("managed groups: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("managed groups: %w", err)
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// ForgetGroup implements dirsvc.ManagedGroups: the rule of a deleted
// group goes with it.
func (s *Service) ForgetGroup(ctx context.Context, guid string) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		r, err := scanRule(tx.QueryRow(ctx, `DELETE FROM auto_groups WHERE group_guid = $1 RETURNING `+ruleCols, strings.ToLower(guid)))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("forget automatic membership: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "auto_group.delete", TargetType: TargetGroup, TargetID: r.GroupID, TargetName: r.GroupName,
			Before: r, Details: map[string]any{"reason": "group_deleted"},
		})
	})
}

// apply validates in over r (the rule being created or changed).
func (s *Service) apply(ctx context.Context, r *Rule, in Input) error {
	fe := dirsvc.FieldErrors{}
	if in.Description != nil {
		r.Description = strings.TrimSpace(*in.Description)
		if utf8.RuneCountInString(r.Description) > maxDescLen {
			fe["description"] = "too_long"
		}
	}
	if in.Enabled != nil {
		r.Enabled = *in.Enabled
	}
	if in.Match != nil {
		r.Match = *in.Match
	}
	if r.Match != MatchAll && r.Match != MatchAny {
		fe["match"] = "invalid"
	}
	if in.Conditions != nil {
		r.Conditions = cleanConditions(*in.Conditions, fe)
	}
	if len(r.Conditions) == 0 && fe["conditions"] == "" {
		fe["conditions"] = "required"
	}
	if len(fe) == 0 {
		if err := s.checkOUs(ctx, r.Conditions, fe); err != nil {
			return err
		}
	}
	if len(fe) > 0 {
		return fe
	}
	return nil
}

// cleanConditions validates and normalizes the conditions.
func cleanConditions(in []Condition, fe dirsvc.FieldErrors) []Condition {
	if len(in) > maxConditions {
		fe["conditions"] = "too_many"
		return nil
	}
	out := make([]Condition, 0, len(in))
	for i, c := range in {
		key := fmt.Sprintf("conditions.%d", i)
		ops, ok := operators[c.Attribute]
		if !ok {
			fe[key+".attribute"] = "invalid"
			continue
		}
		if !slices.Contains(ops, c.Operator) {
			fe[key+".operator"] = "invalid"
			continue
		}
		values := make([]string, 0, len(c.Values))
		for _, v := range c.Values {
			v = strings.TrimSpace(v)
			switch c.Attribute {
			case AttrMailDomain:
				v = strings.ToLower(strings.TrimPrefix(v, "@"))
			case AttrOU, AttrState:
				v = strings.ToLower(v)
			}
			if v == "" {
				continue
			}
			if utf8.RuneCountInString(v) > maxValueLen || strings.ContainsFunc(v, unicode.IsControl) {
				fe[key+".values"] = "invalid"
			}
			if !slices.ContainsFunc(values, func(x string) bool { return strings.EqualFold(x, v) }) {
				values = append(values, v)
			}
		}
		switch c.Operator {
		case OpEmpty, OpNotEmpty:
			values = []string{}
		case OpIn, OpNotIn, OpUnder, OpNotUnder:
			if len(values) == 0 {
				fe[key+".values"] = "required"
			} else if len(values) > maxValues {
				fe[key+".values"] = "too_many"
			}
		default:
			if len(values) != 1 {
				fe[key+".values"] = "required"
			}
		}
		if c.Attribute == AttrState && len(values) == 1 && values[0] != StateEnabled && values[0] != StateDisabled {
			fe[key+".values"] = "invalid"
		}
		out = append(out, Condition{Attribute: c.Attribute, Operator: c.Operator, Values: values})
	}
	return out
}

// checkOUs checks that the OUs of the conditions exist.
func (s *Service) checkOUs(ctx context.Context, cs []Condition, fe dirsvc.FieldErrors) error {
	if !slices.ContainsFunc(cs, func(c Condition) bool { return c.Attribute == AttrOU }) {
		return nil
	}
	ous, err := s.dir.OUs(ctx)
	if err != nil {
		return fmt.Errorf("list OUs: %w", err)
	}
	for i, c := range cs {
		if c.Attribute != AttrOU {
			continue
		}
		for _, v := range c.Values {
			if !slices.ContainsFunc(ous, func(o directory.OU) bool { return strings.EqualFold(o.GUID, v) }) {
				fe[fmt.Sprintf("conditions.%d.values", i)] = "unknown"
			}
		}
	}
	return nil
}

// checkGroup returns the group a rule may manage, or a sync error code:
// neither a built-in group nor one that gives administration rights,
// directly or through a parent group (anyone able to change an account's
// department would otherwise make it an administrator).
func (s *Service) checkGroup(ctx context.Context, id string) (directory.Group, string, error) {
	g, err := s.dir.Group(ctx, id)
	if errors.Is(err, directory.ErrNotFound) {
		return directory.Group{}, errGroupMissing, nil
	}
	if err != nil {
		return directory.Group{}, "", fmt.Errorf("get group: %w", err)
	}
	if g.Builtin {
		return g, errBuiltin, nil
	}
	if slices.Contains(directory.PrivilegedGroups, strings.ToLower(g.Name)) {
		return g, errPrivileged, nil
	}
	parents, err := s.dir.GroupParents(ctx, g)
	if err != nil {
		return directory.Group{}, "", fmt.Errorf("parents of %s: %w", g.Name, err)
	}
	for _, p := range parents {
		if slices.Contains(directory.PrivilegedGroups, strings.ToLower(p.Name)) {
			return g, errPrivileged, nil
		}
	}
	return g, "", nil
}

// groupFieldError turns a group check into a field error.
func groupFieldError(code string) error {
	switch code {
	case "":
		return nil
	case errGroupMissing:
		return dirsvc.FieldErrors{"group_id": "not_found"}
	default:
		return dirsvc.FieldErrors{"group_id": code}
	}
}

// Create adds a rule and, when it is enabled, applies it at once.
func (s *Service) Create(ctx context.Context, in Input) (Rule, *Result, error) {
	if in.GroupID == nil || strings.TrimSpace(*in.GroupID) == "" {
		return Rule{}, nil, dirsvc.FieldErrors{"group_id": "required"}
	}
	r := Rule{Enabled: true, Match: MatchAll}
	if err := s.apply(ctx, &r, in); err != nil {
		return Rule{}, nil, err
	}
	g, code, err := s.checkGroup(ctx, strings.TrimSpace(*in.GroupID))
	if err != nil {
		return Rule{}, nil, err
	}
	if err := groupFieldError(code); err != nil {
		return Rule{}, nil, err
	}
	r.GroupID, r.GroupName = strings.ToLower(g.GUID), g.Name
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		created, err := scanRule(tx.QueryRow(ctx, `
INSERT INTO auto_groups (group_guid, group_name, description, enabled, match, conditions)
VALUES ($1, $2, $3, $4, $5, $6) RETURNING `+ruleCols, r.GroupID, r.GroupName, r.Description, r.Enabled, r.Match, r.Conditions))
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return dirsvc.FieldErrors{"group_id": "taken"}
		}
		if err != nil {
			return fmt.Errorf("create automatic membership: %w", err)
		}
		r = created
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "auto_group.create", TargetType: TargetGroup, TargetID: r.GroupID, TargetName: r.GroupName, After: r,
		})
	})
	if err != nil {
		return Rule{}, nil, err //nolint:wrapcheck // wrapped inside.
	}
	return s.afterSave(ctx, r)
}

// afterSave applies an enabled rule and returns it as stored then.
func (s *Service) afterSave(ctx context.Context, r Rule) (Rule, *Result, error) {
	if !r.Enabled {
		return r, nil, nil
	}
	res, err := s.SyncGroup(ctx, r.GroupID)
	if err != nil {
		return r, nil, err
	}
	r, err = s.Get(ctx, r.GroupID)
	return r, &res, err
}

// Update changes a rule and, when it is enabled, applies it at once.
func (s *Service) Update(ctx context.Context, groupID string, in Input) (Rule, *Result, error) {
	var after Rule
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := scanRule(tx.QueryRow(ctx, `SELECT `+ruleCols+` FROM auto_groups WHERE group_guid = $1 FOR UPDATE`, strings.ToLower(groupID)))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("get automatic membership: %w", err)
		}
		after = before
		after.Conditions = slices.Clone(before.Conditions)
		if err := s.apply(ctx, &after, in); err != nil {
			return err
		}
		after, err = scanRule(tx.QueryRow(ctx, `
UPDATE auto_groups SET description = $2, enabled = $3, match = $4, conditions = $5, updated_at = now()
WHERE group_guid = $1 RETURNING `+ruleCols, before.GroupID, after.Description, after.Enabled, after.Match, after.Conditions))
		if err != nil {
			return fmt.Errorf("update automatic membership: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "auto_group.update", TargetType: TargetGroup, TargetID: after.GroupID, TargetName: after.GroupName,
			Before: before, After: after,
		})
	})
	if err != nil {
		return Rule{}, nil, err //nolint:wrapcheck // wrapped inside.
	}
	return s.afterSave(ctx, after)
}

// Delete removes a rule: the group keeps its members, which can be
// changed by hand again.
func (s *Service) Delete(ctx context.Context, groupID string) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		r, err := scanRule(tx.QueryRow(ctx, `DELETE FROM auto_groups WHERE group_guid = $1 RETURNING `+ruleCols, strings.ToLower(groupID)))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("delete automatic membership: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "auto_group.delete", TargetType: TargetGroup, TargetID: r.GroupID, TargetName: r.GroupName, Before: r,
		})
	})
}

// ------------------------------------------------------------- evaluation

// snapshot is the directory read once per evaluation.
type snapshot struct {
	users []directory.User
	// ous maps OU GUIDs (lower case) to their DN.
	ous map[string]string
	now time.Time
}

func (s *Service) snapshot(ctx context.Context) (snapshot, error) {
	us, err := s.dir.Users(ctx)
	if err != nil {
		return snapshot{}, fmt.Errorf("list users: %w", err)
	}
	ous, err := s.dir.OUs(ctx)
	if err != nil {
		return snapshot{}, fmt.Errorf("list OUs: %w", err)
	}
	snap := snapshot{ous: make(map[string]string, len(ous)), now: s.now()}
	for _, o := range ous {
		snap.ous[strings.ToLower(o.GUID)] = o.DN
	}
	// Built-in accounts and shared mailboxes are not people.
	for _, u := range us {
		if !u.Builtin && !u.SharedMailbox {
			snap.users = append(snap.users, u)
		}
	}
	return snap, nil
}

// textOf returns the value of a text attribute.
func textOf(u directory.User, attr string) string {
	switch attr {
	case AttrDepartment:
		return u.Department
	case AttrTitle:
		return u.Title
	case AttrCompany:
		return u.Company
	case AttrOffice:
		return u.Office
	case AttrCity:
		return u.City
	case AttrCountry:
		return u.Country
	case AttrEmployeeType:
		return u.EmployeeType
	case AttrMailDomain:
		if i := strings.LastIndexByte(u.Mail, '@'); i >= 0 {
			return strings.ToLower(u.Mail[i+1:])
		}
	}
	return ""
}

// enabled tells an account that works: enabled and not expired.
func enabled(u directory.User, now time.Time) bool {
	return u.Enabled && (u.Expires == nil || u.Expires.IsZero() || u.Expires.After(now))
}

// under tells whether dn is inside the container ou (sub-OUs included).
func under(dn, ou string) bool {
	return len(dn) > len(ou) && strings.HasSuffix(strings.ToLower(dn), ","+strings.ToLower(ou))
}

// matches evaluates one condition; an OU that no longer exists is an
// error, so that a deleted OU never empties a group.
func (snap snapshot) matches(u directory.User, c Condition) (bool, error) {
	equal := func(x string) func(string) bool { return func(v string) bool { return strings.EqualFold(x, v) } }
	switch c.Attribute {
	case AttrState:
		return enabled(u, snap.now) == (c.Values[0] == StateEnabled), nil
	case AttrOU:
		in := false
		for _, id := range c.Values {
			dn, ok := snap.ous[id]
			if !ok {
				return false, errors.New(errUnknownOU)
			}
			in = in || under(u.DN, dn)
		}
		return in == (c.Operator == OpUnder), nil
	}
	v := textOf(u, c.Attribute)
	switch c.Operator {
	case OpEquals:
		return strings.EqualFold(v, c.Values[0]), nil
	case OpNotEquals:
		return !strings.EqualFold(v, c.Values[0]), nil
	case OpStartsWith:
		return strings.HasPrefix(strings.ToLower(v), strings.ToLower(c.Values[0])), nil
	case OpContains:
		return strings.Contains(strings.ToLower(v), strings.ToLower(c.Values[0])), nil
	case OpIn:
		return slices.ContainsFunc(c.Values, equal(v)), nil
	case OpNotIn:
		return !slices.ContainsFunc(c.Values, equal(v)), nil
	case OpEmpty:
		return v == "", nil
	case OpNotEmpty:
		return v != "", nil
	}
	return false, fmt.Errorf("autogroups: unknown operator %q", c.Operator)
}

// selects tells whether a rule selects an account.
func (snap snapshot) selects(u directory.User, match string, cs []Condition) (bool, error) {
	for _, c := range cs {
		ok, err := snap.matches(u, c)
		if err != nil {
			return false, err
		}
		if ok && match == MatchAny {
			return true, nil
		}
		if !ok && match == MatchAll {
			return false, nil
		}
	}
	return match == MatchAll, nil
}

// plan computes the members to add and remove.
func (snap snapshot) plan(g directory.Group, match string, cs []Condition) (res Result, add, remove []string, err error) {
	res = Result{GroupID: strings.ToLower(g.GUID), GroupName: g.Name, Added: []Member{}, Removed: []Member{}}
	byDN := make(map[string]directory.User, len(snap.users))
	want := map[string]bool{}
	for _, u := range snap.users {
		byDN[strings.ToLower(u.DN)] = u
		ok, err := snap.selects(u, match, cs)
		if err != nil {
			return res, nil, nil, err
		}
		if ok {
			want[strings.ToLower(u.DN)] = true
		}
	}
	res.Matching = len(want)
	current := map[string]bool{}
	for _, dn := range g.Members {
		key := strings.ToLower(dn)
		current[key] = true
		if want[key] {
			continue
		}
		remove = append(remove, dn)
		m := Member{DN: dn, Name: firstRDN(dn), Kind: "other"}
		if u, ok := byDN[key]; ok {
			m = Member{ID: u.GUID, DN: u.DN, Name: u.Login, Kind: "user"}
		}
		if len(res.Removed) < listedMembers {
			res.Removed = append(res.Removed, m)
		}
	}
	for _, u := range snap.users {
		key := strings.ToLower(u.DN)
		if want[key] && !current[key] {
			add = append(add, u.DN)
			if len(res.Added) < listedMembers {
				res.Added = append(res.Added, Member{ID: u.GUID, DN: u.DN, Name: u.Login, Kind: "user"})
			}
		}
	}
	slices.SortFunc(res.Added, func(a, b Member) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	slices.SortFunc(res.Removed, func(a, b Member) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	res.AddedCount, res.RemovedCount = len(add), len(remove)
	return res, add, remove, nil
}

// firstRDN returns the value of the first RDN of a DN.
func firstRDN(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	if _, v, ok := strings.Cut(first, "="); ok {
		return strings.ReplaceAll(v, `\`, "")
	}
	return dn
}

// Preview returns what a rule (saved or not) would change in its group,
// without changing anything.
func (s *Service) Preview(ctx context.Context, in Input) (Result, error) {
	if in.GroupID == nil || strings.TrimSpace(*in.GroupID) == "" {
		return Result{}, dirsvc.FieldErrors{"group_id": "required"}
	}
	r := Rule{Enabled: true, Match: MatchAll}
	if err := s.apply(ctx, &r, in); err != nil {
		return Result{}, err
	}
	g, code, err := s.checkGroup(ctx, strings.TrimSpace(*in.GroupID))
	if err != nil {
		return Result{}, err
	}
	if err := groupFieldError(code); err != nil {
		return Result{}, err
	}
	snap, err := s.snapshot(ctx)
	if err != nil {
		return Result{}, err
	}
	res, _, _, err := snap.plan(g, r.Match, r.Conditions)
	if err != nil {
		res.Error = err.Error()
	}
	return res, nil
}

// SyncGroup applies the rule of one group now.
func (s *Service) SyncGroup(ctx context.Context, groupID string) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.Get(ctx, groupID)
	if err != nil {
		return Result{}, err
	}
	snap, err := s.snapshot(ctx)
	if err != nil {
		return Result{}, err
	}
	return s.sync(ctx, snap, r)
}

// Reconcile applies every enabled rule. A failure on one group does not
// stop the others; it is kept in the rule's last_error.
func (s *Service) Reconcile(ctx context.Context) ([]Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rules(ctx, s.pool, "WHERE enabled")
	if err != nil || len(rs) == 0 {
		return nil, err
	}
	snap, err := s.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Result, 0, len(rs))
	var errs error
	for _, r := range rs {
		res, err := s.sync(ctx, snap, r)
		if err != nil {
			errs = errors.Join(errs, fmt.Errorf("%s: %w", r.GroupName, err))
		}
		out = append(out, res)
	}
	return out, errs
}

// sync applies one rule to its group and records the outcome.
func (s *Service) sync(ctx context.Context, snap snapshot, r Rule) (Result, error) {
	res := Result{GroupID: r.GroupID, GroupName: r.GroupName, Added: []Member{}, Removed: []Member{}}
	g, code, err := s.checkGroup(ctx, r.GroupID)
	if err != nil {
		code = errDirectory
	}
	var add, remove []string
	if code == "" {
		if len(snap.users) == 0 {
			// Never empty a group because the directory answered nothing.
			code = errNoAccounts
		} else if res, add, remove, err = snap.plan(g, r.Match, r.Conditions); err != nil {
			code = err.Error()
		}
	}
	var applyErr error
	if code == "" && (len(add) > 0 || len(remove) > 0) {
		if applyErr = s.applyMembers(ctx, g.GUID, add, remove); applyErr != nil {
			code = errDirectory
		}
	}
	res.Error = code
	if code != "" {
		res.AddedCount, res.RemovedCount, res.Added, res.Removed = 0, 0, []Member{}, []Member{}
	}
	name := r.GroupName
	if g.Name != "" {
		name = g.Name
	}
	// The members may have changed already: record the run and its audit
	// entry even when the service is stopping.
	ctx = context.WithoutCancel(ctx)
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
UPDATE auto_groups SET group_name = $2, last_run_at = $3, last_added = $4, last_removed = $5, last_error = $6
WHERE group_guid = $1`, r.GroupID, name, snap.now, res.AddedCount, res.RemovedCount, code); err != nil {
			return fmt.Errorf("record automatic membership: %w", err)
		}
		switch {
		case res.AddedCount > 0 || res.RemovedCount > 0:
			return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
				Action: "auto_group.sync", TargetType: TargetGroup, TargetID: r.GroupID, TargetName: name,
				Details: map[string]any{
					"added": names(res.Added), "removed": names(res.Removed),
					"added_count": res.AddedCount, "removed_count": res.RemovedCount, "matching": res.Matching,
				},
			})
		case code != "" && code != r.LastError:
			// A new failure is recorded once, not at every run.
			return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
				Action: "auto_group.sync", Outcome: audit.Failure, TargetType: TargetGroup, TargetID: r.GroupID,
				TargetName: name, Details: map[string]any{"reason": code},
			})
		}
		return nil
	})
	if err != nil {
		return res, err //nolint:wrapcheck // wrapped inside.
	}
	if applyErr != nil {
		return res, applyErr
	}
	return res, nil
}

// applyMembers changes the members in batches.
func (s *Service) applyMembers(ctx context.Context, id string, add, remove []string) error {
	for len(add) > 0 || len(remove) > 0 {
		a, r := add[:min(len(add), memberBatch)], remove[:min(len(remove), memberBatch)]
		if err := s.dir.ApplyManagedMembers(ctx, id, a, r); err != nil {
			return fmt.Errorf("change members: %w", err)
		}
		add, remove = add[len(a):], remove[len(r):]
	}
	return nil
}

func names(ms []Member) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.Name
	}
	return out
}

// ------------------------------------------------------------------ loop

// Changed implements dirsvc.ManagedGroups: the next evaluation comes
// soon.
func (s *Service) Changed() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Run evaluates the rules every interval and shortly after a change,
// until ctx ends.
func (s *Service) Run(ctx context.Context, interval time.Duration, logf func(msg string, args ...any)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if _, err := s.Reconcile(audit.WithActor(ctx, audit.System)); err != nil && ctx.Err() == nil {
			logf("automatic membership failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
			// Changes made together (an import) are evaluated once.
			select {
			case <-ctx.Done():
				return
			case <-time.After(kickDelay):
			}
			select {
			case <-s.kick:
			default:
			}
		}
	}
}
