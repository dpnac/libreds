package devices

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/directory"
)

// RuleKind selects the access rules or the sudo rules.
type RuleKind int

// Rule kinds.
const (
	HBAC RuleKind = iota // who may open a session
	Sudo                 // who may run commands as root
)

func (k RuleKind) table() string {
	if k == Sudo {
		return "sudo_rules"
	}
	return "hbac_rules"
}

func (k RuleKind) target() string {
	if k == Sudo {
		return TargetSudo
	}
	return TargetHBAC
}

// Rule gives directory groups an access on all servers or on some.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Groups      []string `json:"groups"`
	AllHosts    bool     `json:"all_hosts"`
	Hosts       []string `json:"hosts"` // device ids
	// NoPassword (sudo rules): sudo does not ask for the password.
	NoPassword bool      `json:"no_password"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// RuleInput creates or replaces a rule.
type RuleInput struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Groups      []string `json:"groups"`
	AllHosts    bool     `json:"all_hosts"`
	Hosts       []string `json:"hosts"`
	NoPassword  bool     `json:"no_password"`
	// Enabled defaults to true.
	Enabled *bool `json:"enabled"`
}

const ruleCols = `id, name, description, groups, all_hosts, hosts, no_password, enabled, created_at, updated_at`

func (k RuleKind) cols() string {
	if k == Sudo {
		return ruleCols
	}
	return strings.Replace(ruleCols, "no_password", "false", 1)
}

func scanRule(row pgx.Row) (Rule, error) {
	var r Rule
	err := row.Scan(&r.ID, &r.Name, &r.Description, &r.Groups, &r.AllHosts, &r.Hosts, &r.NoPassword, &r.Enabled, &r.CreatedAt, &r.UpdatedAt)
	return r, err //nolint:wrapcheck // wrapped by callers.
}

// Rules lists the rules of a kind by name.
func (s *Service) Rules(ctx context.Context, k RuleKind) ([]Rule, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+k.cols()+` FROM `+k.table()+` ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	rs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Rule, error) { return scanRule(r) })
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	return rs, nil
}

// safeGroupName: group names are written in sssd.conf (comma separated)
// and in sudoers (escaped by the agent); only plain characters are
// accepted so that neither file can be broken by a name.
func safeGroupName(n string) bool {
	return n != "" && !strings.HasPrefix(n, "-") && !strings.ContainsFunc(n, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" ._-'", r)
	})
}

// check validates a rule: groups must exist in the directory (their
// canonical name is kept) and hosts must be enrolled devices.
func (s *Service) check(ctx context.Context, k RuleKind, in RuleInput) (Rule, error) {
	fe := FieldErrors{}
	r := Rule{
		Name: cleanName(in.Name, fe), Description: cleanDescription(in.Description, fe),
		AllHosts: in.AllHosts, NoPassword: k == Sudo && in.NoPassword, Enabled: in.Enabled == nil || *in.Enabled,
		Groups: []string{}, Hosts: []string{},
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
	dir, err := s.connect(ctx)
	if err != nil {
		return r, err
	}
	groups, err := dir.Groups(ctx)
	if err != nil {
		return r, fmt.Errorf("list groups: %w", err)
	}
	for _, name := range in.Groups {
		name = strings.TrimSpace(name)
		i := slices.IndexFunc(groups, func(g directory.Group) bool { return strings.EqualFold(g.Name, name) })
		switch {
		case i < 0:
			fe["groups"] = "not_found"
		case !safeGroupName(groups[i].Name):
			fe["groups"] = "unsupported"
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
func (s *Service) CreateRule(ctx context.Context, k RuleKind, in RuleInput) (Rule, error) {
	r, err := s.check(ctx, k, in)
	if err != nil {
		return Rule{}, err
	}
	id, err := randomString(idLen, base62)
	if err != nil {
		return Rule{}, err
	}
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		r, err = scanRule(tx.QueryRow(ctx, `
INSERT INTO `+k.table()+` (id, name, description, groups, all_hosts, hosts, enabled`+sudoCol(k)+`)
VALUES ($1, $2, $3, $4, $5, $6, $7`+sudoArg(k)+`) RETURNING `+k.cols(),
			ruleArgs(k, id, r)...))
		if isUnique(err) {
			return ErrNameTaken
		}
		if err != nil {
			return fmt.Errorf("create rule: %w", err)
		}
		return s.record(ctx, tx, audit.Entry{Action: k.target() + ".create", TargetType: k.target(), TargetID: r.ID, TargetName: r.Name, After: r})
	})
	if err != nil {
		return Rule{}, err //nolint:wrapcheck // wrapped inside.
	}
	return r, nil
}

func sudoCol(k RuleKind) string {
	if k == Sudo {
		return ", no_password"
	}
	return ""
}

func sudoArg(k RuleKind) string {
	if k == Sudo {
		return ", $8"
	}
	return ""
}

func sudoSet(k RuleKind) string {
	if k == Sudo {
		return ", no_password = $8"
	}
	return ""
}

func ruleArgs(k RuleKind, id string, r Rule) []any {
	args := []any{id, r.Name, r.Description, r.Groups, r.AllHosts, r.Hosts, r.Enabled}
	if k == Sudo {
		args = append(args, r.NoPassword)
	}
	return args
}

// UpdateRule replaces a rule.
func (s *Service) UpdateRule(ctx context.Context, k RuleKind, id string, in RuleInput) (Rule, error) {
	r, err := s.check(ctx, k, in)
	if err != nil {
		return Rule{}, err
	}
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := scanRule(tx.QueryRow(ctx, `SELECT `+k.cols()+` FROM `+k.table()+` WHERE id = $1 FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read rule: %w", err)
		}
		r, err = scanRule(tx.QueryRow(ctx, `
UPDATE `+k.table()+` SET name = $2, description = $3, groups = $4, all_hosts = $5, hosts = $6, enabled = $7`+sudoSet(k)+`, updated_at = now()
WHERE id = $1 RETURNING `+k.cols(), ruleArgs(k, id, r)...))
		if isUnique(err) {
			return ErrNameTaken
		}
		if err != nil {
			return fmt.Errorf("update rule: %w", err)
		}
		return s.record(ctx, tx, audit.Entry{Action: k.target() + ".update", TargetType: k.target(), TargetID: r.ID, TargetName: r.Name, Before: before, After: r})
	})
	if err != nil {
		return Rule{}, err //nolint:wrapcheck // wrapped inside.
	}
	return r, nil
}

// DeleteRule removes a rule.
func (s *Service) DeleteRule(ctx context.Context, k RuleKind, id string) error {
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		r, err := scanRule(tx.QueryRow(ctx, `DELETE FROM `+k.table()+` WHERE id = $1 RETURNING `+k.cols(), id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("delete rule: %w", err)
		}
		return s.record(ctx, tx, audit.Entry{Action: k.target() + ".delete", TargetType: k.target(), TargetID: r.ID, TargetName: r.Name, Before: r})
	})
	return err //nolint:wrapcheck // wrapped inside.
}
