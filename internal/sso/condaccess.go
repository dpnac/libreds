package sso

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// Conditional access (0.12.0): rules evaluated at each sign-in to the
// single sign-on, after the password. A rule picks accounts (groups),
// targets (applications, Mon espace), a condition on the sign-in, and
// an action: ask for a second factor, a smart card, or refuse. The
// administration console is not concerned.

// Rule states.
const (
	CAStateOn     = "on"
	CAStateReport = "report"
	CAStateOff    = "off"
)

// Rule conditions.
const (
	CAAlways          = "always"
	CAOutsideNetworks = "outside_networks"
	CAInsideNetworks  = "inside_networks"
	// CANewIP: the address (an IPv6 /64) was not used by a successful
	// sign-in of the account in the 30 days before the session.
	CANewIP = "new_ip"
	// CANotDomainDevice: the session was not opened with the Kerberos
	// ticket of a computer of the domain.
	CANotDomainDevice = "not_domain_device"
)

// Rule actions.
const (
	CAMFA       = "mfa"
	CASmartCard = "smartcard"
	CABlock     = "block"
)

// AppAccount is the target name of Mon espace in a rule's applications.
const AppAccount = "libreds:account"

// newIPWindow is how far back the "new address" condition looks.
const newIPWindow = 30 * 24 * time.Hour

// Limits of the rules and networks.
const (
	maxCANameLen  = 80
	maxCADescLen  = 500
	maxCARanges   = 100
	maxCAListSize = 100
)

// Errors of conditional access.
var (
	// ErrCABlocked: a rule refuses the sign-in.
	ErrCABlocked = errors.New("sso: sign-in blocked by conditional access")
	// ErrCertificateRequired: a rule asks for a smart card sign-in.
	ErrCertificateRequired = errors.New("sso: a smart card sign-in is required")
	// ErrStepUp: a rule asks for a second factor the session does not
	// have; the session went back to the mfa or enroll stage.
	ErrStepUp = errors.New("sso: a second factor is required")
	// ErrNetworkInUse: a rule tests the network.
	ErrNetworkInUse = errors.New("sso: network used by a rule")
)

// CANetwork is a named set of address ranges.
type CANetwork struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CIDRs       []string  `json:"cidrs"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// CANetworkInput creates or changes a network (nil: unchanged).
type CANetworkInput struct {
	Name        *string   `json:"name"`
	Description *string   `json:"description"`
	CIDRs       *[]string `json:"cidrs"`
}

// CARule is a conditional access rule.
type CARule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	State       string `json:"state"`
	// IncludeGroups: none means every account.
	IncludeGroups []string `json:"include_groups"`
	ExcludeGroups []string `json:"exclude_groups"`
	// Apps: client ids and AppAccount; none means every application and
	// Mon espace.
	Apps      []string  `json:"apps"`
	Condition string    `json:"condition"`
	Networks  []string  `json:"networks"`
	Action    string    `json:"action"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CARuleInput creates or changes a rule (nil: unchanged).
type CARuleInput struct {
	Name          *string   `json:"name"`
	Description   *string   `json:"description"`
	State         *string   `json:"state"`
	IncludeGroups *[]string `json:"include_groups"`
	ExcludeGroups *[]string `json:"exclude_groups"`
	Apps          *[]string `json:"apps"`
	Condition     *string   `json:"condition"`
	Networks      *[]string `json:"networks"`
	Action        *string   `json:"action"`
}

// ------------------------------------------------------------ networks

const caNetworkCols = `id::text, name, description, cidrs, created_at, updated_at`

func scanCANetwork(row pgx.Row) (CANetwork, error) {
	var n CANetwork
	err := row.Scan(&n.ID, &n.Name, &n.Description, &n.CIDRs, &n.CreatedAt, &n.UpdatedAt)
	return n, err //nolint:wrapcheck // wrapped by the callers.
}

// CANetworks lists the named networks by name.
func (s *Service) CANetworks(ctx context.Context) ([]CANetwork, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+caNetworkCols+` FROM ca_networks ORDER BY lower(name)`)
	if err != nil {
		return nil, fmt.Errorf("list networks: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (CANetwork, error) { return scanCANetwork(r) })
	if err != nil {
		return nil, fmt.Errorf("list networks: %w", err)
	}
	return out, nil
}

func (s *Service) caNetwork(ctx context.Context, q pgx.Tx, id string) (CANetwork, error) {
	if !isUUID(strings.ToLower(id)) {
		return CANetwork{}, ErrNotFound
	}
	n, err := scanCANetwork(q.QueryRow(ctx, `SELECT `+caNetworkCols+` FROM ca_networks WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return CANetwork{}, ErrNotFound
	}
	if err != nil {
		return CANetwork{}, fmt.Errorf("load network: %w", err)
	}
	return n, nil
}

// cleanRanges checks address ranges: CIDR blocks or single addresses,
// written back in canonical form.
func cleanRanges(in []string, fe FieldErrors) []string {
	out := []string{}
	for i, r := range in {
		r = strings.TrimSpace(r)
		var p netip.Prefix
		var err error
		if strings.Contains(r, "/") {
			p, err = netip.ParsePrefix(r)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(r); err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil || p.Addr().Zone() != "" || (p.Addr().Is4In6() && p.Bits() < 96) {
			fe[fmt.Sprintf("cidrs.%d", i)] = "invalid"
			continue
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-unmapBits(p)).Masked()
		if v := p.String(); !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if len(out) == 0 && len(fe) == 0 {
		fe["cidrs"] = "required"
	}
	if len(out) > maxCARanges {
		fe["cidrs"] = "too_many"
	}
	return out
}

// unmapBits is what an IPv4-mapped IPv6 prefix loses once unmapped.
func unmapBits(p netip.Prefix) int {
	if p.Addr().Is4In6() {
		return 96
	}
	return 0
}

func cleanName(v string, fe FieldErrors) string {
	v = strings.TrimSpace(v)
	switch {
	case v == "":
		fe["name"] = "required"
	case utf8.RuneCountInString(v) > maxCANameLen:
		fe["name"] = "too_long"
	}
	return v
}

func cleanDescription(v string, fe FieldErrors) string {
	v = strings.TrimSpace(v)
	if utf8.RuneCountInString(v) > maxCADescLen {
		fe["description"] = "too_long"
	}
	return v
}

func (in CANetworkInput) apply(n *CANetwork, create bool) error {
	fe := FieldErrors{}
	if in.Name != nil || create {
		n.Name = cleanName(deref(in.Name), fe)
	}
	if in.Description != nil {
		n.Description = cleanDescription(*in.Description, fe)
	}
	if in.CIDRs != nil || create {
		var list []string
		if in.CIDRs != nil {
			list = *in.CIDRs
		}
		n.CIDRs = cleanRanges(list, fe)
	}
	return fe.err()
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func nameTaken(err error, field string) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return FieldErrors{field: "taken"}
	}
	return nil
}

// CreateCANetwork adds a named network.
func (s *Service) CreateCANetwork(ctx context.Context, in CANetworkInput) (CANetwork, error) {
	var n CANetwork
	if err := in.apply(&n, true); err != nil {
		return CANetwork{}, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		n, err = scanCANetwork(tx.QueryRow(ctx, `INSERT INTO ca_networks (name, description, cidrs) VALUES ($1, $2, $3) RETURNING `+caNetworkCols,
			n.Name, n.Description, n.CIDRs))
		if fe := nameTaken(err, "name"); fe != nil {
			return fe
		}
		if err != nil {
			return fmt.Errorf("insert network: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ca_network.create", TargetType: "ca_network", TargetID: n.ID, TargetName: n.Name, After: n}) //nolint:wrapcheck // already wrapped.
	})
	if err != nil {
		return CANetwork{}, err //nolint:wrapcheck // field errors or wrapped.
	}
	return n, nil
}

// UpdateCANetwork changes a named network.
func (s *Service) UpdateCANetwork(ctx context.Context, id string, in CANetworkInput) (CANetwork, error) {
	var out CANetwork
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := s.caNetwork(ctx, tx, id)
		if err != nil {
			return err
		}
		next := before
		next.CIDRs = slices.Clone(before.CIDRs)
		if err := in.apply(&next, false); err != nil {
			return err
		}
		out, err = scanCANetwork(tx.QueryRow(ctx, `UPDATE ca_networks SET name = $2, description = $3, cidrs = $4, updated_at = now()
WHERE id = $1 RETURNING `+caNetworkCols, before.ID, next.Name, next.Description, next.CIDRs))
		if fe := nameTaken(err, "name"); fe != nil {
			return fe
		}
		if err != nil {
			return fmt.Errorf("update network: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ca_network.update", TargetType: "ca_network", TargetID: out.ID, TargetName: out.Name, Before: before, After: out}) //nolint:wrapcheck // already wrapped.
	})
	if err != nil {
		return CANetwork{}, err //nolint:wrapcheck // field errors or wrapped.
	}
	return out, nil
}

// DeleteCANetwork removes a named network no rule tests.
func (s *Service) DeleteCANetwork(ctx context.Context, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // errors wrapped inside.
		before, err := s.caNetwork(ctx, tx, id)
		if err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ca_rules WHERE $1::uuid = ANY(networks))`, before.ID).Scan(&used); err != nil {
			return fmt.Errorf("check network use: %w", err)
		}
		if used {
			return ErrNetworkInUse
		}
		if _, err := tx.Exec(ctx, `DELETE FROM ca_networks WHERE id = $1`, before.ID); err != nil {
			return fmt.Errorf("delete network: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ca_network.delete", TargetType: "ca_network", TargetID: before.ID, TargetName: before.Name, Before: before}) //nolint:wrapcheck // already wrapped.
	})
}

// ------------------------------------------------------------ rules

const caRuleCols = `id::text, name, description, state, include_groups, exclude_groups, apps, condition, networks::text[], action, created_at, updated_at`

func scanCARule(row pgx.Row) (CARule, error) {
	var r CARule
	err := row.Scan(&r.ID, &r.Name, &r.Description, &r.State, &r.IncludeGroups, &r.ExcludeGroups, &r.Apps, &r.Condition, &r.Networks, &r.Action,
		&r.CreatedAt, &r.UpdatedAt)
	return r, err //nolint:wrapcheck // wrapped by the callers.
}

// CARules lists the rules by name.
func (s *Service) CARules(ctx context.Context) ([]CARule, error) {
	return s.caRules(ctx, `SELECT `+caRuleCols+` FROM ca_rules ORDER BY lower(name)`)
}

func (s *Service) caRules(ctx context.Context, sql string) ([]CARule, error) {
	rows, err := s.pool.Query(ctx, sql)
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (CARule, error) { return scanCARule(r) })
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	return out, nil
}

func (s *Service) caRule(ctx context.Context, q pgx.Tx, id string) (CARule, error) {
	if !isUUID(strings.ToLower(id)) {
		return CARule{}, ErrNotFound
	}
	r, err := scanCARule(q.QueryRow(ctx, `SELECT `+caRuleCols+` FROM ca_rules WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return CARule{}, ErrNotFound
	}
	if err != nil {
		return CARule{}, fmt.Errorf("load rule: %w", err)
	}
	return r, nil
}

func cleanGUIDs(in []string, field string, fe FieldErrors) []string {
	out := []string{}
	for _, g := range in {
		g = strings.ToLower(strings.TrimSpace(g))
		if !isUUID(g) {
			fe[field] = "invalid"
			continue
		}
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	if len(out) > maxCAListSize {
		fe[field] = "too_many"
	}
	return out
}

func (in CARuleInput) apply(r *CARule, create bool) error {
	fe := FieldErrors{}
	if in.Name != nil || create {
		r.Name = cleanName(deref(in.Name), fe)
	}
	if in.Description != nil {
		r.Description = cleanDescription(*in.Description, fe)
	}
	if in.State != nil {
		r.State = *in.State
	}
	if in.IncludeGroups != nil {
		r.IncludeGroups = cleanGUIDs(*in.IncludeGroups, "include_groups", fe)
	}
	if in.ExcludeGroups != nil {
		r.ExcludeGroups = cleanGUIDs(*in.ExcludeGroups, "exclude_groups", fe)
	}
	if in.Apps != nil {
		r.Apps = []string{}
		for _, a := range *in.Apps {
			if a = strings.TrimSpace(a); a != "" && !slices.Contains(r.Apps, a) {
				r.Apps = append(r.Apps, a)
			}
		}
		if len(r.Apps) > maxCAListSize {
			fe["apps"] = "too_many"
		}
	}
	if in.Condition != nil {
		r.Condition = *in.Condition
	}
	if in.Networks != nil {
		r.Networks = cleanGUIDs(*in.Networks, "networks", fe)
	}
	if in.Action != nil {
		r.Action = *in.Action
	}
	switch r.State {
	case CAStateOn, CAStateReport, CAStateOff:
	default:
		fe["state"] = "invalid"
	}
	switch r.Condition {
	case CAOutsideNetworks, CAInsideNetworks:
		if len(r.Networks) == 0 && fe["networks"] == "" {
			fe["networks"] = "required"
		}
	case CAAlways, CANewIP, CANotDomainDevice:
		r.Networks = []string{}
	case "":
		fe["condition"] = "required"
	default:
		fe["condition"] = "invalid"
	}
	switch r.Action {
	case CAMFA, CASmartCard, CABlock:
	case "":
		fe["action"] = "required"
	default:
		fe["action"] = "invalid"
	}
	for _, g := range r.ExcludeGroups {
		if slices.Contains(r.IncludeGroups, g) {
			fe["exclude_groups"] = "overlap"
		}
	}
	return fe.err()
}

// checkRefs checks that the rule's applications and networks exist.
func (s *Service) checkRefs(ctx context.Context, tx pgx.Tx, r CARule) error {
	fe := FieldErrors{}
	var apps []string
	for _, a := range r.Apps {
		if a != AppAccount {
			apps = append(apps, a)
		}
	}
	if len(apps) > 0 {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM sso_clients WHERE id = ANY($1) AND kind <> $2`, apps, KindService).Scan(&n); err != nil {
			return fmt.Errorf("check applications: %w", err)
		}
		if n != len(apps) {
			fe["apps"] = "unknown"
		}
	}
	if len(r.Networks) > 0 {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM ca_networks WHERE id = ANY($1::uuid[])`, r.Networks).Scan(&n); err != nil {
			return fmt.Errorf("check networks: %w", err)
		}
		if n != len(r.Networks) {
			fe["networks"] = "unknown"
		}
	}
	return fe.err()
}

// CreateCARule adds a rule; a new rule starts in report mode unless the
// input says otherwise.
func (s *Service) CreateCARule(ctx context.Context, in CARuleInput) (CARule, error) {
	r := CARule{State: CAStateReport, IncludeGroups: []string{}, ExcludeGroups: []string{}, Apps: []string{}, Networks: []string{}}
	if err := in.apply(&r, true); err != nil {
		return CARule{}, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := s.checkRefs(ctx, tx, r); err != nil {
			return err
		}
		var err error
		r, err = scanCARule(tx.QueryRow(ctx, `
INSERT INTO ca_rules (name, description, state, include_groups, exclude_groups, apps, condition, networks, action)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::uuid[], $9) RETURNING `+caRuleCols,
			r.Name, r.Description, r.State, r.IncludeGroups, r.ExcludeGroups, r.Apps, r.Condition, r.Networks, r.Action))
		if fe := nameTaken(err, "name"); fe != nil {
			return fe
		}
		if err != nil {
			return fmt.Errorf("insert rule: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ca_rule.create", TargetType: "ca_rule", TargetID: r.ID, TargetName: r.Name, After: r}) //nolint:wrapcheck // already wrapped.
	})
	if err != nil {
		return CARule{}, err //nolint:wrapcheck // field errors or wrapped.
	}
	return r, nil
}

// UpdateCARule changes a rule.
func (s *Service) UpdateCARule(ctx context.Context, id string, in CARuleInput) (CARule, error) {
	var out CARule
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := s.caRule(ctx, tx, id)
		if err != nil {
			return err
		}
		next := before
		if err := in.apply(&next, false); err != nil {
			return err
		}
		if err := s.checkRefs(ctx, tx, next); err != nil {
			return err
		}
		out, err = scanCARule(tx.QueryRow(ctx, `
UPDATE ca_rules SET name = $2, description = $3, state = $4, include_groups = $5, exclude_groups = $6, apps = $7,
       condition = $8, networks = $9::uuid[], action = $10, updated_at = now()
WHERE id = $1 RETURNING `+caRuleCols,
			before.ID, next.Name, next.Description, next.State, next.IncludeGroups, next.ExcludeGroups, next.Apps, next.Condition, next.Networks, next.Action))
		if fe := nameTaken(err, "name"); fe != nil {
			return fe
		}
		if err != nil {
			return fmt.Errorf("update rule: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ca_rule.update", TargetType: "ca_rule", TargetID: out.ID, TargetName: out.Name, Before: before, After: out}) //nolint:wrapcheck // already wrapped.
	})
	if err != nil {
		return CARule{}, err //nolint:wrapcheck // field errors or wrapped.
	}
	return out, nil
}

// DeleteCARule removes a rule.
func (s *Service) DeleteCARule(ctx context.Context, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // errors wrapped inside.
		before, err := s.caRule(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM ca_rules WHERE id = $1`, before.ID); err != nil {
			return fmt.Errorf("delete rule: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ca_rule.delete", TargetType: "ca_rule", TargetID: before.ID, TargetName: before.Name, Before: before}) //nolint:wrapcheck // already wrapped.
	})
}

// forgetCAApp removes a deleted application from the rules (a rule left
// with no application would then apply to all of them: it is turned off).
func forgetCAApp(ctx context.Context, tx pgx.Tx, clientID string) error {
	if _, err := tx.Exec(ctx, `
UPDATE ca_rules SET apps = array_remove(apps, $1),
       state = CASE WHEN apps = ARRAY[$1]::text[] THEN 'off' ELSE state END, updated_at = now()
WHERE $1 = ANY(apps)`, clientID); err != nil {
		return fmt.Errorf("update rules: %w", err)
	}
	return nil
}

// ------------------------------------------------------------ evaluation

// CAResult is what one rule did at a sign-in; it goes in the audit
// details ("ca") that the sign-in log reads.
type CAResult struct {
	Rule   string `json:"rule"`
	Name   string `json:"name"`
	Action string `json:"action"`
	// Report: the rule is in report mode, nothing was applied.
	Report bool `json:"report,omitempty"`
	// Outcome: "satisfied" (the session already meets the rule),
	// "required" (a smart card or a second factor is or would be asked
	// for), "blocked".
	Outcome string `json:"outcome"`
}

// Rule outcomes.
const (
	CASatisfied = "satisfied"
	CARequired  = "required"
	CABlocked   = "blocked"
)

// caDecision sums up the applied rules.
type caDecision struct {
	results  []CAResult
	block    bool
	needCard bool
	needMFA  bool
}

// caRequest is what a rule looks at.
type caRequest struct {
	user directory.User
	app  string
	// methods of the session; ip of the request (the session's if none).
	methods []string
	ip      string
	// since: the session's start (the "new address" condition looks at
	// the sign-ins before it).
	since time.Time
}

// caRequestFor builds the request of a session for a target.
func (s *Service) caRequestFor(ctx context.Context, u directory.User, app string, sess UserSession) caRequest {
	ip := audit.ActorFrom(ctx).IP
	if ip == "" {
		ip = sess.IP
	}
	since := sess.CreatedAt
	if since.IsZero() {
		since = s.now()
	}
	return caRequest{user: u, app: app, methods: sess.Methods, ip: ip, since: since}
}

// evaluateCA applies the rules in force or in report mode to a request.
func (s *Service) evaluateCA(ctx context.Context, req caRequest) (caDecision, error) {
	var d caDecision
	rules, err := s.caRules(ctx, `SELECT `+caRuleCols+` FROM ca_rules WHERE state <> 'off' ORDER BY lower(name)`)
	if err != nil {
		return d, err
	}
	var (
		groups   map[string]bool
		networks map[string][]netip.Prefix
		seen     *bool
	)
	for _, r := range rules {
		if len(r.Apps) > 0 && !slices.Contains(r.Apps, req.app) {
			continue
		}
		if len(r.IncludeGroups) > 0 || len(r.ExcludeGroups) > 0 {
			if groups == nil {
				gs, err := s.dir.UserGroups(ctx, req.user)
				if err != nil {
					return d, fmt.Errorf("load groups: %w", err)
				}
				groups = map[string]bool{}
				for _, g := range gs {
					groups[strings.ToLower(g.GUID)] = true
				}
			}
			if !anyIn(r.IncludeGroups, groups, true) || anyIn(r.ExcludeGroups, groups, false) {
				continue
			}
		}
		var match bool
		switch r.Condition {
		case CAAlways:
			match = true
		case CAOutsideNetworks, CAInsideNetworks:
			if networks == nil {
				if networks, err = s.caPrefixes(ctx); err != nil {
					return d, err
				}
			}
			inside := inNetworks(req.ip, r.Networks, networks)
			match = inside == (r.Condition == CAInsideNetworks)
		case CANewIP:
			if seen == nil {
				ok, err := s.ipSeen(ctx, req.user.GUID, req.ip, req.since)
				if err != nil {
					return d, err
				}
				seen = &ok
			}
			match = !*seen
		case CANotDomainDevice:
			match = !slices.Contains(req.methods, MethodKerberos)
		}
		if !match {
			continue
		}
		res := CAResult{Rule: r.ID, Name: r.Name, Action: r.Action, Report: r.State == CAStateReport, Outcome: CARequired}
		switch r.Action {
		case CABlock:
			res.Outcome = CABlocked
		case CAMFA:
			if strongMethod(req.methods) {
				res.Outcome = CASatisfied
			}
		case CASmartCard:
			if slices.Contains(req.methods, MethodCertificate) {
				res.Outcome = CASatisfied
			}
		}
		d.results = append(d.results, res)
		if res.Report || res.Outcome == CASatisfied {
			continue
		}
		switch r.Action {
		case CABlock:
			d.block = true
		case CAMFA:
			d.needMFA = true
		case CASmartCard:
			d.needCard = true
		}
	}
	return d, nil
}

// anyIn tells whether one of the ids is in the set (empty: def).
func anyIn(ids []string, set map[string]bool, def bool) bool {
	if len(ids) == 0 {
		return def
	}
	for _, id := range ids {
		if set[id] {
			return true
		}
	}
	return false
}

func (s *Service) caPrefixes(ctx context.Context) (map[string][]netip.Prefix, error) {
	list, err := s.CANetworks(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string][]netip.Prefix{}
	for _, n := range list {
		for _, c := range n.CIDRs {
			if p, err := netip.ParsePrefix(c); err == nil {
				out[n.ID] = append(out[n.ID], p)
			}
		}
	}
	return out, nil
}

// inNetworks tells whether an address is in one of the networks. An
// address that cannot be read is in none.
func inNetworks(ip string, ids []string, networks map[string][]netip.Prefix) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	for _, id := range ids {
		for _, p := range networks[id] {
			if p.Contains(a) {
				return true
			}
		}
	}
	return false
}

// addressKey groups the addresses of one place: an IPv4 address, or the
// /64 of an IPv6 address (privacy addresses change within it).
func addressKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// ipSeen tells whether a successful sign-in of the account came from
// the address (its /64 for IPv6) in the 30 days before a time.
func (s *Service) ipSeen(ctx context.Context, userID, ip string, before time.Time) (bool, error) {
	rows, err := s.pool.Query(ctx, `
SELECT DISTINCT actor_ip FROM audit_events
WHERE target_id = $1 AND action = 'sso.sign_in' AND outcome = 'success' AND occurred_at >= $2 AND occurred_at < $3
LIMIT 1000`, userID, before.Add(-newIPWindow), before)
	if err != nil {
		return false, fmt.Errorf("read sign-ins: %w", err)
	}
	ips, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, fmt.Errorf("read sign-ins: %w", err)
	}
	key := addressKey(ip)
	for _, a := range ips {
		if addressKey(a) == key {
			return true, nil
		}
	}
	return false, nil
}

// caChallenges keeps the rules' results of a login request until its
// consent request records the application access (a few minutes), by
// Hydra login session and application (Hydra does not give the login
// challenge back with the consent request).
type caChallenges struct {
	mu   sync.Mutex
	byID map[string]caEntry
}

type caEntry struct {
	results []CAResult
	at      time.Time
}

func caKey(loginSession, clientID string) string { return loginSession + "\x00" + clientID }

func (c *caChallenges) put(challenge string, results []CAResult, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byID == nil {
		c.byID = map[string]caEntry{}
	}
	for k, e := range c.byID {
		if now.Sub(e.at) > challengeTTL {
			delete(c.byID, k)
		}
	}
	c.byID[challenge] = caEntry{results: results, at: now}
}

func (c *caChallenges) take(challenge string) []CAResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.byID[challenge]
	if !ok {
		return nil
	}
	delete(c.byID, challenge)
	return e.results
}

// failure turns a decision into the reason recorded and the error: a
// refusal, a smart card to use, or nothing.
func (d caDecision) failure() (string, error) {
	switch {
	case d.block:
		return "conditional_access", ErrCABlocked
	case d.needCard:
		return "ca_certificate_required", ErrCertificateRequired
	}
	return "", nil
}
