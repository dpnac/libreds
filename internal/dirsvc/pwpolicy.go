package dirsvc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// Password policies: the domain's, and fine-grained ones (PSO) for groups.
// Samba applies them to every password set or changed afterwards and to
// the lockout of the accounts.

const targetPasswordPolicy = "password_policy"

// Limits of the values the console accepts.
const (
	MinPasswordLength = 7
	MaxPasswordLength = 64
	maxHistory        = 24
	maxAgeDays        = 999
	maxThreshold      = 999
	maxMinutes        = 99999
	maxPrecedence     = 9999
)

// PolicyGroup is a group a fine-grained policy applies to.
type PolicyGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	DN   string `json:"dn"`
}

// FineGrainedPolicy is a fine-grained policy with its groups resolved.
type FineGrainedPolicy struct {
	directory.PasswordPolicy
	Groups []PolicyGroup `json:"groups"`
	// Others counts what it applies to that is not a group (users set
	// outside LibreDS); kept as is by an update.
	Others int `json:"others,omitempty"`
}

// PolicyInput is a whole policy as the console sends it; Name, Precedence
// and Groups (group ids) are for fine-grained policies only.
type PolicyInput struct {
	Name               string   `json:"name"`
	Precedence         int      `json:"precedence"`
	Groups             []string `json:"groups"`
	MinLength          int      `json:"min_length"`
	Complexity         bool     `json:"complexity"`
	History            int      `json:"history"`
	MaxAgeDays         int      `json:"max_age_days"`
	MinAgeDays         int      `json:"min_age_days"`
	LockoutThreshold   int      `json:"lockout_threshold"`
	LockoutMinutes     int      `json:"lockout_minutes"`
	ObservationMinutes int      `json:"observation_minutes"`
}

func (in PolicyInput) policy() directory.PasswordPolicy {
	return directory.PasswordPolicy{
		Name: strings.TrimSpace(in.Name), Precedence: in.Precedence,
		MinLength: in.MinLength, Complexity: in.Complexity, History: in.History,
		MaxAgeDays: in.MaxAgeDays, MinAgeDays: in.MinAgeDays,
		LockoutThreshold: in.LockoutThreshold, LockoutMinutes: in.LockoutMinutes, ObservationMinutes: in.ObservationMinutes,
	}
}

func between(v, lo, hi int) bool { return v >= lo && v <= hi }

// validatePolicy checks the values the domain and the fine-grained
// policies share.
func validatePolicy(p directory.PasswordPolicy) FieldErrors {
	fe := FieldErrors{}
	if !between(p.MinLength, MinPasswordLength, MaxPasswordLength) {
		fe["min_length"] = "out_of_range"
	}
	if !between(p.History, 0, maxHistory) {
		fe["history"] = "out_of_range"
	}
	if !between(p.MaxAgeDays, 0, maxAgeDays) {
		fe["max_age_days"] = "out_of_range"
	}
	switch {
	case !between(p.MinAgeDays, 0, maxAgeDays-1):
		fe["min_age_days"] = "out_of_range"
	case p.MaxAgeDays > 0 && p.MinAgeDays >= p.MaxAgeDays:
		fe["min_age_days"] = "not_below_max_age"
	}
	if !between(p.LockoutThreshold, 0, maxThreshold) {
		fe["lockout_threshold"] = "out_of_range"
	}
	if !between(p.LockoutMinutes, 0, maxMinutes) {
		fe["lockout_minutes"] = "out_of_range"
	}
	switch {
	case !between(p.ObservationMinutes, 1, maxMinutes):
		fe["observation_minutes"] = "out_of_range"
	case p.LockoutMinutes > 0 && p.ObservationMinutes > p.LockoutMinutes:
		// The directory refuses a window longer than the lockout.
		fe["observation_minutes"] = "above_lockout"
	}
	return fe
}

func validPolicyName(n string) bool {
	return n != "" && len([]rune(n)) <= 64 && !strings.ContainsAny(n, `"/\[]:;|=,+*?<>#`) &&
		!strings.ContainsFunc(n, unicode.IsControl) && n == strings.TrimSpace(n)
}

// DomainPasswordPolicy returns the domain's policy.
func (s *Service) DomainPasswordPolicy(ctx context.Context) (directory.PasswordPolicy, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return directory.PasswordPolicy{}, err
	}
	p, err := d.DomainPasswordPolicy(ctx)
	if err != nil {
		return directory.PasswordPolicy{}, fmt.Errorf("read the domain password policy: %w", err)
	}
	return p, nil
}

// SetDomainPasswordPolicy replaces the domain's policy.
func (s *Service) SetDomainPasswordPolicy(ctx context.Context, in PolicyInput) (directory.PasswordPolicy, error) {
	p := in.policy()
	p.Name, p.Precedence = "", 0
	if fe := validatePolicy(p); len(fe) > 0 {
		return directory.PasswordPolicy{}, fe
	}
	d, err := s.connect(ctx)
	if err != nil {
		return directory.PasswordPolicy{}, err
	}
	before, err := d.DomainPasswordPolicy(ctx)
	if err != nil {
		return directory.PasswordPolicy{}, fmt.Errorf("read the domain password policy: %w", err)
	}
	if err := d.SetDomainPasswordPolicy(ctx, p); err != nil {
		return directory.PasswordPolicy{}, fmt.Errorf("change the domain password policy: %w", err)
	}
	after, err := d.DomainPasswordPolicy(ctx)
	if err != nil {
		return directory.PasswordPolicy{}, fmt.Errorf("read the domain password policy: %w", err)
	}
	return after, s.record(ctx, audit.Entry{Action: "password_policy.domain", TargetType: targetPasswordPolicy,
		TargetName: "domain", Before: before, After: after})
}

// resolve adds the groups of a policy, by DN, to its view.
func resolvePolicy(p directory.PasswordPolicy, groups []directory.Group) FineGrainedPolicy {
	out := FineGrainedPolicy{PasswordPolicy: p, Groups: []PolicyGroup{}}
	for _, dn := range p.AppliesTo {
		i := slices.IndexFunc(groups, func(g directory.Group) bool { return strings.EqualFold(g.DN, dn) })
		if i < 0 {
			out.Others++
			continue
		}
		out.Groups = append(out.Groups, PolicyGroup{ID: groups[i].GUID, Name: groups[i].Name, DN: groups[i].DN})
	}
	slices.SortFunc(out.Groups, func(a, b PolicyGroup) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

// FineGrainedPolicies lists the fine-grained policies, by precedence.
func (s *Service) FineGrainedPolicies(ctx context.Context) ([]FineGrainedPolicy, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	ps, err := d.FineGrainedPolicies(ctx)
	if err != nil {
		return nil, fmt.Errorf("list fine-grained password policies: %w", err)
	}
	groups, err := d.Groups(ctx)
	if err != nil {
		return nil, fmt.Errorf("list groups: %w", err)
	}
	out := make([]FineGrainedPolicy, 0, len(ps))
	for _, p := range ps {
		out = append(out, resolvePolicy(p, groups))
	}
	return out, nil
}

// fineGrained validates a fine-grained policy and resolves its groups:
// global security groups only (the directory applies a policy to their
// members, not to the members of other groups).
func (s *Service) fineGrained(ctx context.Context, d Connector, in PolicyInput, create bool) (directory.PasswordPolicy, []directory.Group, error) {
	p := in.policy()
	fe := validatePolicy(p)
	if create && !validPolicyName(p.Name) {
		fe["name"] = "invalid"
	}
	if !between(p.Precedence, 1, maxPrecedence) {
		fe["precedence"] = "out_of_range"
	}
	groups, err := d.Groups(ctx)
	if err != nil {
		return p, nil, fmt.Errorf("list groups: %w", err)
	}
	if len(in.Groups) == 0 {
		fe["groups"] = "required"
	}
	for _, id := range in.Groups {
		i := slices.IndexFunc(groups, func(g directory.Group) bool { return strings.EqualFold(g.GUID, id) })
		switch {
		case i < 0:
			fe["groups"] = "not_found"
		case groups[i].Type != directory.GroupSecurity || groups[i].Scope != directory.ScopeGlobal:
			fe["groups"] = "not_global_security"
		case !slices.Contains(p.AppliesTo, groups[i].DN):
			p.AppliesTo = append(p.AppliesTo, groups[i].DN)
		}
	}
	if len(fe) > 0 {
		return p, nil, fe
	}
	return p, groups, nil
}

// CreateFineGrainedPolicy creates a fine-grained policy for groups.
func (s *Service) CreateFineGrainedPolicy(ctx context.Context, in PolicyInput) (FineGrainedPolicy, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return FineGrainedPolicy{}, err
	}
	p, groups, err := s.fineGrained(ctx, d, in, true)
	if err != nil {
		return FineGrainedPolicy{}, err
	}
	created, err := d.CreateFineGrainedPolicy(ctx, p)
	if errors.Is(err, directory.ErrExists) {
		return FineGrainedPolicy{}, FieldErrors{"name": "taken"}
	}
	if err != nil {
		return FineGrainedPolicy{}, fmt.Errorf("create a fine-grained password policy: %w", err)
	}
	out := resolvePolicy(created, groups)
	return out, s.record(ctx, audit.Entry{Action: "password_policy.create", TargetType: targetPasswordPolicy,
		TargetID: out.ID, TargetName: out.Name, After: out})
}

// UpdateFineGrainedPolicy replaces a fine-grained policy's values and
// groups (its name stays). What it applied to besides groups is kept.
func (s *Service) UpdateFineGrainedPolicy(ctx context.Context, id string, in PolicyInput) (FineGrainedPolicy, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return FineGrainedPolicy{}, err
	}
	cur, err := d.FineGrainedPolicy(ctx, id)
	if err != nil {
		return FineGrainedPolicy{}, fmt.Errorf("get the fine-grained password policy: %w", err)
	}
	p, groups, err := s.fineGrained(ctx, d, in, false)
	if err != nil {
		return FineGrainedPolicy{}, err
	}
	before := resolvePolicy(cur, groups)
	for _, dn := range cur.AppliesTo {
		isGroup := slices.ContainsFunc(groups, func(g directory.Group) bool { return strings.EqualFold(g.DN, dn) })
		if !isGroup && !slices.Contains(p.AppliesTo, dn) {
			p.AppliesTo = append(p.AppliesTo, dn)
		}
	}
	p.Name = cur.Name
	updated, err := d.UpdateFineGrainedPolicy(ctx, id, p)
	if err != nil {
		return FineGrainedPolicy{}, fmt.Errorf("change the fine-grained password policy: %w", err)
	}
	after := resolvePolicy(updated, groups)
	return after, s.record(ctx, audit.Entry{Action: "password_policy.update", TargetType: targetPasswordPolicy,
		TargetID: id, TargetName: cur.Name, Before: before, After: after})
}

// DeleteFineGrainedPolicy deletes a fine-grained policy.
func (s *Service) DeleteFineGrainedPolicy(ctx context.Context, id string) error {
	d, err := s.connect(ctx)
	if err != nil {
		return err
	}
	cur, err := d.FineGrainedPolicy(ctx, id)
	if err != nil {
		return fmt.Errorf("get the fine-grained password policy: %w", err)
	}
	groups, err := d.Groups(ctx)
	if err != nil {
		return fmt.Errorf("list groups: %w", err)
	}
	if err := d.DeleteFineGrainedPolicy(ctx, id); err != nil {
		return fmt.Errorf("delete the fine-grained password policy: %w", err)
	}
	return s.record(ctx, audit.Entry{Action: "password_policy.delete", TargetType: targetPasswordPolicy,
		TargetID: id, TargetName: cur.Name, Before: resolvePolicy(cur, groups)})
}
