package secscore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/dirsvc"
	"github.com/dpnac/libreds/internal/rbac"
	"github.com/dpnac/libreds/internal/sso"
	"github.com/dpnac/libreds/internal/updates"
)

// Thresholds.
const (
	// inactiveAfter: an account not used for longer is inactive
	// (lastLogonTimestamp is replicated within 14 days).
	inactiveAfter = 90 * 24 * time.Hour
	// maxAdmins: more privileged accounts than this is a risk.
	maxAdmins = 5
	// deviceStaleAfter: a computer not seen for longer is stale.
	deviceStaleAfter = 30 * 24 * time.Hour
	// backupWithin: the last successful backup must be this recent.
	backupWithin = 7 * 24 * time.Hour
	// restoreTestWithin: a restore test this recent.
	restoreTestWithin = 180 * 24 * time.Hour
	// verifiedWithin: the audit chain verified this recently.
	verifiedWithin = 48 * time.Hour
	// minPasswordLength recommended (ANSSI).
	minPasswordLength = 12
)

// definition describes a check; run fills its result.
type definition struct {
	id        string
	category  string
	impact    int
	link      string
	itemsPerm rbac.Permission
	run       func(s *Service, ctx context.Context, in *inputs, c *Check)
}

// definitions, in the order of the console within each category.
var definitions = []definition{
	{"user_mfa", CategoryIdentities, 10, "/mfa", rbac.UsersRead, (*Service).userMFA},
	{"sso_require_mfa", CategoryIdentities, 8, "/sso", "", (*Service).ssoRequireMFA},
	{"password_policy", CategoryIdentities, 8, "/password-policy", "", (*Service).passwordPolicy},
	{"inactive_users", CategoryIdentities, 6, "/users", rbac.UsersRead, (*Service).inactiveUsers},

	{"console_admin_mfa", CategoryAdmins, 10, "/mfa", rbac.AdminsRead, (*Service).consoleAdminMFA},
	{"admin_count", CategoryAdmins, 6, "/groups", rbac.UsersRead, (*Service).adminCount},
	{"inactive_admins", CategoryAdmins, 4, "/users", rbac.UsersRead, (*Service).inactiveAdmins},

	{"devices_laps", CategoryDevices, 8, "/laps", rbac.DevicesRead, (*Service).devicesLAPS},
	{"devices_stale", CategoryDevices, 4, "/devices", rbac.DevicesRead, (*Service).devicesStale},
	{"devices_outdated", CategoryDevices, 4, "/devices", rbac.DevicesRead, (*Service).devicesOutdated},
	{"ssh_password", CategoryDevices, 4, "/ssh", rbac.DevicesRead, (*Service).sshPassword},

	{"replica", CategoryInfrastructure, 8, "/controllers", "", (*Service).replica},
	{"console_update", CategoryInfrastructure, 6, "/updates", "", (*Service).consoleUpdate},
	{"controllers_outdated", CategoryInfrastructure, 4, "/updates", rbac.SystemRead, (*Service).controllersOutdated},
	{"controllers_laps", CategoryInfrastructure, 4, "/laps", "", (*Service).controllersLAPS},
	{"radius_blast", CategoryInfrastructure, 4, "/radius", rbac.DevicesRead, (*Service).radiusBlast},

	{"backups", CategoryOperations, 10, "/backups", "", (*Service).backups},
	{"restore_test", CategoryOperations, 4, "/backups", "", (*Service).restoreTest},
	{"log_export", CategoryOperations, 6, "/monitoring", "", (*Service).logExport},
	{"audit_chain", CategoryOperations, 6, "/compliance", "", (*Service).auditChain},
	{"smtp", CategoryOperations, 2, "/smtp", "", (*Service).smtp},
}

// inputs are read once per computation.
type inputs struct {
	users     []directory.User
	usersErr  error
	groups    []directory.Group
	groupsErr error
	sso       *sso.Settings
	ssoErr    error
	ctrls     []dc.Controller
	ctrlsErr  error
}

func (s *Service) load(ctx context.Context) *inputs {
	in := &inputs{}
	if s.Users != nil {
		in.users, in.usersErr = s.Users(ctx)
	}
	if s.Groups != nil && in.usersErr == nil {
		in.groups, in.groupsErr = s.Groups(ctx)
	}
	if s.SSO != nil {
		st, err := s.SSO(ctx)
		in.sso, in.ssoErr = &st, err
	}
	if s.Controllers != nil {
		in.ctrls, in.ctrlsErr = s.Controllers(ctx)
	}
	return in
}

// compute runs every check.
func (s *Service) compute(ctx context.Context) []Check {
	in := s.load(ctx)
	out := make([]Check, 0, len(definitions))
	for _, d := range definitions {
		c := Check{ID: d.id, Category: d.category, Impact: d.impact, Link: d.link, Items: []Item{},
			itemsPermission: string(d.itemsPerm)}
		d.run(s, ctx, in, &c)
		c.Points = round1(c.Points)
		if len(c.Items) > maxItems {
			c.Items = c.Items[:maxItems]
		}
		out = append(out, c)
	}
	return out
}

// ---------------------------------------------------------------- helpers

// fail marks c not computable: not applicable when the directory is not
// installed yet, an error otherwise.
func fail(c *Check, err error) {
	if errors.Is(err, dc.ErrNotReady) {
		c.Status = StatusNotApplicable
		return
	}
	c.Status, c.Error = StatusError, err.Error()
}

// ratio scores c by the share of the total that is not at fault.
func ratio(c *Check, affected, total int) {
	c.Affected, c.Total = affected, total
	switch {
	case total == 0:
		c.Status = StatusNotApplicable
	case affected == 0:
		c.Status, c.Points = StatusPass, float64(c.Impact)
	case affected == total:
		c.Status = StatusFail
	default:
		c.Status = StatusPartial
		c.Points = float64(c.Impact) * float64(total-affected) / float64(total)
	}
}

// binary scores c all or nothing.
func binary(c *Check, ok bool) {
	if ok {
		c.Status, c.Points = StatusPass, float64(c.Impact)
		return
	}
	c.Status = StatusFail
}

// person: an enabled account of a person (not built in, not a service
// account, not a shared mailbox).
func person(u directory.User) bool {
	return u.Enabled && !u.Builtin && !u.ServiceAccount && !u.SharedMailbox
}

func (s *Service) inactive(u directory.User) bool {
	limit := s.now().Add(-inactiveAfter)
	if u.LastLogon != nil {
		return u.LastLogon.Before(limit)
	}
	return !u.Created.IsZero() && u.Created.Before(limit)
}

func userItem(u directory.User) Item {
	name := u.DisplayName
	if name == "" {
		name = u.Login
	}
	return Item{ID: u.GUID, Name: name, Detail: u.Login, At: u.LastLogon}
}

func sortItems(items []Item) {
	slices.SortFunc(items, func(a, b Item) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
}

// privileged reports whether u administers the domain: a console
// administrator's linked account, or a member of an administration group
// (nested groups included).
func privileged(u directory.User, groups []directory.Group) bool {
	if u.Description == dirsvc.LinkedAdminDescription {
		return true
	}
	byDN := make(map[string]directory.Group, len(groups))
	for _, g := range groups {
		byDN[strings.ToLower(g.DN)] = g
	}
	seen := map[string]bool{}
	for queue := slices.Clone(u.MemberOf); len(queue) > 0; {
		dn := strings.ToLower(queue[0])
		queue = queue[1:]
		if seen[dn] {
			continue
		}
		seen[dn] = true
		g, ok := byDN[dn]
		name := ""
		if ok {
			name = g.Name
			queue = append(queue, g.MemberOf...)
		} else if first, _, _ := strings.Cut(dn, ","); strings.HasPrefix(first, "cn=") {
			name = strings.TrimPrefix(first, "cn=")
		}
		if slices.Contains(directory.PrivilegedGroups, strings.ToLower(name)) {
			return true
		}
	}
	return false
}

// directoryUsers returns the accounts, or marks c and returns false.
func (in *inputs) directoryUsers(c *Check) bool {
	switch {
	case in.users == nil && in.usersErr == nil:
		c.Status = StatusNotApplicable
		return false
	case in.usersErr != nil:
		fail(c, in.usersErr)
		return false
	}
	return true
}

func (in *inputs) admins(c *Check) ([]directory.User, bool) {
	if !in.directoryUsers(c) {
		return nil, false
	}
	if in.groupsErr != nil {
		fail(c, in.groupsErr)
		return nil, false
	}
	var out []directory.User
	for _, u := range in.users {
		if u.Enabled && !u.SharedMailbox && privileged(u, in.groups) {
			out = append(out, u)
		}
	}
	return out, true
}

// ssoOn returns the single sign-on settings when it is enabled, or marks
// c not applicable.
func (in *inputs) ssoOn(c *Check) (*sso.Settings, bool) {
	switch {
	case in.sso == nil:
		c.Status = StatusNotApplicable
		return nil, false
	case in.ssoErr != nil:
		fail(c, in.ssoErr)
		return nil, false
	case !in.sso.Enabled:
		c.Status = StatusNotApplicable
		c.Details = map[string]any{"sso_enabled": false}
		return nil, false
	}
	return in.sso, true
}

func (in *inputs) activeControllers(c *Check) ([]dc.Controller, bool) {
	switch {
	case in.ctrls == nil && in.ctrlsErr == nil:
		c.Status = StatusNotApplicable
		return nil, false
	case in.ctrlsErr != nil:
		fail(c, in.ctrlsErr)
		return nil, false
	}
	var out []dc.Controller
	for _, ctl := range in.ctrls {
		if ctl.Status == dc.StatusActive {
			out = append(out, ctl)
		}
	}
	return out, true
}

// ---------------------------------------------------------------- identities

func (s *Service) userMFA(ctx context.Context, in *inputs, c *Check) {
	if _, ok := in.ssoOn(c); !ok || !in.directoryUsers(c) {
		return
	}
	if s.MFA == nil {
		c.Status = StatusNotApplicable
		return
	}
	var people []directory.User
	for _, u := range in.users {
		if person(u) {
			people = append(people, u)
		}
	}
	list, err := s.MFA(ctx, people)
	if err != nil {
		fail(c, err)
		return
	}
	strong := map[string]bool{}
	for _, m := range list {
		strong[strings.ToLower(m.ID)] = m.Strong()
	}
	for _, u := range people {
		if !strong[strings.ToLower(u.GUID)] {
			c.Items = append(c.Items, userItem(u))
		}
	}
	sortItems(c.Items)
	ratio(c, len(c.Items), len(people))
}

func (s *Service) ssoRequireMFA(ctx context.Context, in *inputs, c *Check) {
	st, ok := in.ssoOn(c)
	if !ok {
		return
	}
	var rule bool
	if err := s.pool.QueryRow(ctx, `
SELECT EXISTS (SELECT 1 FROM ca_rules WHERE state = 'on' AND action IN ('mfa', 'smartcard') AND condition = 'always'
  AND cardinality(include_groups) = 0 AND cardinality(apps) = 0)`).Scan(&rule); err != nil {
		fail(c, fmt.Errorf("conditional access: %w", err))
		return
	}
	c.Details = map[string]any{"require_mfa": st.RequireMFA, "conditional_access": rule}
	binary(c, st.RequireMFA || rule)
}

func (s *Service) passwordPolicy(ctx context.Context, _ *inputs, c *Check) {
	if s.PasswordPolicy == nil {
		c.Status = StatusNotApplicable
		return
	}
	p, err := s.PasswordPolicy(ctx)
	if err != nil {
		fail(c, err)
		return
	}
	c.Details = map[string]any{"min_length": p.MinLength, "complexity": p.Complexity, "lockout_threshold": p.LockoutThreshold,
		"recommended_length": minPasswordLength}
	// Length 4 points (half from 8), complexity 2, lockout 2 (half above 10).
	var pts float64
	switch {
	case p.MinLength >= minPasswordLength:
		pts += 4
	case p.MinLength >= 8:
		pts += 2
	}
	if p.Complexity {
		pts += 2
	}
	switch {
	case p.LockoutThreshold >= 1 && p.LockoutThreshold <= 10:
		pts += 2
	case p.LockoutThreshold > 10:
		pts++
	}
	c.Points = float64(c.Impact) * pts / 8
	switch pts {
	case 8:
		c.Status = StatusPass
	case 0:
		c.Status = StatusFail
	default:
		c.Status = StatusPartial
	}
}

func (s *Service) inactiveUsers(_ context.Context, in *inputs, c *Check) {
	if !in.directoryUsers(c) {
		return
	}
	total := 0
	for _, u := range in.users {
		if !person(u) || (in.groupsErr == nil && privileged(u, in.groups)) {
			continue
		}
		total++
		if s.inactive(u) {
			c.Items = append(c.Items, userItem(u))
		}
	}
	sortItems(c.Items)
	ratio(c, len(c.Items), total)
}

// ---------------------------------------------------------------- administrators

func (s *Service) consoleAdminMFA(ctx context.Context, _ *inputs, c *Check) {
	if s.ConsoleAccounts == nil {
		c.Status = StatusNotApplicable
		return
	}
	list, err := s.ConsoleAccounts(ctx)
	if err != nil {
		fail(c, err)
		return
	}
	total := 0
	for _, a := range list {
		if a.Disabled {
			continue
		}
		total++
		if !a.TOTP {
			name := a.DisplayName
			if name == "" {
				name = a.Username
			}
			c.Items = append(c.Items, Item{ID: a.ID, Name: name, Detail: a.Username, At: a.LastLoginAt})
		}
	}
	sortItems(c.Items)
	ratio(c, len(c.Items), total)
}

func (s *Service) adminCount(_ context.Context, in *inputs, c *Check) {
	admins, ok := in.admins(c)
	if !ok {
		return
	}
	c.Details = map[string]any{"count": len(admins), "max": maxAdmins}
	c.Total = len(admins)
	if len(admins) <= maxAdmins {
		binary(c, true)
		return
	}
	for _, u := range admins {
		c.Items = append(c.Items, userItem(u))
	}
	sortItems(c.Items)
	c.Affected = len(admins)
	binary(c, false)
}

func (s *Service) inactiveAdmins(_ context.Context, in *inputs, c *Check) {
	admins, ok := in.admins(c)
	if !ok {
		return
	}
	total := 0
	for _, u := range admins {
		// The built-in Administrator is best left unused.
		if u.Builtin {
			continue
		}
		total++
		if s.inactive(u) {
			c.Items = append(c.Items, userItem(u))
		}
	}
	sortItems(c.Items)
	ratio(c, len(c.Items), total)
}

// ---------------------------------------------------------------- computers

func (s *Service) devicesLAPS(ctx context.Context, _ *inputs, c *Check) {
	rows, err := s.pool.Query(ctx, `
SELECT d.id, d.name, COALESCE(d.facts->>'platform', ''), d.last_seen_at, l.set_at IS NOT NULL, st.laps_windows, st.laps_linux
FROM devices d LEFT JOIN device_laps l ON l.device_id = d.id CROSS JOIN device_settings st
WHERE d.applied_revision <> ''`)
	if err != nil {
		fail(c, fmt.Errorf("devices: %w", err))
		return
	}
	defer rows.Close()
	total := 0
	for rows.Next() {
		var it Item
		var platform string
		var set, win, linux bool
		if err := rows.Scan(&it.ID, &it.Name, &platform, &it.At, &set, &win, &linux); err != nil {
			fail(c, fmt.Errorf("devices: %w", err))
			return
		}
		total++
		enabled := linux
		if platform == "windows" {
			enabled = win
		}
		switch {
		case !enabled:
			it.Detail = "laps_off"
		case !set:
			it.Detail = "laps_pending"
		default:
			continue
		}
		c.Items = append(c.Items, it)
	}
	if err := rows.Err(); err != nil {
		fail(c, fmt.Errorf("devices: %w", err))
		return
	}
	sortItems(c.Items)
	ratio(c, len(c.Items), total)
}

func (s *Service) devicesStale(ctx context.Context, _ *inputs, c *Check) {
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&total); err != nil {
		fail(c, fmt.Errorf("devices: %w", err))
		return
	}
	rows, err := s.pool.Query(ctx, `
SELECT id, name, last_seen_at FROM devices WHERE last_seen_at IS NULL OR last_seen_at < $1`, s.now().Add(-deviceStaleAfter))
	if err != nil {
		fail(c, fmt.Errorf("devices: %w", err))
		return
	}
	defer rows.Close()
	for rows.Next() {
		var it Item
		if err := rows.Scan(&it.ID, &it.Name, &it.At); err != nil {
			fail(c, fmt.Errorf("devices: %w", err))
			return
		}
		c.Items = append(c.Items, it)
	}
	if err := rows.Err(); err != nil {
		fail(c, fmt.Errorf("devices: %w", err))
		return
	}
	sortItems(c.Items)
	ratio(c, len(c.Items), total)
}

func (s *Service) devicesOutdated(ctx context.Context, _ *inputs, c *Check) {
	rows, err := s.pool.Query(ctx, `
SELECT id, name, COALESCE(facts->>'agent_version', ''), last_seen_at FROM devices WHERE last_seen_at >= $1`,
		s.now().Add(-deviceStaleAfter))
	if err != nil {
		fail(c, fmt.Errorf("devices: %w", err))
		return
	}
	defer rows.Close()
	total := 0
	for rows.Next() {
		var it Item
		if err := rows.Scan(&it.ID, &it.Name, &it.Detail, &it.At); err != nil {
			fail(c, fmt.Errorf("devices: %w", err))
			return
		}
		total++
		if updates.Compare(s.Version, it.Detail) == "outdated" {
			c.Items = append(c.Items, it)
		}
	}
	if err := rows.Err(); err != nil {
		fail(c, fmt.Errorf("devices: %w", err))
		return
	}
	c.Details = map[string]any{"console": s.Version}
	sortItems(c.Items)
	ratio(c, len(c.Items), total)
}

func (s *Service) sshPassword(ctx context.Context, _ *inputs, c *Check) {
	rows, err := s.pool.Query(ctx, `
SELECT id, name, facts->>'ssh_password' = 'allowed', last_seen_at FROM devices
WHERE COALESCE(facts->>'ssh_password', '') <> '' AND last_seen_at >= $1`, s.now().Add(-deviceStaleAfter))
	if err != nil {
		fail(c, fmt.Errorf("devices: %w", err))
		return
	}
	defer rows.Close()
	total := 0
	for rows.Next() {
		var it Item
		var allowed bool
		if err := rows.Scan(&it.ID, &it.Name, &allowed, &it.At); err != nil {
			fail(c, fmt.Errorf("devices: %w", err))
			return
		}
		total++
		if allowed {
			c.Items = append(c.Items, it)
		}
	}
	if err := rows.Err(); err != nil {
		fail(c, fmt.Errorf("devices: %w", err))
		return
	}
	sortItems(c.Items)
	ratio(c, len(c.Items), total)
}

// ---------------------------------------------------------------- infrastructure

func (s *Service) replica(_ context.Context, in *inputs, c *Check) {
	active, ok := in.activeControllers(c)
	if !ok {
		return
	}
	if len(active) == 0 {
		c.Status = StatusNotApplicable
		return
	}
	c.Details = map[string]any{"controllers": len(active)}
	binary(c, len(active) >= 2)
}

func (s *Service) consoleUpdate(_ context.Context, _ *inputs, c *Check) {
	if s.Updates == nil {
		c.Status = StatusNotApplicable
		return
	}
	st := s.Updates()
	if st.Disabled || st.Latest == "" {
		c.Status = StatusNotApplicable
		return
	}
	c.Details = map[string]any{"current": st.Current, "latest": st.Latest}
	binary(c, !st.Available)
}

func (s *Service) controllersOutdated(_ context.Context, in *inputs, c *Check) {
	active, ok := in.activeControllers(c)
	if !ok {
		return
	}
	for _, ctl := range active {
		for _, v := range []string{ctl.Facts.Companion, ctl.Facts.Console} {
			if updates.Compare(s.Version, v) == "outdated" {
				c.Items = append(c.Items, Item{ID: ctl.ID, Name: ctl.Hostname, Detail: v, At: ctl.LastSeenAt})
				break
			}
		}
	}
	c.Details = map[string]any{"console": s.Version}
	sortItems(c.Items)
	ratio(c, len(c.Items), len(active))
}

func (s *Service) controllersLAPS(ctx context.Context, in *inputs, c *Check) {
	active, ok := in.activeControllers(c)
	if !ok {
		return
	}
	if len(active) == 0 {
		c.Status = StatusNotApplicable
		return
	}
	var on bool
	if err := s.pool.QueryRow(ctx, `SELECT laps_controllers FROM device_settings`).Scan(&on); err != nil {
		fail(c, fmt.Errorf("device settings: %w", err))
		return
	}
	binary(c, on)
}

func (s *Service) radiusBlast(ctx context.Context, _ *inputs, c *Check) {
	var enabled bool
	if err := s.pool.QueryRow(ctx, `SELECT enabled FROM radius_settings`).Scan(&enabled); err != nil {
		fail(c, fmt.Errorf("radius: %w", err))
		return
	}
	if !enabled {
		c.Status = StatusNotApplicable
		return
	}
	rows, err := s.pool.Query(ctx, `SELECT id::text, name, address, require_message_authenticator FROM radius_clients WHERE enabled`)
	if err != nil {
		fail(c, fmt.Errorf("radius: %w", err))
		return
	}
	defer rows.Close()
	total := 0
	for rows.Next() {
		var it Item
		var required bool
		if err := rows.Scan(&it.ID, &it.Name, &it.Detail, &required); err != nil {
			fail(c, fmt.Errorf("radius: %w", err))
			return
		}
		total++
		if !required {
			c.Items = append(c.Items, it)
		}
	}
	if err := rows.Err(); err != nil {
		fail(c, fmt.Errorf("radius: %w", err))
		return
	}
	sortItems(c.Items)
	ratio(c, len(c.Items), total)
}

// ---------------------------------------------------------------- operations

func (s *Service) backups(ctx context.Context, _ *inputs, c *Check) {
	var enabled bool
	var lastOK *time.Time
	if err := s.pool.QueryRow(ctx, `
SELECT (SELECT enabled FROM backup_settings), (SELECT max(finished_at) FROM backup_runs WHERE status = 'ok')`).
		Scan(&enabled, &lastOK); err != nil {
		fail(c, fmt.Errorf("backups: %w", err))
		return
	}
	c.Details = map[string]any{"enabled": enabled, "last_ok": utc(lastOK)}
	binary(c, enabled && lastOK != nil && s.now().Sub(*lastOK) <= backupWithin)
}

func (s *Service) restoreTest(ctx context.Context, _ *inputs, c *Check) {
	var last *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT max(restore_tested_at) FROM backup_runs`).Scan(&last); err != nil {
		fail(c, fmt.Errorf("backups: %w", err))
		return
	}
	c.Details = map[string]any{"last_test": utc(last)}
	binary(c, last != nil && s.now().Sub(*last) <= restoreTestWithin)
}

func (s *Service) logExport(ctx context.Context, _ *inputs, c *Check) {
	var enabled bool
	var streams []string
	if err := s.pool.QueryRow(ctx, `SELECT enabled, streams FROM gelf_settings`).Scan(&enabled, &streams); err != nil {
		fail(c, fmt.Errorf("gelf: %w", err))
		return
	}
	c.Details = map[string]any{"enabled": enabled, "audit": slices.Contains(streams, "audit")}
	binary(c, enabled && slices.Contains(streams, "audit"))
}

func (s *Service) auditChain(ctx context.Context, _ *inputs, c *Check) {
	var at *time.Time
	var ok *bool
	if err := s.pool.QueryRow(ctx, `SELECT verified_at, (verify_result->>'ok')::boolean FROM audit_chain`).Scan(&at, &ok); err != nil {
		fail(c, fmt.Errorf("audit chain: %w", err))
		return
	}
	c.Details = map[string]any{"verified_at": utc(at), "ok": ok}
	binary(c, at != nil && ok != nil && *ok && s.now().Sub(*at) <= verifiedWithin)
}

func (s *Service) smtp(ctx context.Context, _ *inputs, c *Check) {
	var status string
	if err := s.pool.QueryRow(ctx, `SELECT status FROM smtp_settings`).Scan(&status); err != nil {
		fail(c, fmt.Errorf("smtp: %w", err))
		return
	}
	c.Details = map[string]any{"status": status}
	binary(c, status == "ok")
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}
