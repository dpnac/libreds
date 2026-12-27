package secscore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/sso"
	"github.com/dpnac/libreds/internal/testdb"
	"github.com/dpnac/libreds/internal/updates"
)

var now = time.Now()

func ago(d time.Duration) *time.Time { t := now.Add(-d); return &t }

const day = 24 * time.Hour

func byID(r Report) map[string]Check {
	m := map[string]Check{}
	for _, c := range r.Checks {
		m[c.ID] = c
	}
	return m
}

func TestScore(t *testing.T) {
	ctx := audit.WithActor(context.Background(), audit.Actor{Name: "admin"})
	pool := testdb.New(t)
	s := New(pool)
	s.Version = "0.21.0"

	daGroup := directory.Group{DN: "CN=Domain Admins,CN=Users,DC=entreprise,DC=lan", Name: "Domain Admins"}
	itGroup := directory.Group{DN: "CN=IT,OU=Groupes,DC=entreprise,DC=lan", Name: "IT",
		MemberOf: []string{daGroup.DN}}
	users := []directory.User{
		{GUID: "u1", Login: "alice", DisplayName: "Alice Martin", Enabled: true, LastLogon: ago(2 * day), Created: now.Add(-400 * day)},
		{GUID: "u2", Login: "bob", DisplayName: "Bob Durand", Enabled: true, LastLogon: ago(200 * day), Created: now.Add(-400 * day)},
		{GUID: "u3", Login: "carla", Enabled: true, Created: now.Add(-100 * day)}, // never signed in
		{GUID: "u4", Login: "dan", Enabled: true, Created: now.Add(-10 * day)},    // new
		{GUID: "u5", Login: "old", Enabled: false, Created: now.Add(-900 * day)},  // disabled
		{GUID: "s1", Login: "svc-backup", Enabled: true, ServiceAccount: true, Created: now.Add(-900 * day)},
		{GUID: "a1", Login: "Administrator", Enabled: true, Builtin: true, MemberOf: []string{daGroup.DN}},
		// Nested: IT is a member of Domain Admins.
		{GUID: "a2", Login: "eve.admin", Enabled: true, MemberOf: []string{itGroup.DN}, LastLogon: ago(120 * day),
			Created: now.Add(-400 * day)},
	}
	s.Users = func(context.Context) ([]directory.User, error) { return users, nil }
	s.Groups = func(context.Context) ([]directory.Group, error) { return []directory.Group{daGroup, itGroup}, nil }
	s.SSO = func(context.Context) (sso.Settings, error) { return sso.Settings{Enabled: true}, nil }
	s.MFA = func(_ context.Context, us []directory.User) ([]sso.UserMFA, error) {
		var out []sso.UserMFA
		for _, u := range us {
			out = append(out, sso.UserMFA{ID: u.GUID, TOTP: u.Login == "alice" || u.Login == "eve.admin"})
		}
		return out, nil
	}
	s.PasswordPolicy = func(context.Context) (directory.PasswordPolicy, error) {
		return directory.PasswordPolicy{MinLength: 8, Complexity: true, LockoutThreshold: 0}, nil
	}
	s.ConsoleAccounts = func(context.Context) ([]auth.AccountMFA, error) {
		return []auth.AccountMFA{{ID: "c1", Username: "admin", TOTP: true}, {ID: "c2", Username: "helpdesk"},
			{ID: "c3", Username: "gone", Disabled: true}}, nil
	}
	s.Controllers = func(context.Context) ([]dc.Controller, error) {
		return []dc.Controller{{ID: "d1", Hostname: "dc1", Status: dc.StatusActive,
			Facts: dcproto.Facts{Companion: "0.20.0", Console: "0.21.0"}}}, nil
	}
	s.Updates = func() updates.Status { return updates.Status{Current: "0.21.0", Latest: "0.21.0"} }

	for _, q := range []string{
		`INSERT INTO devices (id, name, secret_hash, facts, last_seen_at, applied_revision) VALUES
		 ('w1', 'pc-01', '\x00', '{"platform":"windows","agent_version":"0.21.0"}', now(), 'r'),
		 ('l1', 'srv-01', '\x00', '{"platform":"linux","agent_version":"0.19.0","ssh_password":"allowed"}', now(), 'r'),
		 ('l2', 'srv-02', '\x00', '{"platform":"linux","agent_version":"0.21.0","ssh_password":"refused"}', now() - interval '60 days', 'r')`,
		`UPDATE device_settings SET laps_linux = true`,
		`INSERT INTO device_laps (device_id, set_at) VALUES ('l1', now())`,
		`UPDATE backup_settings SET enabled = true`,
		`UPDATE gelf_settings SET enabled = true`,
		`UPDATE smtp_settings SET status = 'ok'`,
		`UPDATE audit_chain SET verified_at = now(), verify_result = '{"ok": true}'`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	r, err := s.Report(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	c := byID(r)
	if len(c) != len(definitions) {
		t.Fatalf("checks = %d", len(c))
	}

	// People: alice, bob, carla, dan (not the service account, the built-in
	// account nor the disabled one) + eve.admin.
	if m := c["user_mfa"]; m.Status != StatusPartial || m.Affected != 3 || m.Total != 5 || m.Points != 4 {
		t.Errorf("user_mfa = %+v", m)
	}
	if m := c["sso_require_mfa"]; m.Status != StatusFail {
		t.Errorf("sso_require_mfa = %+v", m)
	}
	// Length 8: 2, complexity 2, no lockout 0 → 4/8 of 8.
	if m := c["password_policy"]; m.Status != StatusPartial || m.Points != 4 {
		t.Errorf("password_policy = %+v", m)
	}
	// alice, bob, carla, dan (eve.admin is privileged): bob and carla.
	if m := c["inactive_users"]; m.Affected != 2 || m.Total != 4 || m.Items[0].Detail != "bob" {
		t.Errorf("inactive_users = %+v", m)
	}
	if m := c["console_admin_mfa"]; m.Affected != 1 || m.Total != 2 || m.Items[0].Name != "helpdesk" || m.ItemsPermission() != "admins.read" {
		t.Errorf("console_admin_mfa = %+v", m)
	}
	if m := c["admin_count"]; m.Status != StatusPass || m.Details["count"] != 2 {
		t.Errorf("admin_count = %+v", m)
	}
	if m := c["inactive_admins"]; m.Affected != 1 || m.Total != 1 || m.Items[0].Detail != "eve.admin" {
		t.Errorf("inactive_admins = %+v", m)
	}
	// pc-01: LAPS off for Windows; srv-02: never set.
	if m := c["devices_laps"]; m.Affected != 2 || m.Total != 3 || m.Items[0].Detail != "laps_off" || m.Items[1].Detail != "laps_pending" {
		t.Errorf("devices_laps = %+v", m)
	}
	if m := c["devices_stale"]; m.Affected != 1 || m.Items[0].Name != "srv-02" {
		t.Errorf("devices_stale = %+v", m)
	}
	if m := c["devices_outdated"]; m.Affected != 1 || m.Total != 2 || m.Items[0].Name != "srv-01" {
		t.Errorf("devices_outdated = %+v", m)
	}
	// srv-02 is stale: only srv-01 counts.
	if m := c["ssh_password"]; m.Status != StatusFail || m.Total != 1 {
		t.Errorf("ssh_password = %+v", m)
	}
	if m := c["replica"]; m.Status != StatusFail {
		t.Errorf("replica = %+v", m)
	}
	if m := c["controllers_outdated"]; m.Affected != 1 || m.Items[0].Detail != "0.20.0" {
		t.Errorf("controllers_outdated = %+v", m)
	}
	if m := c["console_update"]; m.Status != StatusPass {
		t.Errorf("console_update = %+v", m)
	}
	if m := c["radius_blast"]; m.Status != StatusNotApplicable {
		t.Errorf("radius_blast = %+v", m)
	}
	// Enabled but no backup yet.
	if m := c["backups"]; m.Status != StatusFail {
		t.Errorf("backups = %+v", m)
	}
	for _, id := range []string{"log_export", "audit_chain", "smtp"} {
		if c[id].Status != StatusPass {
			t.Errorf("%s = %+v", id, c[id])
		}
	}
	if r.MaxPoints == 0 || r.Score != int(100*r.Points/float64(r.MaxPoints)+0.5) {
		t.Errorf("score %d = %v / %d", r.Score, r.Points, r.MaxPoints)
	}
	sum := 0
	for _, cat := range r.Categories {
		sum += cat.MaxPoints
	}
	if sum != r.MaxPoints || len(r.Categories) != len(Categories) {
		t.Errorf("categories = %+v", r.Categories)
	}

	// Resolutions.
	if _, err := s.Resolve(ctx, "nope", ResolutionAccepted, "x"); !errors.Is(err, ErrUnknownCheck) {
		t.Fatalf("unknown: %v", err)
	}
	if _, err := s.Resolve(ctx, "replica", "maybe", "x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("kind: %v", err)
	}
	if _, err := s.Resolve(ctx, "replica", ResolutionAccepted, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reason: %v", err)
	}
	if _, err := s.Resolve(ctx, "replica", ResolutionAccepted, "Site unique, restauration testée"); err != nil {
		t.Fatal(err)
	}
	r2, _ := s.Report(ctx, false)
	if m := byID(r2)["replica"]; m.Resolution == nil || m.Resolution.By != "admin" || m.Points != 0 || r2.Points != r.Points {
		t.Errorf("accepted = %+v (%v, %v)", m, r2.Points, r.Points)
	}
	if _, err := s.Resolve(ctx, "replica", ResolutionAlternate, "Second contrôleur hors LibreDS"); err != nil {
		t.Fatal(err)
	}
	r3, _ := s.Report(ctx, false)
	if m := byID(r3)["replica"]; m.Points != 8 || r3.Points != r.Points+8 {
		t.Errorf("alternate = %+v (%v)", m, r3.Points)
	}
	if err := s.Unresolve(ctx, "replica"); err != nil {
		t.Fatal(err)
	}
	if err := s.Unresolve(ctx, "replica"); err != nil {
		t.Fatal(err)
	}
	r4, _ := s.Report(ctx, false)
	if byID(r4)["replica"].Resolution != nil {
		t.Error("still resolved")
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action LIKE 'security_score.%'`).Scan(&n); err != nil || n != 3 {
		t.Errorf("audit = %d %v", n, err)
	}

	// History.
	if _, err := s.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO security_score_history (day, score, points, max_points) VALUES
		(current_date - 10, 40, 40, 100), (current_date - 500, 10, 10, 100)`); err != nil {
		t.Fatal(err)
	}
	h, err := s.History(ctx, 30)
	if err != nil || len(h) != 2 || h[0].Score != 40 || h[1].Score != r4.Score || h[1].Checks["user_mfa"] != 4 {
		t.Fatalf("history = %+v %v", h, err)
	}
	if _, err := s.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM security_score_history`).Scan(&n); err != nil || n != 2 {
		t.Errorf("kept = %d %v", n, err)
	}
}

func TestNotReady(t *testing.T) {
	ctx := context.Background()
	s := New(testdb.New(t))
	s.Users = func(context.Context) ([]directory.User, error) { return nil, dc.ErrNotReady }
	s.SSO = func(context.Context) (sso.Settings, error) { return sso.Settings{}, nil }
	s.PasswordPolicy = func(context.Context) (directory.PasswordPolicy, error) {
		return directory.PasswordPolicy{}, errors.New("ldap down")
	}
	r, err := s.Report(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	c := byID(r)
	for _, id := range []string{"user_mfa", "inactive_users", "admin_count", "replica", "devices_laps", "console_update"} {
		if c[id].Status != StatusNotApplicable {
			t.Errorf("%s = %+v", id, c[id])
		}
	}
	if c["password_policy"].Status != StatusError || c["password_policy"].Error != "ldap down" {
		t.Errorf("password_policy = %+v", c["password_policy"])
	}
	if r.MaxPoints == 0 {
		t.Error("nothing counted")
	}
}

func TestPrivileged(t *testing.T) {
	groups := []directory.Group{
		{DN: "CN=A,DC=x", Name: "A", MemberOf: []string{"CN=B,DC=x"}},
		{DN: "CN=B,DC=x", Name: "B", MemberOf: []string{"CN=A,DC=x"}}, // loop
	}
	for _, tc := range []struct {
		u    directory.User
		want bool
	}{
		{directory.User{MemberOf: []string{"CN=A,DC=x"}}, false},
		{directory.User{MemberOf: []string{"CN=Backup Operators,CN=Builtin,DC=x"}}, true},
		{directory.User{Description: "Administrateur LibreDS (compte lié)"}, true},
	} {
		if got := privileged(tc.u, groups); got != tc.want {
			t.Errorf("privileged(%+v) = %v", tc.u, got)
		}
	}
}
