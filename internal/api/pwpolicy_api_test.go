package api

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestPasswordPolicyAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	ctx := context.Background()
	d := env.samba
	original, err := d.DomainPasswordPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := func() {
		ps, _ := d.FineGrainedPolicies(ctx)
		for _, p := range ps {
			if strings.HasPrefix(p.Name, "Test API") {
				_ = d.DeleteFineGrainedPolicy(ctx, p.ID)
			}
		}
	}
	cleanup()
	t.Cleanup(func() {
		cleanup()
		if err := d.SetDomainPasswordPolicy(ctx, original); err != nil {
			t.Errorf("restore the domain policy: %v", err)
		}
	})
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	got := admin.must(200, "GET", "/password-policy", nil)
	dom := got["domain"].(map[string]any)
	if dom["min_length"] != float64(original.MinLength) || dom["history"] != float64(original.History) || dom["id"] != nil {
		t.Fatalf("domain = %v, want %+v", dom, original)
	}
	if l := got["limits"].(map[string]any); l["min_length"] != float64(7) || l["max_length"] != float64(64) {
		t.Fatalf("limits = %v", l)
	}
	if _, ok := got["fine_grained"].([]any); !ok {
		t.Fatalf("fine_grained = %v", got["fine_grained"])
	}

	// Domain policy: validation, then a change kept by the directory.
	base := map[string]any{
		"min_length": original.MinLength, "complexity": original.Complexity, "history": 5,
		"max_age_days": 0, "min_age_days": 0, "lockout_threshold": 0, "lockout_minutes": 45, "observation_minutes": 20,
	}
	with := func(kv ...any) map[string]any {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	fe := fields(t, admin.do("PUT", "/password-policy", with("min_length", 6, "history", 25, "max_age_days", 30,
		"min_age_days", 30, "observation_minutes", 50)))
	if fe["min_length"] != "out_of_range" || fe["history"] != "out_of_range" || fe["min_age_days"] != "not_below_max_age" ||
		fe["observation_minutes"] != "above_lockout" || len(fe) != 4 {
		t.Fatalf("fields = %v", fe)
	}
	if fe := fields(t, admin.do("PUT", "/password-policy", with("observation_minutes", 0, "lockout_threshold", 1000))); fe["observation_minutes"] != "out_of_range" || fe["lockout_threshold"] != "out_of_range" {
		t.Fatalf("fields = %v", fe)
	}
	p := admin.must(200, "PUT", "/password-policy", base)
	if p["history"] != float64(5) || p["max_age_days"] != float64(0) || p["lockout_minutes"] != float64(45) || p["observation_minutes"] != float64(20) {
		t.Fatalf("domain after = %v", p)
	}
	if cur, _ := d.DomainPasswordPolicy(ctx); cur.History != 5 || cur.LockoutMinutes != 45 {
		t.Fatalf("directory = %+v", cur)
	}

	// Fine-grained policies: global security groups only.
	sec := admin.must(201, "POST", "/groups", map[string]any{"name": "Test API Admins réseau"})
	dist := admin.must(201, "POST", "/groups", map[string]any{"name": "Test API Liste", "type": "distribution"})
	pso := with("name", "Test API Admins", "precedence", 10, "groups", []string{sec["id"].(string)}, "min_length", 16)
	fe = fields(t, admin.do("POST", "/password-policy/fine-grained", with("name", "a/b", "precedence", 0)))
	if fe["name"] != "invalid" || fe["precedence"] != "out_of_range" || fe["groups"] != "required" {
		t.Fatalf("fields = %v", fe)
	}
	if fe := fields(t, admin.do("POST", "/password-policy/fine-grained", with("name", "Test API X", "precedence", 1, "groups", []string{dist["id"].(string)}))); fe["groups"] != "not_global_security" {
		t.Fatalf("fields = %v", fe)
	}
	if fe := fields(t, admin.do("POST", "/password-policy/fine-grained", with("name", "Test API X", "precedence", 1, "groups", []string{"00000000-0000-0000-0000-000000000000"}))); fe["groups"] != "not_found" {
		t.Fatalf("fields = %v", fe)
	}
	c := admin.must(201, "POST", "/password-policy/fine-grained", pso)
	id := c["id"].(string)
	gs := c["groups"].([]any)
	if c["name"] != "Test API Admins" || c["precedence"] != float64(10) || c["min_length"] != float64(16) || len(gs) != 1 ||
		gs[0].(map[string]any)["name"] != "Test API Admins réseau" || id == "" {
		t.Fatalf("created = %v", c)
	}
	if fe := fields(t, admin.do("POST", "/password-policy/fine-grained", pso)); fe["name"] != "taken" {
		t.Fatalf("fields = %v", fe)
	}
	listed := admin.must(200, "GET", "/password-policy", nil)["fine_grained"].([]any)
	found := false
	for _, l := range listed {
		if l.(map[string]any)["id"] == id {
			found = true
		}
	}
	if !found {
		t.Fatalf("fine_grained = %v", listed)
	}
	u := admin.must(200, "PUT", "/password-policy/fine-grained/"+id, with("name", "ignored", "precedence", 5,
		"groups", []string{sec["id"].(string)}, "min_length", 20, "lockout_threshold", 5))
	if u["name"] != "Test API Admins" || u["precedence"] != float64(5) || u["min_length"] != float64(20) || u["lockout_threshold"] != float64(5) {
		t.Fatalf("updated = %v", u)
	}
	admin.expectErr(404, "not_found", "PUT", "/password-policy/fine-grained/00000000-0000-0000-0000-000000000000", pso)

	// A generated temporary password is long enough for the policy of the
	// account's groups.
	r := admin.must(201, "POST", "/users", map[string]any{"given_name": "Emma", "family_name": "Moreau"})
	usr := r["user"].(map[string]any)
	admin.must(200, "POST", "/groups/"+sec["id"].(string)+"/members", map[string]any{"add": []string{usr["dn"].(string)}})
	if pw := admin.must(200, "POST", "/users/"+usr["id"].(string)+"/password", map[string]any{})["password"].(string); len(pw) < 20 {
		t.Fatalf("temporary password %q shorter than the policy", pw)
	}

	// Password that never expires and account expiry (samba-tool user
	// setexpiry), guarded on privileged accounts.
	uid := usr["id"].(string)
	got2 := admin.must(200, "PATCH", "/users/"+uid, map[string]any{"password_never_expires": true, "account_expires": "2031-06-30"})
	want := time.Date(2031, 7, 1, 0, 0, 0, 0, time.Local).UTC().Format(time.RFC3339)
	if got2["password_never_expires"] != true || got2["expires"] != want || got2["password_expires"] != nil {
		t.Fatalf("user = %v, want expires %s", got2, want)
	}
	if u, _ := d.User(ctx, uid); !u.PasswordNeverExpires || u.Expires == nil {
		t.Fatalf("directory user = %+v", u)
	}
	got2 = admin.must(200, "PATCH", "/users/"+uid, map[string]any{"password_never_expires": false, "account_expires": ""})
	if got2["password_never_expires"] != false || got2["expires"] != nil {
		t.Fatalf("user = %v", got2)
	}
	if fe := fields(t, admin.do("PATCH", "/users/"+uid, map[string]any{"account_expires": "30/06/2031"})); fe["account_expires"] != "invalid" {
		t.Fatalf("fields = %v", fe)
	}
	if _, err := env.pool.Exec(ctx, `INSERT INTO roles (id, name, permissions) VALUES ('gestion_comptes', 'Gestion des comptes', '{users.read,users.write}')`); err != nil {
		t.Fatal(err)
	}
	mgr := env.client()
	mp := admin.must(201, "POST", "/admins", map[string]any{"username": "comptes1", "roles": []string{"gestion_comptes"}})["initial_password"].(string)
	mgr.must(200, "POST", "/auth/login", map[string]string{"username": "comptes1", "password": mp})
	mgr.enroll()
	mgr.must(200, "POST", "/me/password", map[string]string{"current_password": mp, "new_password": "Comptes-passw0rd"})
	var adminID string
	for _, x := range admin.must(200, "GET", "/users", nil)["users"].([]any) {
		if x := x.(map[string]any); x["login"] == "Administrator" {
			adminID = x["id"].(string)
		}
	}
	mgr.expectErr(403, "privilege_escalation", "PATCH", "/users/"+adminID, map[string]any{"password_never_expires": true})
	mgr.expectErr(403, "privilege_escalation", "PATCH", "/users/"+adminID, map[string]any{"account_expires": "2031-06-30"})
	mgr.must(200, "PATCH", "/users/"+uid, map[string]any{"password_never_expires": true})

	// Read-only administrators see the policies, but cannot change them.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/password-policy", nil)
	ro.expectErr(403, "forbidden", "PUT", "/password-policy", base)
	ro.expectErr(403, "forbidden", "POST", "/password-policy/fine-grained", pso)
	ro.expectErr(403, "forbidden", "PUT", "/password-policy/fine-grained/"+id, pso)
	ro.expectErr(403, "forbidden", "DELETE", "/password-policy/fine-grained/"+id, nil)

	admin.must(204, "DELETE", "/password-policy/fine-grained/"+id, nil)
	admin.expectErr(404, "not_found", "DELETE", "/password-policy/fine-grained/"+id, nil)

	for action, want := range map[string]int{"password_policy.domain": 1, "password_policy.create": 1, "password_policy.update": 1, "password_policy.delete": 1} {
		var n int
		if err := env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = $1 AND target_type = 'password_policy'`, action).Scan(&n); err != nil || n != want {
			t.Fatalf("%s audit entries = %d, %v", action, n, err)
		}
	}
}
