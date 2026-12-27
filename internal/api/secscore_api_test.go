package api

import (
	"context"
	"testing"
)

func TestSecurityScoreAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	ctx := context.Background()
	if _, err := env.pool.Exec(ctx, `
INSERT INTO devices (id, name, secret_hash, facts, last_seen_at, applied_revision)
VALUES ('d1', 'srv-01', '\x00', '{"platform":"linux","agent_version":"0.21.0"}', now() - interval '45 days', 'r')`); err != nil {
		t.Fatal(err)
	}

	r := admin.must(200, "GET", "/security-score", nil)
	checks := map[string]map[string]any{}
	for _, c := range r["checks"].([]any) {
		m := c.(map[string]any)
		checks[m["id"].(string)] = m
	}
	// No directory yet: its checks do not count.
	if checks["user_mfa"]["status"] != "not_applicable" || checks["admin_count"]["status"] != "not_applicable" {
		t.Fatalf("directory checks = %v %v", checks["user_mfa"], checks["admin_count"])
	}
	// The administrator has a second factor.
	if c := checks["console_admin_mfa"]; c["status"] != "pass" || c["link"] != "/mfa" {
		t.Fatalf("console_admin_mfa = %v", c)
	}
	if c := checks["devices_stale"]; c["status"] != "fail" || len(c["items"].([]any)) != 1 {
		t.Fatalf("devices_stale = %v", c)
	}
	if r["max_points"].(float64) == 0 || len(r["categories"].([]any)) != 5 {
		t.Fatalf("report = %v", r)
	}

	admin.expectErr(404, "not_found", "PUT", "/security-score/checks/nope/resolution", map[string]any{"kind": "accepted", "reason": "x"})
	admin.expectErr(422, "validation_failed", "PUT", "/security-score/checks/backups/resolution", map[string]any{"kind": "maybe", "reason": " "})
	res := admin.must(200, "PUT", "/security-score/checks/backups/resolution",
		map[string]any{"kind": "alternate", "reason": "Sauvegarde des machines virtuelles chaque nuit"})
	if res["kind"] != "alternate" || res["by"] != adminUser {
		t.Fatalf("resolution = %v", res)
	}
	r2 := admin.must(200, "GET", "/security-score", nil)
	if r2["points"].(float64) != r["points"].(float64)+10 {
		t.Fatalf("points %v → %v", r["points"], r2["points"])
	}
	admin.must(204, "DELETE", "/security-score/checks/backups/resolution", nil)
	admin.expectErr(404, "not_found", "DELETE", "/security-score/checks/nope/resolution", nil)

	if _, err := env.server.secscore.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	h := admin.must(200, "GET", "/security-score/history?days=30", nil)["days"].([]any)
	if len(h) != 1 {
		t.Fatalf("history = %v", h)
	}
	admin.expectErr(422, "validation_failed", "GET", "/security-score/history?days=0", nil)

	var n int
	if err := env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action IN ('security_score.resolve', 'security_score.unresolve')`).
		Scan(&n); err != nil || n != 2 {
		t.Fatalf("audit = %d %v", n, err)
	}

	// An administrator with system.read alone sees the score, not the
	// computers.
	if _, err := env.pool.Exec(ctx, `INSERT INTO roles (id, name, description, builtin, permissions)
VALUES ('supervision', 'Supervision', '', false, '{system.read}')`); err != nil {
		t.Fatal(err)
	}
	sup := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "supervision21", "roles": []string{"supervision"}})["initial_password"].(string)
	sup.must(200, "POST", "/auth/login", map[string]string{"username": "supervision21", "password": pass})
	sup.enroll()
	sup.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Supervision-passw0rd"})
	for _, c := range sup.must(200, "GET", "/security-score?refresh=true", nil)["checks"].([]any) {
		m := c.(map[string]any)
		if m["id"] == "devices_stale" && (len(m["items"].([]any)) != 0 || m["items_hidden"] != true || m["affected"] != 1.0) {
			t.Fatalf("hidden = %v", m)
		}
	}
	sup.expectErr(403, "forbidden", "PUT", "/security-score/checks/backups/resolution", map[string]any{"kind": "accepted", "reason": "x"})
}

// TestSecurityScoreDirectory counts the administrators of the test
// directory, nested groups included.
func TestSecurityScoreDirectory(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	check := func(id string) map[string]any {
		t.Helper()
		for _, c := range admin.must(200, "GET", "/security-score?refresh=true", nil)["checks"].([]any) {
			if m := c.(map[string]any); m["id"] == id {
				return m
			}
		}
		t.Fatalf("no check %s", id)
		return nil
	}
	before := check("admin_count")
	if before["status"] == "not_applicable" || before["status"] == "error" || before["details"].(map[string]any)["count"].(float64) < 1 {
		t.Fatalf("admin_count = %v", before)
	}
	if c := check("password_policy"); c["status"] == "error" || c["status"] == "not_applicable" {
		t.Fatalf("password_policy = %v", c)
	}

	var da map[string]any
	for _, g := range admin.must(200, "GET", "/groups", nil)["groups"].([]any) {
		if m := g.(map[string]any); m["name"] == "Domain Admins" {
			da = m
		}
	}
	if da == nil {
		t.Fatal("no Domain Admins")
	}
	grp := admin.must(201, "POST", "/groups", map[string]any{"name": "Test Score Admins"})
	t.Cleanup(func() { admin.do("DELETE", "/groups/"+grp["id"].(string), nil) })
	u := admin.must(201, "POST", "/users", map[string]any{"given_name": "Iris", "family_name": "Score"})["user"].(map[string]any)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+u["id"].(string), nil) })
	// A new person counts in the inactivity check (not inactive yet), even
	// in a directory without any other account.
	if c := check("inactive_users"); c["status"] == "error" || c["status"] == "not_applicable" || c["total"].(float64) < 1 {
		t.Fatalf("inactive_users = %v", c)
	}
	admin.must(200, "POST", "/groups/"+grp["id"].(string)+"/members", map[string]any{"add": []string{u["dn"].(string)}})
	admin.must(200, "POST", "/groups/"+da["id"].(string)+"/members", map[string]any{"add": []string{grp["dn"].(string)}})

	after := check("admin_count")
	if after["details"].(map[string]any)["count"].(float64) != before["details"].(map[string]any)["count"].(float64)+1 {
		t.Fatalf("admin_count %v → %v", before["details"], after["details"])
	}
}
