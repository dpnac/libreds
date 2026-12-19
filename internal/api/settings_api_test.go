package api

import (
	"context"
	"testing"
)

func TestSettingsAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	got := admin.must(200, "GET", "/settings", nil)
	o := got["organization"].(map[string]any)
	if o["ad_domain"] == "" || o["realm"] == "" || o["login_format"] != "p.nom" || got["session_ttl_minutes"] != float64(480) ||
		got["idle_timeout_minutes"] != float64(30) || len(got["login_formats"].([]any)) == 0 {
		t.Fatalf("settings = %v", got)
	}
	fe := fields(t, admin.do("PUT", "/settings", map[string]any{"name": " ", "login_format": "x"}))
	if fe["name"] != "invalid" || fe["login_format"] != "invalid" {
		t.Fatalf("fields = %v", fe)
	}
	u := admin.must(200, "PUT", "/settings", map[string]any{"name": " ENTREPRISE Groupe ", "login_format": "prenom.nom"})
	uo := u["organization"].(map[string]any)
	if uo["name"] != "ENTREPRISE Groupe" || uo["login_format"] != "prenom.nom" || uo["ad_domain"] != o["ad_domain"] {
		t.Fatalf("updated = %v", u)
	}
	// The same values again: nothing to record.
	admin.must(200, "PUT", "/settings", map[string]any{"name": "ENTREPRISE Groupe", "login_format": "prenom.nom"})
	var n int
	if err := env.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE action = 'settings.update'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("settings.update entries = %d, %v", n, err)
	}

	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/settings", nil)
	ro.expectErr(403, "forbidden", "PUT", "/settings", map[string]any{"name": "X", "login_format": "p.nom"})
}
