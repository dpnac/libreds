package api

import (
	"context"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/auth"
)

// TestConsoleSessions: lifetime and idle timeout set in Settings, and the
// extension of a session (idle time, or a full lifetime with a proof).
func TestConsoleSessions(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	secret, codes := admin.enroll()

	got := admin.must(200, "GET", "/settings", nil)
	if got["session_ttl_minutes"] != float64(480) || got["idle_timeout_minutes"] != float64(30) ||
		got["session_ttl_default"] != true || got["idle_timeout_default"] != true {
		t.Fatalf("settings = %v", got)
	}
	org := map[string]any{"name": "Entreprise", "login_format": "p.nom"}
	with := func(kv ...any) map[string]any {
		m := map[string]any{"name": org["name"], "login_format": org["login_format"]}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	if fe := fields(t, admin.do("PUT", "/settings", with("session_ttl_minutes", 30, "idle_timeout_minutes", 600))); fe["session_ttl_minutes"] != "range" || fe["idle_timeout_minutes"] != "range" {
		t.Fatalf("fields = %v", fe)
	}
	if fe := fields(t, admin.do("PUT", "/settings", with("session_ttl_minutes", 120, "idle_timeout_minutes", 180))); fe["idle_timeout_minutes"] != "idle_over_ttl" {
		t.Fatalf("fields = %v", fe)
	}
	got = admin.must(200, "PUT", "/settings", with("session_ttl_minutes", 120, "idle_timeout_minutes", 20))
	if got["session_ttl_minutes"] != float64(120) || got["idle_timeout_minutes"] != float64(20) || got["session_ttl_default"] != false {
		t.Fatalf("settings = %v", got)
	}
	// Left out: unchanged; the same values: nothing recorded.
	got = admin.must(200, "PUT", "/settings", org)
	admin.must(200, "PUT", "/settings", with("idle_timeout_minutes", 20))
	if got["session_ttl_minutes"] != float64(120) || got["idle_timeout_minutes"] != float64(20) {
		t.Fatalf("settings = %v", got)
	}
	var n int
	if err := env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'settings.sessions'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("settings.sessions entries = %d, %v", n, err)
	}
	sess := admin.must(200, "GET", "/auth/session", nil)
	if sess["idle_timeout_seconds"] != float64(1200) || sess["session_ttl_seconds"] != float64(7200) {
		t.Fatalf("session = %v", sess)
	}

	// Idle time only: the end stays.
	ext := admin.must(200, "POST", "/auth/session/extend", map[string]any{})
	if ext["expires_at"] != sess["expires_at"] {
		t.Fatalf("extend without proof moved the end: %v -> %v", sess["expires_at"], ext["expires_at"])
	}
	// The session nears its end: a proof gives it the full lifetime again.
	if _, err := env.pool.Exec(ctx, `UPDATE sessions SET expires_at = now() + interval '10 minutes'`); err != nil {
		t.Fatal(err)
	}
	admin.expectErr(422, "invalid_code", "POST", "/auth/session/extend", map[string]any{"proof": "000000"})
	admin.must(200, "GET", "/auth/session", nil) // still signed in
	ext = admin.must(200, "POST", "/auth/session/extend", map[string]any{"proof": auth.GenerateTOTP(secret, time.Now().Add(30*time.Second))})
	end, _ := time.Parse(time.RFC3339Nano, ext["expires_at"].(string))
	if d := time.Until(end); d < 119*time.Minute || d > 121*time.Minute {
		t.Fatalf("extended end in %v", d)
	}
	// A recovery code too; never a shorter end than the current one.
	if _, err := env.pool.Exec(ctx, `UPDATE sessions SET expires_at = now() + interval '5 hours'`); err != nil {
		t.Fatal(err)
	}
	ext = admin.must(200, "POST", "/auth/session/extend", map[string]any{"proof": codes[0]})
	if end, _ = time.Parse(time.RFC3339Nano, ext["expires_at"].(string)); time.Until(end) < 4*time.Hour {
		t.Fatalf("extension shortened the session: %v", end)
	}
	// Wrong proofs: the 5th in a row ends the session.
	for i := range 4 {
		admin.expectErr(422, "invalid_code", "POST", "/auth/session/extend", map[string]any{"proof": "11111" + string(rune('0'+i))})
	}
	admin.expectErr(401, "too_many_codes", "POST", "/auth/session/extend", map[string]any{"proof": "222222"})
	admin.expectErr(401, "unauthorized", "GET", "/auth/session", nil)
	var ok, bad int
	if err := env.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE outcome = 'success'), count(*) FILTER (WHERE outcome = 'failure')
FROM audit_events WHERE action = 'auth.session_extend'`).Scan(&ok, &bad); err != nil || ok != 2 || bad != 6 {
		t.Fatalf("auth.session_extend entries = %d ok, %d failed, %v", ok, bad, err)
	}

	// Back to the configuration file's values (null). The account is locked
	// by the wrong codes: unlock it to sign in again.
	if _, err := env.pool.Exec(ctx, `UPDATE accounts SET locked_until = NULL, mfa_failures = 0, totp_last_step = 0`); err != nil {
		t.Fatal(err)
	}
	env.unthrottle()
	again := env.client()
	again.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	again.must(200, "POST", "/auth/mfa", map[string]string{"code": auth.GenerateTOTP(secret, time.Now())})
	got = again.must(200, "PUT", "/settings", with("session_ttl_minutes", nil, "idle_timeout_minutes", nil))
	if got["session_ttl_minutes"] != float64(480) || got["idle_timeout_default"] != true {
		t.Fatalf("settings = %v", got)
	}
	// An account without TOTP proves with its password.
	if _, err := env.pool.Exec(ctx, `UPDATE accounts SET totp_enabled = false`); err != nil {
		t.Fatal(err)
	}
	again.expectErr(422, "invalid_password", "POST", "/auth/session/extend", map[string]any{"proof": "Wrong-passw0rd"})
	again.must(200, "POST", "/auth/session/extend", map[string]any{"proof": adminPass})
}
