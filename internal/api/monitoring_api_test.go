package api

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/gelf"
)

// queued returns the messages of a stream waiting in the GELF queue.
func (e *testEnv) queued(stream string) []gelf.Message {
	e.t.Helper()
	rows, err := e.pool.Query(context.Background(), `SELECT payload FROM gelf_outbox WHERE stream = $1 AND payload IS NOT NULL ORDER BY id`, stream)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []gelf.Message
	for rows.Next() {
		var b []byte
		var m gelf.Message
		if err := rows.Scan(&b); err != nil {
			e.t.Fatal(err)
		}
		if err := json.Unmarshal(b, &m); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func TestMonitoringAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	if b := admin.must(200, "GET", "/monitoring/gelf", nil); b["enabled"] != false || b["port"] != float64(12201) ||
		b["transport"] != "tcp" || b["status"].(map[string]any)["state"] != "off" || len(b["streams"].([]any)) != 6 {
		t.Fatalf("defaults = %v", b)
	}
	admin.expectErr(409, "gelf_not_configured", "POST", "/monitoring/gelf/test", nil)
	r := admin.do("PUT", "/monitoring/gelf", map[string]any{"enabled": true, "transport": "http", "streams": []string{"mail"}})
	if r.status != 422 {
		t.Fatalf("invalid: %d %s", r.status, r.raw)
	}
	fields := r.body["error"].(map[string]any)["details"].(map[string]any)["fields"].(map[string]any)
	if fields["host"] != "required" || fields["transport"] != "invalid" || fields["streams"] != "invalid" {
		t.Fatalf("fields = %v", fields)
	}

	// A GELF TCP input on this host.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = c.Read(make([]byte, 1<<16)); c.Close() }()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	b := admin.must(200, "PUT", "/monitoring/gelf", map[string]any{"enabled": true, "host": "127.0.0.1", "port": port,
		"source": "console-test", "streams": []string{"audit", "attempts", "tokens"}})
	if b["status"].(map[string]any)["state"] != "waiting" || b["updated_by"] != adminUser {
		t.Fatalf("update = %v", b)
	}
	if p := admin.must(200, "POST", "/monitoring/gelf/test", nil); p["ok"] != true {
		t.Fatalf("test = %v", p)
	}
	var actions []string
	rows, _ := env.pool.Query(context.Background(), `SELECT action FROM audit_events WHERE action LIKE 'gelf.%' ORDER BY id`)
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		actions = append(actions, a)
	}
	rows.Close()
	// The first PUT was refused: not audited.
	if strings.Join(actions, ",") != "gelf.update,gelf.test" {
		t.Fatalf("audit = %v", actions)
	}

	// Sign-in attempts: unknown accounts too, with the name typed.
	anon := env.client()
	anon.expectErr(401, "invalid_credentials", "POST", "/auth/login", map[string]string{"username": "inconnu", "password": "Mauvais-1"})
	env.unthrottle()
	anon.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	anon.expectErr(401, "invalid_code", "POST", "/auth/mfa", map[string]string{"code": "000000"})
	att := env.queued(gelf.StreamAttempts)
	if len(att) != 3 {
		t.Fatalf("attempts = %+v", att)
	}
	for i, want := range []struct{ user, step, outcome, reason string }{
		{"inconnu", "password", "failure", "invalid_credentials"},
		{adminUser, "password", "success", ""},
		{adminUser, "mfa", "failure", "invalid_code"},
	} {
		f := att[i].Fields
		if f["username"] != want.user || f["service"] != "console" || f["step"] != want.step || f["outcome"] != want.outcome ||
			(want.reason != "" && f["reason"] != want.reason) || f["source_ip"] != "127.0.0.1" {
			t.Errorf("attempt %d = %v", i, f)
		}
	}

	// Refused tokens: the prefix and identifier only, never the secret.
	secret := strings.Repeat("S", 24)
	bad := env.client()
	if r := bad.do("POST", "/agent/sync", map[string]any{}, "Authorization", "Bearer lds_dev_ABCDEFGH_"+secret); r.status != 401 {
		t.Fatalf("/agent/sync: %d", r.status)
	}
	if r := bad.do("POST", "/auth/check", map[string]any{"username": "x", "password": "y"}, "Authorization", "Bearer lds_svc_abcdefgh_"+secret); r.status != 401 {
		t.Fatalf("/auth/check: %d", r.status)
	}
	bad.expectErr(401, "invalid_token", "POST", "/agent/enroll", map[string]any{"token": "lds_enr_ZZZZZZZZ_" + secret, "facts": map[string]any{"hostname": "srv-web"}})
	if r := bad.do("POST", "/agent/sync", map[string]any{}, "Authorization", "Bearer n'importe quoi"); r.status != 401 {
		t.Fatalf("/agent/sync: %d", r.status)
	}
	toks := env.queued(gelf.StreamTokens)
	if len(toks) != 4 {
		t.Fatalf("tokens = %+v", toks)
	}
	for i, want := range []struct{ kind, id string }{
		{"device", "lds_dev_ABCDEFGH"}, {"auth_client", "lds_svc_abcdefgh"}, {"enrollment", "lds_enr_ZZZZZZZZ"}, {"device", ""},
	} {
		f := toks[i].Fields
		if id, _ := f["token_id"].(string); f["token_kind"] != want.kind || id != want.id {
			t.Errorf("token %d = %v", i, f)
		}
	}
	var raw string
	_ = env.pool.QueryRow(context.Background(), `SELECT string_agg(payload::text, ' ') FROM gelf_outbox`).Scan(&raw)
	if strings.Contains(raw, secret) || strings.Contains(raw, "importe") {
		t.Fatal("a secret was queued")
	}
	// A stream not chosen is not queued.
	if n := len(env.queued(gelf.StreamHealth)); n != 0 {
		t.Fatalf("health queued: %d", n)
	}

	// Alerts.
	if err := env.server.healthSvc.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if as := admin.must(200, "GET", "/monitoring/alerts", nil)["alerts"].([]any); len(as) != 0 {
		t.Fatalf("alerts = %v", as)
	}
	if _, err := env.pool.Exec(context.Background(), `UPDATE smtp_settings SET status = 'failed', last_error = '535 refused'`); err != nil {
		t.Fatal(err)
	}
	if err := env.server.healthSvc.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	as := admin.must(200, "GET", "/monitoring/alerts", nil)["alerts"].([]any)
	if len(as) != 1 || as[0].(map[string]any)["kind"] != "smtp_failed" || as[0].(map[string]any)["severity"] != "warning" {
		t.Fatalf("alerts = %v", as)
	}

	// Only the global administrator changes the export.
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro := env.client()
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/monitoring/gelf", nil)
	ro.must(200, "GET", "/monitoring/alerts", nil)
	ro.expectErr(403, "forbidden", "PUT", "/monitoring/gelf", map[string]any{"enabled": false})
	ro.expectErr(403, "forbidden", "POST", "/monitoring/gelf/test", nil)

	// Off: the queue is emptied.
	if b := admin.must(200, "PUT", "/monitoring/gelf", map[string]any{"enabled": false}); b["status"].(map[string]any)["pending"] != float64(0) {
		t.Fatalf("off = %v", b)
	}
}

func TestTokenID(t *testing.T) {
	s24 := strings.Repeat("a", 24)
	for in, want := range map[string]string{
		"lds_dev_ABCDEFGH_" + s24:     "lds_dev_ABCDEFGH",
		"lds_app_12345678_" + s24:     "lds_app_12345678",
		"lds_dev_ABCDEFGH_" + s24[:5]: "lds_dev_",
		"lds_ssh_" + s24 + "_x":       "lds_ssh_",
		"ory_at_abc.def":              "ory_at_",
		"eyJhbGciOi.x.y":              "",
		"lds_xyz_ABCDEFGH_" + s24:     "lds_xyz_",
	} {
		if got := tokenID(in); got != want {
			t.Errorf("tokenID(%q) = %q, want %q", in, got, want)
		}
	}
}
