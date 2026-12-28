package health

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/gelf"
	"github.com/dpnac/libreds/internal/sso"
	"github.com/dpnac/libreds/internal/testdb"
	"github.com/dpnac/libreds/internal/updates"
)

func keys(as []Alert) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.Key)
	}
	slices.Sort(out)
	return out
}

func TestControllers(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	seen := now.Add(-time.Minute)
	old := now.Add(-time.Hour)
	ok := dcproto.Health{CheckedAt: seen, SambaRunning: true, Replication: []dcproto.ReplLink{{Partner: "dc2", OK: true}}}
	bad := dcproto.Health{CheckedAt: seen, SambaRunning: false,
		Replication: []dcproto.ReplLink{{Partner: "dc1", OK: false, Failures: 3, Error: "WERR_BADFILE"}, {Partner: "dc3", Pending: true}},
		Sysvol:      &dcproto.SysvolStatus{Role: "target", OK: false, Error: "rsync failed"}, Errors: []string{"disk full"}}
	s := New(nil)
	s.now = func() time.Time { return now }
	s.Version = "0.16.0"
	s.Controllers = func(context.Context) ([]dc.Controller, error) {
		return []dc.Controller{
			{Hostname: "dc1", Status: dc.StatusActive, LastSeenAt: &seen, Health: ok,
				Facts: dcproto.Facts{Companion: "0.16.0", Console: "0.16.0"}},
			{Hostname: "dc2", Status: dc.StatusActive, LastSeenAt: &seen, Health: bad,
				Facts: dcproto.Facts{Companion: "0.15.2"}},
			{Hostname: "dc3", Status: dc.StatusActive, LastSeenAt: &old, Health: bad},
			{Hostname: "dc4", Status: dc.StatusFailed, Error: "join failed"},
			{Hostname: "dc5", Status: dc.StatusPlanned},
		}, nil
	}
	as, err := s.controllers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"controller_errors:dc2", "controller_failed:dc4", "controller_outdated:dc2", "controller_unreachable:dc3",
		"replication_failed:dc2", "samba_stopped:dc2", "sysvol_failed:dc2"}
	if got := keys(as); !slices.Equal(got, want) {
		t.Fatalf("alerts %v, want %v", got, want)
	}
	for _, a := range as {
		if a.Key == "replication_failed:dc2" {
			if links := a.Details["links"].([]map[string]any); len(links) != 1 || links[0]["partner"] != "dc1" {
				t.Errorf("links %v", links)
			}
		}
	}
	s.Controllers = func(context.Context) ([]dc.Controller, error) {
		return []dc.Controller{{Hostname: "dc1", Status: dc.StatusActive, LastSeenAt: &seen, Health: ok}}, nil
	}
	if as, _ = s.controllers(context.Background()); !slices.Equal(keys(as), []string{"single_controller"}) {
		t.Fatalf("single: %v", keys(as))
	}
}

func TestSync(t *testing.T) {
	ctx := context.Background()
	pool := testdb.New(t)
	now := time.Now().UTC().Truncate(time.Second)
	s := New(pool)
	s.now = func() time.Time { return now }
	s.GELF = gelf.New(pool)
	if _, err := pool.Exec(ctx, `UPDATE gelf_settings SET enabled = true, host = '192.0.2.1'`); err != nil {
		t.Fatal(err)
	}
	upd := updates.Status{Current: "0.16.0"}
	s.Updates = func() updates.Status { return upd }
	ssoState := sso.Settings{Enabled: true, Installed: true, Running: true}
	s.SSO = func(context.Context) (sso.Settings, error) { return ssoState, nil }

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO endpoints (hostname, service, status, not_after) VALUES
        ('sso.entreprise.fr', 'sso', 'valid', $1), ('console.entreprise.fr', 'console', 'valid', $2),
        ('mail.entreprise.fr', 'console', 'valid', $3), ('new.entreprise.fr', 'console', 'failed', NULL)`,
		now.Add(48*time.Hour), now.Add(10*24*time.Hour), now.Add(90*24*time.Hour))
	exec(`UPDATE backup_settings SET enabled = true, updated_at = $1`, now.Add(-30*24*time.Hour))
	exec(`INSERT INTO backup_runs (trigger, status, finished_at, error) VALUES ('schedule', 'ok', $1, ''), ('schedule', 'failed', $2, 'disk full')`,
		now.Add(-10*24*time.Hour), now.Add(-time.Hour))
	exec(`INSERT INTO tasks (kind, status) VALUES ('dc.provision', 'failed'), ('dc.provision', 'failed'), ('x', 'done')`)
	exec(`UPDATE smtp_settings SET status = 'failed', last_error = '535 authentication failed'`)
	exec(`INSERT INTO webhooks (name, url, events, secret, failures) VALUES ('automatisation', 'https://hooks.example.test/a', '{*}', '\x00', 5),
        ('ok', 'https://hooks.example.test/b', '{*}', '\x00', 0)`)
	exec(`INSERT INTO devices (id, name, secret_hash, last_seen_at, last_error) VALUES
        ('d1', 'srv-web', '\x00', $1, ''), ('d2', 'srv-db', '\x00', $2, 'sssd failed'), ('d3', 'srv-app', '\x00', $2, '')`,
		now.Add(-5*24*time.Hour), now.Add(-time.Minute))
	exec(`UPDATE devices SET update_state = 'failed', update_error = 'msiexec a échoué (code 1603)' WHERE id = 'd3'`)

	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	as, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"agent_updates_failed", "backup_failed", "backup_missing", "certificate_expiring:console.entreprise.fr",
		"certificate_expiring:sso.entreprise.fr", "certificate_failed:new.entreprise.fr", "devices_errors", "devices_silent",
		"smtp_failed", "tasks_failed"}
	got := keys(as)
	got = slices.DeleteFunc(got, func(k string) bool { return k[:8] == "webhook_" })
	if !slices.Equal(got, want) {
		t.Fatalf("alerts %v, want %v", got, want)
	}
	if as[0].Severity != Critical || as[0].Key != "certificate_expiring:sso.entreprise.fr" {
		t.Errorf("first alert %+v", as[0])
	}
	var hooks int
	for _, a := range as {
		if a.Kind == "webhook_failing" {
			hooks++
			if a.Details["name"] != "automatisation" {
				t.Errorf("webhook %v", a.Details)
			}
		}
	}
	if hooks != 1 {
		t.Errorf("%d webhook alerts", hooks)
	}
	var queued int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM gelf_outbox WHERE stream = 'health'`).Scan(&queued); err != nil || queued != 11 {
		t.Fatalf("%d health events queued, %v", queued, err)
	}

	// Followed: nothing new sent; SSO down only after 2 minutes.
	ssoState.Running = false
	now = now.Add(time.Minute)
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM gelf_outbox WHERE stream = 'health'`).Scan(&queued)
	if queued != 11 {
		t.Fatalf("%d events after a second check", queued)
	}
	now = now.Add(2 * time.Minute)
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	as, _ = s.List(ctx)
	if as[0].Key != "sso_down" {
		t.Fatalf("sso_down not first: %v", keys(as))
	}

	// Resolved: the e-mail works again, the update appears.
	exec(`UPDATE smtp_settings SET status = 'ok'`)
	upd = updates.Status{Current: "0.16.0", Latest: "0.16.1", Available: true}
	now = now.Add(time.Minute)
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	as, _ = s.List(ctx)
	var smtp *Alert
	for i := range as {
		if as[i].Key == "smtp_failed" {
			smtp = &as[i]
		}
	}
	if smtp == nil || smtp.ResolvedAt == nil || as[len(as)-1].Key != "smtp_failed" {
		t.Fatalf("smtp not resolved last: %v", keys(as))
	}
	var payload []byte
	if err := pool.QueryRow(ctx, `SELECT payload FROM gelf_outbox WHERE stream = 'health' ORDER BY id DESC LIMIT 1`).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var m gelf.Message
	_ = json.Unmarshal(payload, &m)
	if m.Fields["state"] != "resolved" || m.Fields["alert"] != "smtp_failed" || m.Fields["duration_seconds"] != float64(240) {
		t.Fatalf("resolution event %+v", m)
	}
	// Raised again when it comes back.
	exec(`UPDATE smtp_settings SET status = 'failed'`)
	now = now.Add(time.Minute)
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	as, _ = s.List(ctx)
	for _, a := range as {
		if a.Key == "smtp_failed" && (a.ResolvedAt != nil || !a.RaisedAt.Equal(now)) {
			t.Fatalf("raised again: %+v", a)
		}
		if a.Key == "update_available" && a.Severity != Info {
			t.Fatalf("update: %+v", a)
		}
	}
}

func TestCompliance(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	s := New(pool)
	now := time.Now()
	s.now = func() time.Time { return now }
	if as, err := s.compliance(ctx); err != nil || len(as) != 0 {
		t.Fatalf("empty: %v %v", keys(as), err)
	}
	for _, q := range []string{
		`INSERT INTO audit_events (occurred_at, actor_name, action, outcome) VALUES (now() - interval '1 hour', 'admin', 'dns.create', 'success')`,
		`UPDATE audit_chain SET verify_result = '{"ok": false, "problem_count": 2}', verified_at = now()`,
		`INSERT INTO privacy_requests (kind, subject, identifiers, received_at, due_at) VALUES
		 ('export', 'a', '{abc}', now() - interval '40 days', now() - interval '9 days'),
		 ('erase', 'b', '{bcd}', now() - interval '27 days', now() + interval '3 days'),
		 ('erase', 'c', '{cde}', now(), now() + interval '1 month')`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	as, err := s.compliance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := keys(as); !slices.Equal(got, []string{"audit_chain_broken", "audit_unsealed", "privacy_due_soon", "privacy_overdue"}) {
		t.Fatalf("alerts %v", got)
	}
	for _, a := range as {
		if a.Key == "privacy_due_soon" && (a.Details["count"] != 1 || a.Details["open"] != 3) {
			t.Errorf("due soon %v", a.Details)
		}
	}
}
