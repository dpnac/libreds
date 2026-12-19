package api

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/mail"
)

// fakeMailer keeps the messages it is asked to send.
type fakeMailer struct {
	mu   sync.Mutex
	sent []mail.Message
	fail error
}

func (f *fakeMailer) Send(_ context.Context, m mail.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, m)
	return f.fail
}

func (f *fakeMailer) take() []mail.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.sent
	f.sent = nil
	return s
}

// TestEnrollNotifyAPI: a token may ask for an e-mail when a computer it
// enrolled is ready, and on its first error.
func TestEnrollNotifyAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	ctx := context.Background()
	mailer := &fakeMailer{}
	env.server.devices.Mail = mailer
	env.server.devices.ConsoleURL = "https://console.example.test/"
	sync := func(c *client, body map[string]any) {
		t.Helper()
		c.must(200, "POST", "/agent/sync", body)
		env.server.devices.WaitNotifications()
	}

	for _, bad := range []string{"pas une adresse", "Admin <admin@entreprise.fr>", "a@b@c", "admin@entreprise.fr, autre@entreprise.fr"} {
		if c := fieldErr(t, admin.do("POST", "/devices/tokens", map[string]any{"name": "x", "notify_email": bad}), "notify_email"); c != "invalid" {
			t.Fatalf("%q: %q", bad, c)
		}
	}
	tr := admin.must(201, "POST", "/devices/tokens", map[string]any{"name": "Postes du siège", "notify_email": " it@entreprise.fr ", "uses": 2})
	if tok := tr["token"].(map[string]any); tok["notify_email"] != "it@entreprise.fr" {
		t.Fatalf("token = %v", tok)
	}
	if ts := admin.must(200, "GET", "/devices/tokens", nil)["tokens"].([]any); ts[0].(map[string]any)["notify_email"] != "it@entreprise.fr" {
		t.Fatalf("tokens = %v", ts)
	}
	value := tr["value"].(string)
	quiet := admin.must(201, "POST", "/devices/tokens", map[string]any{"name": "Sans e-mail"})["value"].(string)

	enroll := func(token, host string) (*client, string) {
		t.Helper()
		c := env.client()
		en := c.must(200, "POST", "/agent/enroll", map[string]any{"token": token, "facts": map[string]any{"hostname": host}})
		id := en["device_id"].(string)
		t.Cleanup(func() { _ = env.server.devices.Delete(context.Background(), id) })
		c.hdr = []string{"Authorization", "Bearer " + en["secret"].(string)}
		return c, en["policy"].(map[string]any)["revision"].(string)
	}
	facts := map[string]any{"hostname": "pcnotif1", "fqdn": "pcnotif1.example.test", "os": "Windows 11 Professionnel",
		"os_version": "24H2", "platform": "windows", "addresses": []string{"192.0.2.10"}}

	// A Windows computer: the restart that completes the join is not an
	// error; then the first error is told once, and being ready once.
	pc, rev := enroll(value, "pcnotif1")
	sync(pc, map[string]any{"facts": facts})
	sync(pc, map[string]any{"facts": facts, "error": "jonction : " + agentproto.RestartRequired})
	if m := mailer.take(); len(m) != 0 {
		t.Fatalf("sent %v", m)
	}
	sync(pc, map[string]any{"facts": facts, "error": "groupe des administrateurs introuvable"})
	sync(pc, map[string]any{"facts": facts, "error": "groupe des administrateurs introuvable"})
	m := mailer.take()
	if len(m) != 1 || m[0].To[0] != "it@entreprise.fr" || m[0].Subject != "[LibreDS] PCNOTIF1 : enrôlement en erreur" ||
		!strings.Contains(m[0].Text, "groupe des administrateurs introuvable") {
		t.Fatalf("error mail = %+v", m)
	}
	sync(pc, map[string]any{"facts": facts, "applied_revision": rev})
	sync(pc, map[string]any{"facts": facts, "applied_revision": rev})
	sync(pc, map[string]any{"facts": facts, "error": "autre erreur"})
	m = mailer.take()
	if len(m) != 1 || m[0].Subject != "[LibreDS] PCNOTIF1 a rejoint le domaine" {
		t.Fatalf("ready mail = %+v", m)
	}
	for _, want := range []string{"pcnotif1.example.test", "Windows 11 Professionnel 24H2", "192.0.2.10", "Postes du siège",
		"CN=Computers,", "Console : https://console.example.test/devices"} {
		if !strings.Contains(m[0].Text, want) {
			t.Fatalf("mail lacks %q:\n%s", want, m[0].Text)
		}
	}

	// A sending failure is audited; the e-mail is not sent again.
	mailer.fail = errors.New("smtp: not configured")
	srv, rev2 := enroll(value, "srvnotif2")
	sync(srv, map[string]any{"facts": map[string]any{"hostname": "srvnotif2"}, "applied_revision": rev2})
	sync(srv, map[string]any{"facts": map[string]any{"hostname": "srvnotif2"}, "applied_revision": rev2})
	if m := mailer.take(); len(m) != 1 {
		t.Fatalf("sent %v", m)
	}
	mailer.fail = nil

	// No address on the token: no e-mail.
	q, rev3 := enroll(quiet, "srvnotif3")
	sync(q, map[string]any{"facts": map[string]any{"hostname": "srvnotif3"}, "error": "erreur"})
	sync(q, map[string]any{"facts": map[string]any{"hostname": "srvnotif3"}, "applied_revision": rev3})
	if m := mailer.take(); len(m) != 0 {
		t.Fatalf("sent %v", m)
	}

	var got []string
	rows, err := env.pool.Query(ctx, `SELECT target_name || ' ' || outcome || ' ' || (details->>'event') || ' ' || (details->>'to') || ' ' || COALESCE(details->>'error', '')
FROM audit_events WHERE action = 'device.notify' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got = append(got, strings.TrimSpace(s))
	}
	want := []string{"pcnotif1 success error it@entreprise.fr", "pcnotif1 success ready it@entreprise.fr",
		"srvnotif2 failure ready it@entreprise.fr smtp: not configured"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("audit = %q", got)
	}
}
