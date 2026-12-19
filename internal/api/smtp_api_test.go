package api

import (
	"context"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// relaySMTP is a local relay without encryption nor authentication: it
// takes every message and keeps the recipients.
func relaySMTP(t *testing.T) (port int, rcpts func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc := textproto.NewConn(c)
				_ = tc.PrintfLine("220 relay.example.test ESMTP")
				for {
					l, err := tc.ReadLine()
					if err != nil {
						return
					}
					cmd, arg, _ := strings.Cut(l, " ")
					switch strings.ToUpper(cmd) {
					case "EHLO", "HELO":
						_ = tc.PrintfLine("250 relay.example.test")
					case "RCPT":
						mu.Lock()
						got = append(got, strings.Trim(strings.TrimPrefix(arg, "TO:"), "<>"))
						mu.Unlock()
						_ = tc.PrintfLine("250 OK")
					case "DATA":
						_ = tc.PrintfLine("354 go ahead")
						if _, err := tc.ReadDotBytes(); err != nil {
							return
						}
						_ = tc.PrintfLine("250 OK queued")
					case "QUIT":
						_ = tc.PrintfLine("221 bye")
						return
					default:
						_ = tc.PrintfLine("250 OK")
					}
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func TestSMTPAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	if b := admin.must(200, "GET", "/smtp", nil); b["configured"] != false || b["port"] != float64(587) || b["security"] != "starttls" || b["status"] != "unverified" {
		t.Fatalf("defaults = %v", b)
	}
	admin.expectErr(409, "smtp_not_configured", "POST", "/smtp/test", map[string]string{"to": "claire.bernard@entreprise.fr"})

	// Validation.
	for field, in := range map[string]map[string]any{
		"host":     {"host": "smtp entreprise", "from": "no-reply@entreprise.fr"},
		"from":     {"host": "smtp.entreprise.fr", "from": "Annuaire <no-reply@entreprise.fr>"},
		"port":     {"port": 0},
		"security": {"security": "ssl"},
		"password": {"host": "smtp.entreprise.fr", "from": "no-reply@entreprise.fr", "username": "libreds"},
	} {
		if f := fields(t, admin.do("PUT", "/smtp", in)); f[field] == nil {
			t.Errorf("%s accepted: %v", field, f)
		}
	}

	// A password is never returned nor audited.
	const secret = "Smtp-Secret-4f9c2a"
	b := admin.must(200, "PUT", "/smtp", map[string]any{
		"host": "SMTP.Entreprise.fr.", "port": 465, "security": "tls", "username": "libreds@entreprise.fr",
		"password": secret, "from": "no-reply@entreprise.fr", "from_name": "Annuaire Entreprise",
	})
	if b["host"] != "smtp.entreprise.fr" || b["password_set"] != true || b["configured"] != true || b["updated_by"] != adminUser {
		t.Fatalf("saved = %v", b)
	}
	if r := admin.do("GET", "/smtp", nil); strings.Contains(r.raw, secret) || r.body["password"] != nil {
		t.Errorf("password in the settings: %s", r.raw)
	}

	// Local relay: no encryption, no account.
	port, rcpts := relaySMTP(t)
	admin.must(200, "PUT", "/smtp", map[string]any{"host": "127.0.0.1", "port": port, "security": "none", "username": "", "password": ""})
	b = admin.must(200, "POST", "/smtp/test", map[string]string{"to": "claire.bernard@entreprise.fr"})
	if b["status"] != "ok" || b["checked_at"] == nil || b["password_set"] != false {
		t.Errorf("after the test = %v", b)
	}
	if got := rcpts(); len(got) != 1 || got[0] != "claire.bernard@entreprise.fr" {
		t.Errorf("relay received %v", got)
	}
	if f := fields(t, admin.do("POST", "/smtp/test", map[string]string{"to": "pas une adresse"})); f["to"] != "invalid" {
		t.Errorf("bad recipient: %v", f)
	}

	// Server gone: 502 with the reason, failed status.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	admin.must(200, "PUT", "/smtp", map[string]any{"port": closed})
	r := admin.do("POST", "/smtp/test", map[string]string{"to": "claire.bernard@entreprise.fr"})
	if r.status != 502 || r.errCode() != "smtp_unreachable" || !strings.Contains(r.raw, strconv.Itoa(closed)) {
		t.Errorf("closed port: %d %s", r.status, r.raw)
	}
	if b := admin.must(200, "GET", "/smtp", nil); b["status"] != "failed" || b["last_error"] == "" {
		t.Errorf("after a failure = %v", b)
	}

	// Read-only administrators see the settings, change nothing.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/smtp", nil)
	ro.expectErr(403, "forbidden", "PUT", "/smtp", map[string]any{"host": "smtp.example.test"})
	ro.expectErr(403, "forbidden", "POST", "/smtp/test", map[string]string{"to": "claire.bernard@entreprise.fr"})

	// Audit: settings and tests, never the password.
	var settings, tests, failures, leaks int
	if err := env.pool.QueryRow(context.Background(), `
SELECT count(*) FILTER (WHERE action = 'smtp.settings'), count(*) FILTER (WHERE action = 'smtp.test'),
       count(*) FILTER (WHERE action = 'smtp.test' AND outcome = 'failure'),
       count(*) FILTER (WHERE before::text LIKE '%' || $1 || '%' OR after::text LIKE '%' || $1 || '%' OR details::text LIKE '%' || $1 || '%')
  FROM audit_events`, secret).Scan(&settings, &tests, &failures, &leaks); err != nil {
		t.Fatal(err)
	}
	if settings != 3 || tests != 2 || failures != 1 || leaks != 0 {
		t.Errorf("audit: %d settings, %d tests (%d failed), %d leaks", settings, tests, failures, leaks)
	}
}
