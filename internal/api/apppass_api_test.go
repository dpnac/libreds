package api

import (
	"context"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/dirsvc"
)

// TestAppPasswordsAPI runs the whole flow against the Samba test DC: an
// administrator issues an application password, registers the mail
// server, and the mail server checks logins.
func TestAppPasswordsAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	u := admin.must(201, "POST", "/users", map[string]any{"given_name": "Élise", "family_name": "Moreau"})["user"].(map[string]any)
	id, login, mail := u["id"].(string), u["login"].(string), u["mail"].(string)
	const dirPass = "Fictif-Annuaire-2026!"
	admin.must(200, "POST", "/users/"+id+"/password", map[string]any{"password": dirPass, "must_change_password": false})

	// Issue: validation, then the secret, shown once.
	admin.expectErr(422, "validation_failed", "POST", "/users/"+id+"/app-passwords", map[string]any{"name": "", "usages": []string{"ftp"}})
	r := admin.must(201, "POST", "/users/"+id+"/app-passwords", map[string]any{
		"name": "Agent mail", "usages": []string{"imap"}, "allowed_networks": []string{"203.0.113.10"}, "expires_in_days": 90,
	})
	agentPw := r["password"].(string)
	agentID := r["app_password"].(map[string]any)["id"].(string)
	if !strings.HasPrefix(agentPw, "lds_app_"+agentID+"_") {
		t.Fatalf("password %q", agentPw)
	}
	admin.expectErr(409, "name_taken", "POST", "/users/"+id+"/app-passwords", map[string]any{"name": "agent MAIL", "usages": []string{"imap"}})
	phonePw := admin.must(201, "POST", "/users/"+id+"/app-passwords", map[string]any{"name": "Téléphone", "usages": []string{"imap", "smtp"}})["password"].(string)
	if list := admin.must(200, "GET", "/users/"+id+"/app-passwords", nil)["app_passwords"].([]any); len(list) != 2 {
		t.Fatalf("list = %v", list)
	}
	if strings.Contains(admin.do("GET", "/app-passwords", nil).raw, "lds_app_") {
		t.Fatal("a secret is listed")
	}

	// Register the mail server.
	admin.expectErr(422, "validation_failed", "POST", "/auth-clients", map[string]any{"name": "Messagerie"})
	cr := admin.must(201, "POST", "/auth-clients", map[string]any{"name": "Serveur de messagerie", "usages": []string{"imap", "smtp"}})
	token := cr["token"].(string)
	clientID := cr["auth_client"].(map[string]any)["id"].(string)

	mailServer := env.client()
	check := func(user, pw, usage, ip string) map[string]any {
		t.Helper()
		return mailServer.must(200, "POST", "/auth/check", map[string]any{"username": user, "password": pw, "usage": usage, "remote_ip": ip})
	}
	// Without or with a wrong token: refused.
	mailServer.expectErr(401, "unauthorized", "POST", "/auth/check", map[string]any{"username": login, "password": agentPw, "usage": "imap"})
	if res := mailServer.do("POST", "/auth/check", map[string]any{"username": login, "password": agentPw, "usage": "imap"},
		"Authorization", "Bearer "+tamperLast(token)); res.status != 401 {
		t.Fatalf("wrong token: %d", res.status)
	}
	// An admin session is not an auth client either.
	admin.expectErr(401, "unauthorized", "POST", "/auth/check", map[string]any{"username": login, "password": agentPw, "usage": "imap"})

	mailServer.hdr = []string{"Authorization", "Bearer " + token}
	cases := []struct {
		user, pw, usage, ip string
		want                string // method, or reason when denied
	}{
		{login, agentPw, "imap", "203.0.113.10", "app_password"},
		{mail, phonePw, "smtp", "198.51.100.4", "app_password"},
		{login, agentPw, "imap", "198.51.100.4", "network_not_allowed"},
		{login, agentPw, "smtp", "203.0.113.10", "usage_not_allowed"},
		{login, phonePw, "pop3", "", "client_not_allowed"},
		{login, dirPass, "imap", "", "directory_password_not_allowed"},
		{"administrator", "lds_app_x", "imap", "", "invalid_credentials"},
	}
	for _, c := range cases {
		res := check(c.user, c.pw, c.usage, c.ip)
		got, _ := res["reason"].(string)
		if res["ok"] == true {
			got, _ = res["method"].(string)
		}
		if got != c.want {
			t.Errorf("%s %s %s: %v, want %s", c.user, c.usage, c.ip, res, c.want)
		}
	}

	// Accepting directory passwords: checked against Samba.
	admin.must(200, "PATCH", "/auth-clients/"+clientID, map[string]any{"directory_password": true})
	if res := check(login, dirPass, "imap", ""); res["method"] != "directory_password" {
		t.Fatalf("directory password: %v", res)
	}
	if res := check(login, "Faux-mot-de-passe-1", "imap", ""); res["reason"] != "invalid_credentials" {
		t.Fatalf("wrong directory password: %v", res)
	}
	// A revoked application password is refused without trying Samba:
	// the account's bad password count does not move.
	admin.must(204, "DELETE", "/users/"+id+"/app-passwords/"+agentID, nil)
	for range 3 {
		if res := check(login, agentPw, "imap", "203.0.113.10"); res["reason"] != "invalid_credentials" {
			t.Fatalf("revoked password: %v", res)
		}
	}
	if u := admin.must(200, "GET", "/users/"+id, nil); u["locked"] == true {
		t.Fatal("account locked by application password retries")
	}

	// Rate limit on failures for one account.
	env.server.checkUserFail = newLimiter(1, 2)
	for range 2 {
		check(login, "Faux-mot-de-passe-2", "imap", "")
	}
	if res := check(login, dirPass, "imap", ""); res["reason"] != "rate_limited" {
		t.Fatalf("after failures: %v", res)
	}
	// Wrong attempts block neither the person's application passwords nor
	// the directory password from another address.
	if res := check(login, phonePw, "imap", ""); res["ok"] != true {
		t.Fatalf("application password blocked by directory failures: %v", res)
	}
	if res := check(login, dirPass, "imap", "198.51.100.7"); res["ok"] != true {
		t.Fatalf("directory password blocked from another address: %v", res)
	}
	// A mistyped application password never reaches the directory.
	if res := check(login, " Lds_app_"+phonePw[len("lds_app_"):], "imap", "198.51.100.7"); res["reason"] != "invalid_credentials" {
		t.Fatalf("mistyped prefix: %v", res)
	}
	env.server.checkUserFail = newLimiter(6, 5)

	// Departure revokes the remaining application passwords.
	off := admin.must(200, "POST", "/users/"+id+"/offboard", map[string]any{"revoke_app_passwords": true})
	if off["actions"].(float64) != 1 {
		t.Fatalf("offboard = %v", off)
	}
	if res := check(mail, phonePw, "smtp", ""); res["ok"] == true {
		t.Fatal("application password valid after departure")
	}

	// Rotating the token and removing the client.
	newToken := admin.must(200, "POST", "/auth-clients/"+clientID+"/token", nil)["token"].(string)
	if mailServer.do("POST", "/auth/check", map[string]any{"username": login, "password": "x", "usage": "imap"}).status != 401 {
		t.Fatal("old token still accepted")
	}
	mailServer.hdr = []string{"Authorization", "Bearer " + newToken}
	check(login, "x", "imap", "")
	admin.must(204, "DELETE", "/auth-clients/"+clientID, nil)
	if mailServer.do("POST", "/auth/check", map[string]any{"username": login, "password": "x", "usage": "imap"}).status != 401 {
		t.Fatal("deleted client still accepted")
	}

	// Audit: every change is traced, no secret in it.
	var n, leaks int
	ctx := context.Background()
	_ = env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action LIKE 'app_passwords.%' OR action LIKE 'auth_clients.%'`).Scan(&n)
	_ = env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE concat(before::text, after::text, details::text) ~ 'lds_(app|svc)_'`).Scan(&leaks)
	if n < 7 || leaks != 0 {
		t.Fatalf("audit: %d events, %d leaks", n, leaks)
	}

	// RBAC: the helpdesk manages application passwords, not auth clients.
	helpdesk := env.client()
	hp := admin.must(201, "POST", "/admins", map[string]any{"username": "support2", "roles": []string{"helpdesk"}})["initial_password"].(string)
	helpdesk.must(200, "POST", "/auth/login", map[string]string{"username": "support2", "password": hp})
	helpdesk.enroll()
	helpdesk.must(200, "POST", "/me/password", map[string]string{"current_password": hp, "new_password": "Support-passw0rd"})
	admin.must(200, "POST", "/users/"+id+"/offboard", map[string]any{"disable": false, "remove_groups": false, "revoke_app_passwords": true})
	helpdesk.must(201, "POST", "/users/"+id+"/app-passwords", map[string]any{"name": "Scanner", "usages": []string{"smtp"}})
	helpdesk.expectErr(403, "forbidden", "GET", "/auth-clients", nil)
	// Not for an administrator's account: only someone who manages
	// administrators may create one.
	admin.must(200, "PATCH", "/users/"+id, map[string]any{"description": dirsvc.LinkedAdminDescription})
	helpdesk.expectErr(403, "privilege_escalation", "POST", "/users/"+id+"/app-passwords", map[string]any{"name": "Discret", "usages": []string{"imap"}})
	admin.must(201, "POST", "/users/"+id+"/app-passwords", map[string]any{"name": "Discret", "usages": []string{"imap"}})
	admin.must(200, "PATCH", "/users/"+id, map[string]any{"description": ""})
	// A reset after a compromise can revoke them too.
	admin.must(200, "POST", "/users/"+id+"/password", map[string]any{"revoke_app_passwords": true})
	if ps, _ := admin.must(200, "GET", "/users/"+id+"/app-passwords", nil)["app_passwords"].([]any); len(ps) != 0 {
		t.Fatalf("%d application passwords after reset with revocation", len(ps))
	}
	helpdesk.expectErr(403, "forbidden", "POST", "/auth-clients", map[string]any{"name": "Autre", "usages": []string{"imap"}})
}

// tamperLast changes the last character of a secret (never to the same one).
func tamperLast(s string) string {
	c := "x"
	if strings.HasSuffix(s, c) {
		c = "y"
	}
	return s[:len(s)-1] + c
}
