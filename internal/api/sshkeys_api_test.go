package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/dpnac/libreds/internal/sso"
)

func publicKeyLine(t *testing.T, comment string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " " + comment
}

func TestSSHKeysAPI(t *testing.T) {
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	env.useSSO()
	admin.must(200, "PUT", "/sso/settings", map[string]any{"enabled": true, "issuer": ssoIssuer, "require_mfa": false})
	ctx := context.Background()

	delegate := func(name, role string) *client {
		c := env.client()
		pass := admin.must(201, "POST", "/admins", map[string]any{"username": name, "roles": []string{role}})["initial_password"].(string)
		c.must(200, "POST", "/auth/login", map[string]string{"username": name, "password": pass})
		c.enroll()
		c.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Delegue-passw0rd-1"})
		return c
	}
	if _, err := env.pool.Exec(ctx, `INSERT INTO roles (id, name, permissions) VALUES ('comptes', 'Comptes', '{users.read,users.write}')`); err != nil {
		t.Fatal(err)
	}
	ro, accounts := delegate("lecture5", "read_only"), delegate("comptes5", "comptes")

	// A service account for an automated client.
	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Agent", "family_name": "Deploiement"})
	user := cu["user"].(map[string]any)
	uid, login, temp := user["id"].(string), user["login"].(string), cu["password"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })

	line := publicKeyLine(t, "agent@build-01")
	ro.expectErr(403, "forbidden", "POST", "/users/"+uid+"/ssh-keys", map[string]any{"public_key": line})
	if c := fieldErr(t, accounts.do("POST", "/users/"+uid+"/ssh-keys", map[string]any{"public_key": `from="192.0.2.1" ` + line}), "public_key"); c != "options" {
		t.Fatalf("options: %q", c)
	}
	if c := fieldErr(t, accounts.do("POST", "/users/"+uid+"/ssh-keys", map[string]any{"public_key": "ssh-mldsa87-p384@openssh.com AAAAB3NzaC1tbGRzYQ== x"}), "public_key"); c != "post_quantum" {
		t.Fatalf("post-quantum: %q", c)
	}
	if c := fieldErr(t, accounts.do("POST", "/users/"+uid+"/ssh-keys", map[string]any{"public_key": line, "from": []string{"192.0.2.1,198.51.100.1"}}), "from"); c != "invalid" {
		t.Fatalf("from: %q", c)
	}
	k := accounts.must(201, "POST", "/users/"+uid+"/ssh-keys", map[string]any{"public_key": line, "from": []string{"192.0.2.0/24"}})
	kid := k["id"].(string)
	if k["comment"] != "agent@build-01" || k["type"] != "ssh-ed25519" || k["suspended"] != false ||
		!strings.HasPrefix(k["fingerprint"].(string), "SHA256:") || k["user_login"] != strings.ToLower(login) {
		t.Fatalf("key = %v", k)
	}
	accounts.expectErr(409, "key_exists", "POST", "/users/"+uid+"/ssh-keys", map[string]any{"public_key": line})
	if ks := ro.must(200, "GET", "/users/"+uid+"/ssh-keys", nil)["ssh_keys"].([]any); len(ks) != 1 {
		t.Fatalf("keys = %v", ks)
	}
	u := accounts.must(200, "PATCH", "/users/"+uid+"/ssh-keys/"+kid, map[string]any{"comment": "Déploiement", "from": []string{"192.0.2.0/24", "2001:db8::/32"}})
	if u["comment"] != "Déploiement" || len(u["from"].([]any)) != 2 {
		t.Fatalf("update = %v", u)
	}
	accounts.expectErr(404, "not_found", "PATCH", "/users/"+uid+"/ssh-keys/00000000-0000-0000-0000-000000000000", map[string]any{"comment": "x"})

	// What the servers get: the line with its from= option.
	ak, err := env.server.sshkeys.AuthorizedKeys(ctx)
	if err != nil || len(ak) != 1 || ak[0].User != strings.ToLower(login) ||
		!strings.HasPrefix(ak[0].Keys[0], `from="192.0.2.0/24,2001:db8::/32" ssh-ed25519 `) {
		t.Fatalf("authorized = %+v, %v", ak, err)
	}

	// Disabled: suspended, not sent; enabled again: sent again.
	admin.must(200, "PATCH", "/users/"+uid, map[string]any{"enabled": false})
	if ks := admin.must(200, "GET", "/users/"+uid+"/ssh-keys", nil)["ssh_keys"].([]any); ks[0].(map[string]any)["suspended"] != true {
		t.Fatalf("after disable = %v", ks)
	}
	if ak, _ := env.server.sshkeys.AuthorizedKeys(ctx); len(ak) != 0 {
		t.Fatalf("suspended key sent: %+v", ak)
	}
	admin.must(200, "PATCH", "/users/"+uid, map[string]any{"enabled": true})
	if ak, _ := env.server.sshkeys.AuthorizedKeys(ctx); len(ak) != 1 {
		t.Fatalf("restored key not sent: %+v", ak)
	}

	// The account's own keys, from Mon espace.
	me := env.browserClient()
	me.expectErr(401, "unauthorized", "GET", "/account/ssh-keys", nil)
	me.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": temp})
	if b := me.must(200, "POST", "/sign-in/password", map[string]string{"current_password": temp, "new_password": "Nouveau-passw0rd-SSH"}); b["stage"] != sso.StageFull {
		t.Fatalf("stage = %v", b)
	}
	if ks := me.must(200, "GET", "/account/ssh-keys", nil)["ssh_keys"].([]any); len(ks) != 1 {
		t.Fatalf("account keys = %v", ks)
	}
	mine := me.must(201, "POST", "/account/ssh-keys", map[string]any{"public_key": publicKeyLine(t, "portable"), "comment": "Portable"})
	mid := mine["id"].(string)
	me.must(200, "PATCH", "/account/ssh-keys/"+mid, map[string]any{"from": []string{"198.51.100.0/24"}})
	// Another account's key is not reachable from here.
	me.expectErr(404, "not_found", "DELETE", "/account/ssh-keys/00000000-0000-0000-0000-000000000000", nil)
	me.must(204, "DELETE", "/account/ssh-keys/"+mid, nil)
	me.expectErr(404, "not_found", "DELETE", "/account/ssh-keys/"+mid, nil)

	// An administrator's account: only whoever manages administrators adds
	// keys to it; anyone with users.write may remove one.
	var daID string
	for _, x := range admin.must(200, "GET", "/groups", nil)["groups"].([]any) {
		if x := x.(map[string]any); strings.EqualFold(x["name"].(string), "Domain Admins") {
			daID = x["id"].(string)
		}
	}
	admin.must(200, "POST", "/groups/"+daID+"/members", map[string]any{"add": []string{user["dn"].(string)}})
	t.Cleanup(func() {
		admin.do("POST", "/groups/"+daID+"/members", map[string]any{"remove": []string{user["dn"].(string)}})
	})
	accounts.expectErr(403, "privilege_escalation", "POST", "/users/"+uid+"/ssh-keys", map[string]any{"public_key": publicKeyLine(t, "")})
	accounts.expectErr(403, "privilege_escalation", "PATCH", "/users/"+uid+"/ssh-keys/"+kid, map[string]any{"from": []string{}})
	admin.must(201, "POST", "/users/"+uid+"/ssh-keys", map[string]any{"public_key": publicKeyLine(t, "")})
	accounts.must(204, "DELETE", "/users/"+uid+"/ssh-keys/"+kid, nil)

	// Deleted with the account.
	admin.must(204, "DELETE", "/users/"+uid, nil)
	var left int
	if err := env.pool.QueryRow(ctx, `SELECT count(*) FROM user_ssh_keys WHERE user_id::text = $1`, uid).Scan(&left); err != nil || left != 0 {
		t.Fatalf("keys left: %d %v", left, err)
	}

	// Audit.
	for _, action := range []string{"ssh_keys.add", "ssh_keys.update", "ssh_keys.delete", "ssh_keys.suspend_all", "ssh_keys.restore_all", "ssh_keys.delete_all"} {
		var n int
		if err := env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = $1`, action).Scan(&n); err != nil || n == 0 {
			t.Errorf("audit %s: %d %v", action, n, err)
		}
	}
}
