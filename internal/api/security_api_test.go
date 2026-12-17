package api

import (
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/sso"
)

// TestPrivilegeGuards: delegated administrators cannot reach more than
// their own permissions, and an account disabled or reset loses its
// single sign-on sessions (0.7.2).
func TestPrivilegeGuards(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	if !env.useSSO() {
		t.Skip("LIBREDS_TEST_HYDRA not set")
	}
	admin.must(200, "PUT", "/sso/settings", map[string]any{"enabled": true, "issuer": ssoIssuer + "/", "require_mfa": false, "session_hours": 8})
	env.waitHydra()

	delegate := func(name, role string) *client {
		c := env.client()
		pass := admin.must(201, "POST", "/admins", map[string]any{"username": name, "roles": []string{role}})["initial_password"].(string)
		c.must(200, "POST", "/auth/login", map[string]string{"username": name, "password": pass})
		c.enroll()
		c.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Delegue-passw0rd-1"})
		return c
	}
	apps := delegate("applis1", "app_admin")
	hd := delegate("support1", "helpdesk")

	// Service accounts: never a permission their creator lacks.
	apps.expectErr(403, "privilege_escalation", "POST", "/sso/clients", map[string]any{"name": "Robot fort", "kind": "service", "scopes": []string{"devices.secrets"}})
	weak := apps.must(201, "POST", "/sso/clients", map[string]any{"name": "Robot lecture", "kind": "service", "scopes": []string{"sso.read"}})["client"].(map[string]any)
	apps.expectErr(403, "privilege_escalation", "PATCH", "/sso/clients/"+weak["id"].(string), map[string]any{"scopes": []string{"sso.read", "users.password"}})
	apps.must(200, "PATCH", "/sso/clients/"+weak["id"].(string), map[string]any{"name": "Robot lecture SSO"})
	strong := admin.must(201, "POST", "/sso/clients", map[string]any{"name": "Robot fort", "kind": "service", "scopes": []string{"devices.secrets"}})["client"].(map[string]any)
	sid := strong["id"].(string)
	apps.expectErr(403, "privilege_escalation", "POST", "/sso/clients/"+sid+"/secret", nil)
	apps.expectErr(403, "privilege_escalation", "PATCH", "/sso/clients/"+sid, map[string]any{"name": "Robot repris"})
	apps.expectErr(403, "privilege_escalation", "DELETE", "/sso/clients/"+sid, nil)
	admin.must(200, "POST", "/sso/clients/"+sid+"/secret", nil)
	admin.must(204, "DELETE", "/sso/clients/"+sid, nil)

	// Helpdesk: ordinary accounts yes, built-in and administrators no.
	user := admin.must(201, "POST", "/users", map[string]any{"given_name": "Louis", "family_name": "Petit"})["user"].(map[string]any)
	uid, login := user["id"].(string), user["login"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })
	hd.must(200, "POST", "/users/"+uid+"/unlock", nil)
	temp := hd.must(200, "POST", "/users/"+uid+"/password", map[string]any{})["password"].(string)
	var builtinID string
	for _, u := range admin.must(200, "GET", "/users", nil)["users"].([]any) {
		if u := u.(map[string]any); u["builtin"] == true && strings.EqualFold(u["login"].(string), "administrator") {
			builtinID = u["id"].(string)
		}
	}
	if builtinID == "" {
		t.Fatal("Administrator not listed")
	}
	hd.expectErr(403, "privilege_escalation", "POST", "/users/"+builtinID+"/password", map[string]any{})
	hd.expectErr(403, "privilege_escalation", "POST", "/users/"+builtinID+"/unlock", nil)
	// An administrator through a nested group.
	g := admin.must(201, "POST", "/groups", map[string]any{"name": "Test API Admins imbriques"})
	t.Cleanup(func() { admin.do("DELETE", "/groups/"+g["id"].(string), nil) })
	admin.must(200, "POST", "/groups/"+g["id"].(string)+"/members", map[string]any{"add": []string{user["dn"].(string)}})
	var daID string
	for _, x := range admin.must(200, "GET", "/groups", nil)["groups"].([]any) {
		if x := x.(map[string]any); strings.EqualFold(x["name"].(string), "Domain Admins") {
			daID = x["id"].(string)
		}
	}
	admin.must(200, "POST", "/groups/"+daID+"/members", map[string]any{"add": []string{g["dn"].(string)}})
	removed := false
	removeDA := func() {
		if !removed {
			admin.do("POST", "/groups/"+daID+"/members", map[string]any{"remove": []string{g["dn"].(string)}})
			removed = true
		}
	}
	t.Cleanup(removeDA)
	hd.expectErr(403, "privilege_escalation", "POST", "/users/"+uid+"/password", map[string]any{})
	hd.expectErr(403, "privilege_escalation", "DELETE", "/users/"+uid+"/sso/mfa", nil)
	removeDA()

	// SSO sessions end when the account is disabled or reset.
	signIn := func(pw string) *client {
		u := env.client()
		b := u.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": pw})
		if b["stage"] == sso.StagePassword {
			b = u.must(200, "POST", "/sign-in/password", map[string]string{"current_password": pw, "new_password": "Utilisateur-passw0rd-1"})
		}
		if b["stage"] != sso.StageFull {
			t.Fatalf("stage = %v", b)
		}
		u.must(200, "GET", "/account", nil)
		return u
	}
	u := signIn(temp)
	admin.must(200, "PATCH", "/users/"+uid, map[string]any{"enabled": false})
	u.expectErr(401, "unauthorized", "GET", "/account", nil)
	admin.must(200, "PATCH", "/users/"+uid, map[string]any{"enabled": true})
	u = signIn("Utilisateur-passw0rd-1")
	pw := admin.must(200, "POST", "/users/"+uid+"/password", map[string]any{"password": "Reinit-passw0rd-2", "must_change_password": false})["password"].(string)
	u.expectErr(401, "unauthorized", "GET", "/account", nil)
	// Disabled outside LibreDS: the session is refused all the same.
	u = signIn(pw)
	if _, err := env.samba.UpdateUser(t.Context(), uid, directory.UserInput{Enabled: new(false)}); err != nil {
		t.Fatal(err)
	}
	if r := u.do("GET", "/account", nil); r.status != 401 {
		t.Fatalf("account of a user disabled in AD: %d %s", r.status, r.raw)
	}
}
