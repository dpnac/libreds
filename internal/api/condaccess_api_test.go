package api

import (
	"slices"
	"testing"

	"github.com/dpnac/libreds/internal/sso"
)

func TestConditionalAccessAPI(t *testing.T) {
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	env.useSSO()
	admin.must(200, "PUT", "/sso/settings", map[string]any{"enabled": true, "issuer": ssoIssuer, "require_mfa": false})

	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture9", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture9", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd-9"})

	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Inès", "family_name": "Roux"})
	user := cu["user"].(map[string]any)
	uid, login, temp := user["id"].(string), user["login"].(string), cu["password"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })
	const userPass = "Nouveau-passw0rd-CA"
	me := env.browserClient()
	me.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": temp})
	me.must(200, "POST", "/sign-in/password", map[string]string{"current_password": temp, "new_password": userPass})
	signIn := func() resp {
		return env.browserClient().do("POST", "/sign-in", map[string]string{"username": login, "password": userPass})
	}

	// Networks and rules: read with sso.read, changed with policies.write.
	ro.must(200, "GET", "/policies/conditional-access", nil)
	ro.expectErr(403, "forbidden", "POST", "/policies/conditional-access/networks", map[string]any{"name": "x", "cidrs": []string{"192.0.2.0/24"}})
	if c := fieldErr(t, admin.do("POST", "/policies/conditional-access/networks", map[string]any{"name": "Local", "cidrs": []string{"localhost"}}), "cidrs.0"); c != "invalid" {
		t.Fatalf("bad range: %q", c)
	}
	loop := admin.must(201, "POST", "/policies/conditional-access/networks", map[string]any{"name": "Boucle locale", "cidrs": []string{"127.0.0.1/8", "::1"}})
	nid := loop["id"].(string)
	if got := strs(loop["cidrs"]); !slices.Equal(got, []string{"127.0.0.0/8", "::1/128"}) {
		t.Fatalf("network = %v", loop)
	}
	if c := fieldErr(t, admin.do("POST", "/policies/conditional-access/rules", map[string]any{
		"name": "x", "condition": "inside_networks", "networks": []string{"00000000-0000-0000-0000-000000000001"}, "action": "block",
	}), "networks"); c != "unknown" {
		t.Fatalf("unknown network: %q", c)
	}
	rule := admin.must(201, "POST", "/policies/conditional-access/rules", map[string]any{
		"name": "Hors des locaux", "condition": "outside_networks", "networks": []string{nid}, "action": "block", "apps": []string{sso.AppAccount},
	})
	rid := rule["id"].(string)
	if rule["state"] != "report" {
		t.Fatalf("rule = %v", rule)
	}
	ro.expectErr(403, "forbidden", "PATCH", "/policies/conditional-access/rules/"+rid, map[string]any{"state": "on"})
	admin.must(200, "PATCH", "/policies/conditional-access/rules/"+rid, map[string]any{"state": "on"})
	admin.expectErr(409, "network_in_use", "DELETE", "/policies/conditional-access/networks/"+nid, nil)
	admin.expectErr(404, "not_found", "PATCH", "/policies/conditional-access/rules/nope", map[string]any{"state": "on"})

	// The test client signs in from the loopback: inside the network.
	if r := signIn(); r.status != 200 || r.body["stage"] != sso.StageFull {
		t.Fatalf("inside = %d %v", r.status, r.body)
	}
	admin.must(200, "PATCH", "/policies/conditional-access/rules/"+rid, map[string]any{"condition": "inside_networks"})
	if r := signIn(); r.status != 403 || r.errCode() != "conditional_access_blocked" {
		t.Fatalf("blocked = %d %v", r.status, r.body)
	}
	admin.must(200, "PATCH", "/policies/conditional-access/rules/"+rid, map[string]any{"action": "smartcard"})
	if r := signIn(); r.status != 403 || r.errCode() != "certificate_required" {
		t.Fatalf("card = %d %v", r.status, r.body)
	}
	admin.must(200, "PATCH", "/policies/conditional-access/rules/"+rid, map[string]any{"action": "mfa", "condition": "always", "networks": []string{}})
	if r := signIn(); r.status != 200 || r.body["stage"] != sso.StageEnroll {
		t.Fatalf("mfa = %d %v", r.status, r.body)
	}
	admin.must(204, "DELETE", "/policies/conditional-access/networks/"+nid, nil)

	// The sign-in log shows the rules.
	var seen []string
	for _, e := range admin.must(200, "GET", "/sign-ins?source=sso&account_id="+uid, nil)["sign_ins"].([]any) {
		m := e.(map[string]any)
		ca, _ := m["conditional_access"].([]any)
		if len(ca) == 1 {
			seen = append(seen, m["outcome"].(string)+":"+ca[0].(map[string]any)["outcome"].(string))
		}
	}
	if !slices.Contains(seen, "failure:blocked") || !slices.Contains(seen, "failure:required") {
		t.Fatalf("sign-ins = %v", seen)
	}

	admin.must(204, "DELETE", "/policies/conditional-access/rules/"+rid, nil)
	b := admin.must(200, "GET", "/policies/conditional-access", nil)
	if len(b["rules"].([]any)) != 0 || len(b["networks"].([]any)) != 0 {
		t.Fatalf("left = %v", b)
	}
	for _, a := range []string{"ca_network.create", "ca_rule.create", "ca_rule.update", "ca_network.delete", "ca_rule.delete"} {
		if n := len(admin.must(200, "GET", "/audit?action="+a, nil)["events"].([]any)); n == 0 {
			t.Errorf("no %s in the audit", a)
		}
	}
}
