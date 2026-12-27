package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/sso"
	"github.com/dpnac/libreds/internal/webauthntest"
)

// passkeyCall answers the options of a ceremony with the authenticator
// (create or get) and returns the body to send back.
func passkeyCall(t *testing.T, b map[string]any, answer func([]byte) ([]byte, error), name string) map[string]any {
	t.Helper()
	opts, err := json.Marshal(b["options"])
	if err != nil {
		t.Fatal(err)
	}
	raw, err := answer(opts)
	if err != nil {
		t.Fatalf("authenticator: %v", err)
	}
	var cred map[string]any
	if err := json.Unmarshal(raw, &cred); err != nil {
		t.Fatal(err)
	}
	out := map[string]any{"ceremony": b["ceremony"], "credential": cred}
	if name != "" {
		out["name"] = name
	}
	return out
}

func TestPasskeysAPI(t *testing.T) {
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	env.useSSO()
	admin.must(200, "PUT", "/sso/settings", map[string]any{"enabled": true, "issuer": ssoIssuer, "require_mfa": true})
	ctx := context.Background()

	if b := env.client().must(200, "GET", "/sign-in", nil); b["passkeys"] != true || b["passkey_origin"] != ssoIssuer {
		t.Fatalf("status = %v", b)
	}

	// A new hire: an unknown temporary password.
	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Nina", "family_name": "Arrivee"})
	user := cu["user"].(map[string]any)
	uid, login := user["id"].(string), user["login"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })

	// The pass: users.mfa; shown once.
	ro := env.client()
	p := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture7", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture7", "password": p})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": p, "new_password": "Delegue-passw0rd-7"})
	ro.expectErr(403, "forbidden", "POST", "/users/"+uid+"/temporary-access-pass", map[string]any{"hours": 1})
	if c := fieldErr(t, admin.do("POST", "/users/"+uid+"/temporary-access-pass", map[string]any{"hours": 9}), "hours"); c != "invalid" {
		t.Fatalf("hours: %q", c)
	}
	tap := admin.must(201, "POST", "/users/"+uid+"/temporary-access-pass", map[string]any{"hours": 2})
	code, _ := tap["code"].(string)
	if len(code) != 19 || tap["active"] != true {
		t.Fatalf("pass = %v", tap)
	}
	if b := ro.must(200, "GET", "/users/"+uid+"/temporary-access-pass", nil)["pass"].(map[string]any); b["code"] != nil || b["active"] != true {
		t.Fatalf("pass state = %v", b)
	}

	// Sign in with it: stage setup, nothing else than registering.
	me := env.browserClient()
	me.expectErr(401, "invalid_tap", "POST", "/sign-in/temporary-access-pass", map[string]string{"username": login, "code": "AAAA-AAAA-AAAA-AAAA"})
	if b := me.must(200, "POST", "/sign-in/temporary-access-pass", map[string]string{"username": login, "code": code}); b["stage"] != sso.StageSetup {
		t.Fatalf("stage = %v", b)
	}
	me.expectErr(403, "stage_required", "GET", "/account", nil)
	if b := me.must(200, "GET", "/sign-in/session", nil); b["stage"] != sso.StageSetup {
		t.Fatalf("session = %v", b)
	}
	auth := &webauthntest.Authenticator{Origin: ssoIssuer}
	opts := me.must(200, "POST", "/sign-in/passkeys/options", nil)
	if pk := opts["options"].(map[string]any)["publicKey"].(map[string]any); pk["rp"].(map[string]any)["id"] != "sso.example.test" {
		t.Fatalf("options = %v", pk)
	}
	reg := me.must(201, "POST", "/sign-in/passkeys", passkeyCall(t, opts, auth.Create, "Ordinateur portable"))
	if reg["stage"] != sso.StageSetup || reg["passkey"].(map[string]any)["name"] != "Ordinateur portable" {
		t.Fatalf("registered = %v", reg)
	}

	// Then the passkey alone: no password, no code.
	me2 := env.browserClient()
	lo := me2.must(200, "POST", "/sign-in/passkey/options", nil)
	answer := passkeyCall(t, lo, auth.Get, "")
	if b := me2.must(200, "POST", "/sign-in/passkey", answer); b["stage"] != sso.StageFull {
		t.Fatalf("passkey sign-in = %v", b)
	}
	// A request is used once.
	env.browserClient().expectErr(410, "passkey_expired", "POST", "/sign-in/passkey", answer)
	list := me2.must(200, "GET", "/account/passkeys", nil)
	if ps := list["passkeys"].([]any); len(ps) != 1 || list["enabled"] != true || list["origin"] != ssoIssuer {
		t.Fatalf("account passkeys = %v", list)
	}
	pid := list["passkeys"].([]any)[0].(map[string]any)["id"].(string)
	me2.must(200, "PATCH", "/account/passkeys/"+pid, map[string]any{"name": "Portable"})
	if m := me2.must(200, "GET", "/account", nil)["mfa"].(map[string]any); m["passkeys"] != float64(1) {
		t.Fatalf("account mfa = %v", m)
	}
	// A replayed answer is refused.
	me3 := env.browserClient()
	me3.expectErr(422, "passkey_failed", "POST", "/sign-in/passkey",
		map[string]any{"ceremony": me3.must(200, "POST", "/sign-in/passkey/options", nil)["ceremony"], "credential": answer["credential"]})

	// The password then asks for the passkey as second factor.
	me4 := env.browserClient()
	if b := me4.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": cu["password"].(string)}); b["stage"] != sso.StageMFA {
		t.Fatalf("password sign-in = %v", b)
	}
	if f := me4.must(200, "GET", "/sign-in/session", nil)["factors"].(map[string]any); f["passkeys"] != float64(1) || f["totp"] != false {
		t.Fatalf("factors = %v", f)
	}
	mo := me4.must(200, "POST", "/sign-in/mfa/passkey/options", nil)
	if b := me4.must(200, "POST", "/sign-in/mfa/passkey", passkeyCall(t, mo, auth.Get, "")); b["stage"] != sso.StagePassword {
		t.Fatalf("after the passkey = %v", b)
	}

	// The administrator sees it and removes it (lost device).
	if ps := ro.must(200, "GET", "/users/"+uid+"/passkeys", nil)["passkeys"].([]any); len(ps) != 1 {
		t.Fatalf("user passkeys = %v", ps)
	}
	ro.expectErr(403, "forbidden", "DELETE", "/users/"+uid+"/passkeys/"+pid, nil)
	admin.must(204, "DELETE", "/users/"+uid+"/passkeys/"+pid, nil)
	admin.expectErr(404, "not_found", "DELETE", "/users/"+uid+"/passkeys/"+pid, nil)
	me5 := env.browserClient()
	me5.expectErr(422, "passkey_failed", "POST", "/sign-in/passkey", passkeyCall(t, me5.must(200, "POST", "/sign-in/passkey/options", nil), auth.Get, ""))

	// Revoke a pass; the pass, passkey and sign-in events are audited.
	admin.must(201, "POST", "/users/"+uid+"/temporary-access-pass", map[string]any{"hours": 1})
	admin.must(204, "DELETE", "/users/"+uid+"/temporary-access-pass", nil)
	if b := admin.must(200, "GET", "/users/"+uid+"/temporary-access-pass", nil); b["pass"] != nil {
		t.Fatalf("revoked pass = %v", b)
	}
	var actions string
	if err := env.pool.QueryRow(ctx, `
SELECT string_agg(DISTINCT action, ',' ORDER BY action) FROM audit_events
WHERE action LIKE 'user.tap.%' OR action LIKE 'user.passkey.%'`).Scan(&actions); err != nil {
		t.Fatal(err)
	}
	if actions != "user.passkey.add,user.passkey.delete,user.passkey.rename,user.tap.create,user.tap.revoke" {
		t.Fatalf("audit = %s", actions)
	}
	var methods string
	if err := env.pool.QueryRow(ctx, `
SELECT string_agg(details->>'methods', ' ' ORDER BY id) FROM audit_events
WHERE action = 'sso.sign_in' AND outcome = 'success' AND target_id = $1`, uid).Scan(&methods); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(methods, `["tap"]`) || !strings.Contains(methods, `["passkey"]`) {
		t.Fatalf("sign-in methods = %s", methods)
	}

	// Not for a disabled account.
	admin.must(200, "PATCH", "/users/"+uid, map[string]any{"enabled": false})
	admin.expectErr(409, "tap_refused", "POST", "/users/"+uid+"/temporary-access-pass", map[string]any{"hours": 1})
	admin.must(200, "PATCH", "/users/"+uid, map[string]any{"enabled": true})

	// Turned off.
	admin.must(200, "PUT", "/sso/settings", map[string]any{"passkeys": false})
	env.client().expectErr(409, "passkeys_disabled", "POST", "/sign-in/passkey/options", nil)
}
