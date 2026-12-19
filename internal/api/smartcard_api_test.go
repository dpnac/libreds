package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/dirsvc"
	"github.com/dpnac/libreds/internal/sso"
)

// cardRequest is what a card makes for its new key: a PKCS#10 request.
func cardRequest(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "PIV"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestSmartcardAPI(t *testing.T) {
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	env.useSSO()
	admin.must(200, "PUT", "/sso/settings", map[string]any{"enabled": true, "issuer": ssoIssuer, "require_mfa": false})
	anon := env.client()
	ctx := context.Background()

	// Off by default.
	if st := admin.must(200, "GET", "/smartcards/settings", nil); st["enabled"] != false || st["validity_days"].(float64) != 365 || st["ca"] != nil {
		t.Fatalf("settings = %v", st)
	}
	anon.expectErr(409, "smartcards_disabled", "POST", "/smartcards/enroll/begin", map[string]any{"code": "AAAA-BBBB-CCCC", "serial": "1"})
	anon.expectErr(401, "unauthorized", "GET", "/smartcards", nil)

	// Delegated roles: read-only reads, the helpdesk manages cards, neither
	// changes the settings.
	delegate := func(name, role string) *client {
		c := env.client()
		pass := admin.must(201, "POST", "/admins", map[string]any{"username": name, "roles": []string{role}})["initial_password"].(string)
		c.must(200, "POST", "/auth/login", map[string]string{"username": name, "password": pass})
		c.enroll()
		c.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Delegue-passw0rd-1"})
		return c
	}
	ro, hd, dev := delegate("lecture2", "read_only"), delegate("support3", "helpdesk"), delegate("parc1", "device_admin")
	ro.must(200, "GET", "/smartcards/settings", nil)
	ro.expectErr(403, "forbidden", "PUT", "/smartcards/settings", map[string]any{"enabled": true})
	hd.expectErr(403, "forbidden", "PUT", "/smartcards/settings", map[string]any{"enabled": true})
	dev.expectErr(403, "forbidden", "GET", "/smartcards", nil)

	// Enabled: the authority is created.
	if f := fields(t, admin.do("PUT", "/smartcards/settings", map[string]any{"enabled": true, "validity_days": 5})); f["validity_days"] == "" {
		t.Fatalf("fields = %v", f)
	}
	st := admin.must(200, "PUT", "/smartcards/settings", map[string]any{"enabled": true, "validity_days": 180})
	if !strings.HasPrefix(st["ca"].(string), "-----BEGIN CERTIFICATE-----") || st["validity_days"].(float64) != 180 {
		t.Fatalf("settings = %v", st)
	}
	if c := admin.must(200, "GET", "/smartcards/controllers", nil); len(c["controllers"].([]any)) != 0 {
		t.Fatalf("controllers = %v", c)
	}

	// A directory user.
	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Lucie", "family_name": "Garnier"})
	user := cu["user"].(map[string]any)
	uid, login, temp := user["id"].(string), user["login"].(string), cu["password"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })

	// The helpdesk gives a code; libreds-cli trades it for the PIV
	// secrets, then for the certificate.
	ro.expectErr(403, "forbidden", "POST", "/users/"+uid+"/smartcards/enrollments", nil)
	e := hd.must(201, "POST", "/users/"+uid+"/smartcards/enrollments", nil)
	code := e["code"].(string)
	if len(code) != 14 || e["login"] != login {
		t.Fatalf("enrollment = %v", e)
	}
	anon.expectErr(400, "invalid_code", "POST", "/smartcards/enroll/begin", map[string]any{"code": "AAAA-BBBB-CCCC", "serial": "1"})
	b := anon.must(200, "POST", "/smartcards/enroll/begin", map[string]any{"code": strings.ToLower(code), "serial": "40112233", "model": "YubiKey 5", "version": "5.4.3"})
	if b["login"] != login || len(b["puk"].(string)) != 8 || len(b["management_key"].(string)) != 48 || !strings.HasPrefix(b["secret"].(string), "lds_scs_") {
		t.Fatalf("begin = %v", b)
	}
	anon.expectErr(400, "invalid_code", "POST", "/smartcards/enroll/begin", map[string]any{"code": code, "serial": "40112233"})
	if f := fields(t, anon.do("POST", "/smartcards/enroll/issue", map[string]any{"secret": b["secret"], "csr": "pas une demande"})); f["csr"] != "invalid" {
		t.Fatalf("fields = %v", f)
	}
	is := anon.must(200, "POST", "/smartcards/enroll/issue", map[string]any{"secret": b["secret"], "csr": cardRequest(t)})
	if is["ca"] != st["ca"] || !strings.HasPrefix(is["certificate"].(string), "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("issue = %v", is)
	}
	anon.expectErr(400, "invalid_code", "POST", "/smartcards/enroll/issue", map[string]any{"secret": b["secret"], "csr": cardRequest(t)})
	cards := admin.must(200, "GET", "/users/"+uid+"/smartcards", nil)["cards"].([]any)
	card := cards[0].(map[string]any)
	cardID := card["id"].(string)
	if len(cards) != 1 || card["status"] != "active" || card["card_serial"] != "40112233" {
		t.Fatalf("cards = %v", cards)
	}
	if all := ro.must(200, "GET", "/smartcards", nil)["cards"].([]any); len(all) != 1 {
		t.Fatalf("all cards = %v", all)
	}
	// The secrets are sealed, never in the audit.
	var puk []byte
	if err := env.pool.QueryRow(ctx, `SELECT puk FROM smartcards WHERE id = $1`, cardID).Scan(&puk); err != nil || strings.Contains(string(puk), b["puk"].(string)) {
		t.Fatalf("PUK stored in clear: %v", err)
	}
	var leaks int
	if err := env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE before::text LIKE '%'||$1||'%' OR after::text LIKE '%'||$1||'%' OR after::text LIKE '%'||$2||'%'`,
		b["puk"], b["management_key"]).Scan(&leaks); err != nil || leaks != 0 {
		t.Fatalf("secrets in the audit: %d %v", leaks, err)
	}
	for _, action := range []string{"smartcard.settings_update", "smartcard.enrollment_create", "smartcard.enrollment_begin", "smartcard.issue"} {
		var n int
		if err := env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = $1`, action).Scan(&n); err != nil || n == 0 {
			t.Errorf("no audit entry %s: %v", action, err)
		}
	}

	// Suspend, resume, revoke.
	hd.must(200, "POST", "/smartcards/"+cardID+"/suspend", map[string]any{"reason": "oubliée au bureau"})
	if c := hd.must(200, "POST", "/smartcards/"+cardID+"/resume", nil); c["status"] != "active" {
		t.Fatalf("resume = %v", c)
	}
	hd.expectErr(409, "smartcard_state", "POST", "/smartcards/"+cardID+"/resume", nil)
	if f := fields(t, hd.do("POST", "/smartcards/"+cardID+"/revoke", map[string]any{"reason": "hold"})); f["reason"] != "invalid" {
		t.Fatalf("fields = %v", f)
	}
	ro.expectErr(403, "forbidden", "POST", "/smartcards/"+cardID+"/suspend", nil)
	hd.expectErr(404, "not_found", "POST", "/smartcards/00000000-0000-0000-0000-000000000000/suspend", nil)

	// An administrator's account: admins.write only.
	admin.must(200, "PATCH", "/users/"+uid, map[string]any{"description": dirsvc.LinkedAdminDescription})
	hd.expectErr(403, "privilege_escalation", "POST", "/users/"+uid+"/smartcards/enrollments", nil)
	hd.expectErr(403, "privilege_escalation", "POST", "/smartcards/"+cardID+"/suspend", nil)
	hd.expectErr(403, "privilege_escalation", "POST", "/smartcards/"+cardID+"/unblock", nil)
	admin.must(200, "PATCH", "/users/"+uid, map[string]any{"description": ""})

	// PIN unblock: a code from the helpdesk, traded once by libreds-cli for
	// the PUK and a new one, then confirmed.
	ro.expectErr(403, "forbidden", "POST", "/smartcards/"+cardID+"/unblock", nil)
	hd.expectErr(404, "not_found", "POST", "/smartcards/00000000-0000-0000-0000-000000000000/unblock", nil)
	ub := hd.must(201, "POST", "/smartcards/"+cardID+"/unblock", nil)
	if len(ub["code"].(string)) != 14 || ub["login"] != login || ub["card"] != cardID {
		t.Fatalf("unblock code = %v", ub)
	}
	anon.expectErr(400, "invalid_code", "POST", "/smartcards/enroll/begin", map[string]any{"code": ub["code"], "serial": "40112233"})
	anon.expectErr(409, "smartcard_other_card", "POST", "/smartcards/unblock/begin", map[string]any{"code": ub["code"], "serial": "40998877"})
	ubb := anon.must(200, "POST", "/smartcards/unblock/begin", map[string]any{"code": ub["code"], "serial": "40112233"})
	if ubb["puk"] != b["puk"] || len(ubb["new_puk"].(string)) != 8 || ubb["new_puk"] == b["puk"] || ubb["login"] != login {
		t.Fatalf("unblock begin = %v", ubb)
	}
	anon.expectErr(400, "invalid_code", "POST", "/smartcards/unblock/begin", map[string]any{"code": ub["code"], "serial": "40112233"})
	if f := anon.must(200, "POST", "/smartcards/unblock/finish", map[string]any{"secret": ubb["secret"]}); f["card"] != cardID || f["login"] != login {
		t.Fatalf("unblock finish = %v", f)
	}
	anon.expectErr(400, "invalid_code", "POST", "/smartcards/unblock/finish", map[string]any{"secret": ubb["secret"]})
	for _, action := range []string{"smartcard.unblock_create", "smartcard.unblock_begin", "smartcard.unblock"} {
		var n int
		if err := env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = $1 AND target_id = $2`, action, cardID).Scan(&n); err != nil || n != 1 {
			t.Errorf("audit %s = %d, %v", action, n, err)
		}
	}
	if err := env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE after::text LIKE '%'||$1||'%' OR after::text LIKE '%'||$2||'%'`,
		ubb["puk"], ubb["new_puk"]).Scan(&leaks); err != nil || leaks != 0 {
		t.Fatalf("PUK in the audit: %d %v", leaks, err)
	}

	// Mon espace: a code needs a fresh code of the second factor.
	u := env.client()
	u.expectErr(401, "unauthorized", "GET", "/account/smartcards", nil)
	u.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": temp})
	if b := u.must(200, "POST", "/sign-in/password", map[string]string{"current_password": temp, "new_password": "Nouveau-passw0rd-PIV"}); b["stage"] != sso.StageFull {
		t.Fatalf("stage = %v", b)
	}
	acc := u.must(200, "GET", "/account/smartcards", nil)
	if acc["enabled"] != true || acc["self_enroll"] != true || acc["mfa"] != false || len(acc["cards"].([]any)) != 1 {
		t.Fatalf("account = %v", acc)
	}
	u.expectErr(403, "mfa_required", "POST", "/account/smartcards/enrollments", map[string]any{"current_code": "123456"})
	setup := u.must(200, "POST", "/sign-in/totp", nil)
	secret := totpOf(t, setup)
	u.must(200, "POST", "/sign-in/totp/confirm", map[string]string{"code": auth.GenerateTOTP(secret, time.Now())})
	u.expectErr(422, "invalid_current_code", "POST", "/account/smartcards/enrollments", map[string]any{"current_code": ""})
	u.expectErr(422, "invalid_current_code", "POST", "/account/smartcards/enrollments", map[string]any{"current_code": "000000"})
	u.expectErr(404, "not_found", "POST", "/account/smartcards/enrollments", map[string]any{"current_code": "000000", "renew_card": "00000000-0000-0000-0000-000000000000"})
	ue := u.must(201, "POST", "/account/smartcards/enrollments", map[string]any{"current_code": auth.GenerateTOTP(secret, time.Now().Add(30*time.Second)), "renew_card": cardID})
	if ue["renewal"] != true {
		t.Fatalf("enrollment = %v", ue)
	}
	// Self enrollment off: refused.
	admin.must(200, "PUT", "/smartcards/settings", map[string]any{"self_enroll": false})
	u.expectErr(403, "smartcard_self_enroll", "POST", "/account/smartcards/enrollments", map[string]any{"current_code": auth.GenerateTOTP(secret, time.Now().Add(-30*time.Second))})
	admin.must(200, "PUT", "/smartcards/settings", map[string]any{"self_enroll": true})

	// Unblock from Mon espace: a fresh code of the second factor, the
	// self_unblock setting, the user's own cards.
	if acc := u.must(200, "GET", "/account/smartcards", nil); acc["self_unblock"] != true || acc["mfa"] != true {
		t.Fatalf("account = %v", acc)
	}
	u.expectErr(422, "invalid_current_code", "POST", "/account/smartcards/"+cardID+"/unblock", map[string]any{"current_code": "000000"})
	admin.must(200, "PUT", "/smartcards/settings", map[string]any{"self_unblock": false})
	if st := admin.must(200, "GET", "/smartcards/settings", nil); st["self_unblock"] != false {
		t.Fatalf("settings = %v", st)
	}
	u.expectErr(403, "smartcard_self_unblock", "POST", "/account/smartcards/"+cardID+"/unblock", map[string]any{"current_code": "000000"})
	admin.must(200, "PUT", "/smartcards/settings", map[string]any{"self_unblock": true})
	// The codes above are spent: the next one may be the current one again.
	if _, err := env.pool.Exec(ctx, `UPDATE user_mfa SET totp_last_step = 0 WHERE user_id = $1`, uid); err != nil {
		t.Fatal(err)
	}
	su := u.must(201, "POST", "/account/smartcards/"+cardID+"/unblock", map[string]any{"current_code": auth.GenerateTOTP(secret, time.Now())})
	if su["card"] != cardID || su["login"] != login {
		t.Fatalf("self unblock = %v", su)
	}
	var self bool
	if err := env.pool.QueryRow(ctx, `SELECT self FROM smartcard_enrollments WHERE id = $1`, su["id"]).Scan(&self); err != nil || !self {
		t.Fatalf("self code: %v %v", self, err)
	}

	// The user declares the card lost; another's card is unknown.
	other := admin.must(201, "POST", "/users", map[string]any{"given_name": "Paul", "family_name": "Lemaire"})["user"].(map[string]any)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+other["id"].(string), nil) })
	oe := admin.must(201, "POST", "/users/"+other["id"].(string)+"/smartcards/enrollments", nil)
	ob := anon.must(200, "POST", "/smartcards/enroll/begin", map[string]any{"code": oe["code"], "serial": "40998877"})
	oc := anon.must(200, "POST", "/smartcards/enroll/issue", map[string]any{"secret": ob["secret"], "csr": cardRequest(t)})["card"].(map[string]any)
	u.expectErr(404, "not_found", "POST", "/account/smartcards/"+oc["id"].(string)+"/revoke", nil)
	u.expectErr(404, "not_found", "POST", "/account/smartcards/"+oc["id"].(string)+"/unblock", map[string]any{"current_code": "000000"})
	if c := u.must(200, "POST", "/account/smartcards/"+cardID+"/revoke", nil); c["status"] != "revoked" || c["reason"] != "key_compromise" {
		t.Fatalf("revoke = %v", c)
	}

	// Departure: the account deleted, its cards revoked.
	admin.must(204, "DELETE", "/users/"+other["id"].(string), nil)
	var status string
	if err := env.pool.QueryRow(ctx, `SELECT status FROM smartcards WHERE id = $1`, oc["id"]).Scan(&status); err != nil || status != "revoked" {
		t.Fatalf("card of a deleted account: %q %v", status, err)
	}
}
