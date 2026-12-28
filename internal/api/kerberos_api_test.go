package api

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	krbclient "github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/spnego"

	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/sso"
)

const ssoSPN = "HTTP/sso.example.test"

// kerberosClient signs in to the Samba test DC's KDC with a password, as
// a computer's session would.
func kerberosClient(t *testing.T, login, password string) *krbclient.Client {
	t.Helper()
	realm := strings.ToUpper(os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN"))
	cfg, err := config.NewFromString(`[libdefaults]
 default_realm = ` + realm + `
 dns_lookup_kdc = false
 dns_lookup_realm = false
 udp_preference_limit = 1
[realms]
 ` + realm + ` = {
  kdc = ` + os.Getenv("LIBREDS_TEST_SAMBA_ADDRESS") + `:88
 }
`)
	if err != nil {
		t.Fatal(err)
	}
	cl := krbclient.NewWithPassword(login, realm, password, cfg, krbclient.DisablePAFXFAST(true))
	if err := cl.Login(); err != nil {
		t.Fatalf("kinit %s: %v", login, err)
	}
	t.Cleanup(cl.Destroy)
	return cl
}

// negotiate returns an Authorization header with a ticket for the SSO.
func negotiate(t *testing.T, cl *krbclient.Client) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, ssoIssuer+apiPrefix+"/sign-in/kerberos", nil)
	if err := spnego.SetSPNEGOHeader(cl, req, ssoSPN); err != nil {
		t.Fatalf("service ticket: %v", err)
	}
	return req.Header.Get("Authorization")
}

func TestKerberosSignIn(t *testing.T) {
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	env.useSSO()
	env.server.sso.SetKerberosDirectory(func(context.Context) (sso.KerberosDirectory, error) { return env.samba, nil })
	ctx := context.Background()
	_ = env.samba.DeleteServiceAccount(ctx, sso.KerberosAccount)
	t.Cleanup(func() { _ = env.samba.DeleteServiceAccount(context.Background(), sso.KerberosAccount) })

	// Not before the SSO is on.
	admin.expectErr(409, "sso_disabled", "POST", "/sso/kerberos/configure", nil)
	admin.must(200, "PUT", "/sso/settings", map[string]any{"enabled": true, "issuer": ssoIssuer, "require_mfa": false})
	if st := admin.must(200, "GET", "/sso/kerberos", nil); st["configured"] != false || st["expected"] != ssoSPN {
		t.Fatalf("status = %v", st)
	}
	admin.expectErr(404, "not_found", "POST", "/sso/kerberos/rotate", nil)
	admin.expectErr(404, "not_found", "PUT", "/sso/kerberos", map[string]any{"enabled": true})

	// Read-only administrators read, do not change.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/sso/kerberos", nil)
	ro.expectErr(403, "forbidden", "POST", "/sso/kerberos/configure", nil)
	ro.expectErr(403, "forbidden", "DELETE", "/sso/kerberos", nil)

	// The service account: created in the directory, audited without its
	// password.
	st := admin.must(200, "POST", "/sso/kerberos/configure", nil)
	if st["enabled"] != true || st["configured"] != true || st["account"] != "LIBREDS-SSO$" || st["stale"] != false ||
		len(strs(st["spns"])) != 1 || strs(st["spns"])[0] != ssoSPN || st["kvno"].(float64) < 1 {
		t.Fatalf("configured = %v", st)
	}
	kvno := st["kvno"].(float64)
	if a := admin.do("GET", "/audit?action=sso.kerberos.configure", nil).raw; !strings.Contains(a, "LIBREDS-SSO$") || strings.Contains(a, "password") {
		t.Fatalf("audit = %s", a)
	}
	if b := env.client().must(200, "GET", "/sign-in", nil); b["kerberos"] != true {
		t.Fatalf("sign-in status = %v", b)
	}
	if hosts, err := env.server.sso.KerberosHosts(ctx); err != nil || len(hosts) != 1 || hosts[0] != "sso.example.test" {
		t.Fatalf("hosts = %v, %v", hosts, err)
	}

	// A directory user with a password of their own (a temporary
	// password gets no ticket).
	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Emma", "family_name": "Moreau"})
	user := cu["user"].(map[string]any)
	uid, login := user["id"].(string), user["login"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })
	const userPass = "Kerberos-passw0rd-SSO"
	first := env.client()
	first.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": cu["password"].(string)})
	first.must(200, "POST", "/sign-in/password", map[string]string{"current_password": cu["password"].(string), "new_password": userPass})

	// No ticket: the answer asks for one.
	b := env.browserClient()
	r := b.do("POST", "/sign-in/kerberos", nil)
	if r.status != 401 || r.errCode() != "negotiate" || r.header.Get("WWW-Authenticate") != "Negotiate" {
		t.Fatalf("without ticket = %d %v %v", r.status, r.body, r.header)
	}
	// NTLM (a computer without a ticket): refused without a new challenge.
	r = b.do("POST", "/sign-in/kerberos", nil, "Authorization", "Negotiate TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAKAGFKAAAADw==")
	if r.status != 401 || r.errCode() != "kerberos_failed" || r.header.Get("WWW-Authenticate") != "" {
		t.Fatalf("NTLM = %d %v %v", r.status, r.body, r.header)
	}

	// The session's ticket stands for the password.
	cl := kerberosClient(t, login, userPass)
	h := negotiate(t, cl)
	if r := b.do("POST", "/sign-in/kerberos", nil, "Authorization", h); r.status != 200 || r.body["stage"] != sso.StageFull {
		t.Fatalf("kerberos sign-in = %d %v", r.status, r.body)
	}
	if s := b.must(200, "GET", "/sign-in/session", nil); s["login"] != login || s["stage"] != sso.StageFull {
		t.Fatalf("session = %v", s)
	}
	// The same request again is a replay.
	if r := env.browserClient().do("POST", "/sign-in/kerberos", nil, "Authorization", h); r.status != 401 || r.errCode() != "kerberos_failed" {
		t.Fatalf("replay = %d %v", r.status, r.body)
	}

	// With an authenticator app, the second factor is still asked for.
	setup := b.must(200, "POST", "/sign-in/totp", nil)
	b.must(200, "POST", "/sign-in/totp/confirm", map[string]string{"code": auth.GenerateTOTP(totpOf(t, setup), time.Now())})
	b2 := env.browserClient()
	if r := b2.do("POST", "/sign-in/kerberos", nil, "Authorization", negotiate(t, cl)); r.status != 200 || r.body["stage"] != sso.StageMFA {
		t.Fatalf("with TOTP = %d %v", r.status, r.body)
	}
	b2.expectErr(403, "stage_required", "GET", "/account", nil)

	// A new key: tickets of the previous one stay accepted for a while,
	// new tickets use the new one.
	st = admin.must(200, "POST", "/sso/kerberos/rotate", nil)
	if st["kvno"].(float64) <= kvno {
		t.Fatalf("rotated = %v", st)
	}
	if r := env.browserClient().do("POST", "/sign-in/kerberos", nil, "Authorization", negotiate(t, cl)); r.status != 200 {
		t.Fatalf("previous key = %d %v", r.status, r.body)
	}
	if r := env.browserClient().do("POST", "/sign-in/kerberos", nil, "Authorization", negotiate(t, kerberosClient(t, login, userPass))); r.status != 200 {
		t.Fatalf("new key = %d %v", r.status, r.body)
	}

	// The other names of the single sign-on: added to the account without
	// a new key, sent to computers; a name another account holds is left
	// out and shown.
	const other = "HTTP/portail.example.test"
	const held = "HTTP/pris.example.test"
	_ = env.samba.DeleteServiceAccount(ctx, "LDS-TEST-SPN")
	if _, err := env.samba.SetServiceAccount(ctx, "LDS-TEST-SPN", "test", []string{held}, "Un-mot-de-passe-de-test-0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.samba.DeleteServiceAccount(context.Background(), "LDS-TEST-SPN") })
	env.server.sso.SetKerberosNames(func(context.Context) ([]string, error) {
		return []string{"Portail.Example.Test.", "pris.example.test", "*.example.test", "sso.example.test"}, nil
	})
	if st := admin.must(200, "GET", "/sso/kerberos", nil); len(strs(st["missing"])) != 2 {
		t.Fatalf("before sync = %v", st)
	}
	kvno = admin.must(200, "GET", "/sso/kerberos", nil)["kvno"].(float64)
	if err := env.server.sso.SyncKerberosNames(ctx); err != nil {
		t.Fatal(err)
	}
	st = admin.must(200, "GET", "/sso/kerberos", nil)
	if sp := strs(st["spns"]); len(sp) != 2 || sp[0] != ssoSPN || sp[1] != other || st["kvno"].(float64) != kvno ||
		len(strs(st["missing"])) != 0 || st["stale"] != false {
		t.Fatalf("synced = %v", st)
	}
	if tk := st["taken"].([]any); len(tk) != 1 || tk[0].(map[string]any)["principal"] != held || tk[0].(map[string]any)["holder"] != "LDS-TEST-SPN$" {
		t.Fatalf("taken = %v", st["taken"])
	}
	if hosts, err := env.server.sso.KerberosHosts(ctx); err != nil || len(hosts) != 2 || hosts[1] != "portail.example.test" {
		t.Fatalf("hosts = %v, %v", hosts, err)
	}
	if err := env.server.sso.SyncKerberosNames(ctx); err != nil {
		t.Fatal(err)
	}
	if ev := admin.must(200, "GET", "/audit?action=sso.kerberos.names", nil)["events"].([]any); len(ev) != 1 {
		t.Fatalf("names audit = %v", ev)
	}
	// A ticket for the other name signs in.
	req, _ := http.NewRequest(http.MethodPost, "https://portail.example.test"+apiPrefix+"/sign-in/kerberos", nil)
	if err := spnego.SetSPNEGOHeader(kerberosClient(t, login, userPass), req, other); err != nil {
		t.Fatalf("service ticket: %v", err)
	}
	if r := env.browserClient().do("POST", "/sign-in/kerberos", nil, "Authorization", req.Header.Get("Authorization")); r.status != 200 {
		t.Fatalf("other name = %d %v", r.status, r.body)
	}
	// A new key keeps them.
	if st := admin.must(200, "POST", "/sso/kerberos/rotate", nil); len(strs(st["spns"])) != 2 {
		t.Fatalf("rotated names = %v", st)
	}
	// Gone from the endpoints: removed from the account.
	env.server.sso.SetKerberosNames(func(context.Context) ([]string, error) { return nil, nil })
	if err := env.server.sso.SyncKerberosNames(ctx); err != nil {
		t.Fatal(err)
	}
	if sp := strs(admin.must(200, "GET", "/sso/kerberos", nil)["spns"]); len(sp) != 1 || sp[0] != ssoSPN {
		t.Fatalf("names removed = %v", sp)
	}

	// Off: refused, no longer announced nor sent to computers.
	if st := admin.must(200, "PUT", "/sso/kerberos", map[string]any{"enabled": false}); st["enabled"] != false || st["configured"] != true {
		t.Fatalf("disabled = %v", st)
	}
	env.browserClient().expectErr(409, "kerberos_disabled", "POST", "/sign-in/kerberos", nil)
	if b := env.client().must(200, "GET", "/sign-in", nil); b["kerberos"] != false {
		t.Fatalf("sign-in status = %v", b)
	}
	if hosts, err := env.server.sso.KerberosHosts(ctx); err != nil || len(hosts) != 0 {
		t.Fatalf("hosts = %v, %v", hosts, err)
	}

	// Removed: the account leaves the directory.
	admin.must(204, "DELETE", "/sso/kerberos", nil)
	if st := admin.must(200, "GET", "/sso/kerberos", nil); st["configured"] != false {
		t.Fatalf("removed = %v", st)
	}
	if _, err := env.samba.Computer(ctx, sso.KerberosAccount); err == nil {
		t.Fatal("service account kept")
	}

	// A computer of that name LibreDS did not create is never taken over.
	if _, err := env.samba.CreateComputer(ctx, sso.KerberosAccount, "", "Un-mot-de-passe-0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.samba.DeleteComputer(context.Background(), sso.KerberosAccount) })
	if f := fields(t, admin.do("POST", "/sso/kerberos/configure", nil)); f["account"] != "exists" {
		t.Fatalf("taken over: %v", f)
	}
	if err := env.samba.DeleteServiceAccount(ctx, sso.KerberosAccount); err == nil {
		t.Fatal("foreign computer deleted")
	}
	for _, a := range []string{"sso.kerberos.configure", "sso.kerberos.rotate", "sso.kerberos.enable", "sso.kerberos.delete"} {
		if ev := admin.must(200, "GET", "/audit?action="+a, nil)["events"].([]any); len(ev) == 0 {
			t.Errorf("no audit entry %s", a)
		}
	}
}
