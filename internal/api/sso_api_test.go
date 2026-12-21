package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/sso"
	"github.com/dpnac/libreds/internal/testdb"
)

const ssoIssuer = "https://sso.example.test"

// useSSO plugs the single sign-on into the test server, on the directory
// in use. With LIBREDS_TEST_HYDRA, Hydra runs (tables in a throw-away
// schema) and its public endpoints are served; withHydra tells.
func (e *testEnv) useSSO() (withHydra bool) {
	e.t.Helper()
	box, err := secretbox.New(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		e.t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var r *sso.Runner
	if bin := os.Getenv("LIBREDS_TEST_HYDRA"); bin != "" {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		schema := "hydra_api_" + hex.EncodeToString(b)
		dsn, err := sso.HydraDSN(os.Getenv(testdb.EnvVar))
		if err != nil {
			e.t.Fatal(err)
		}
		dsn = strings.Replace(dsn, "search_path="+sso.Schema, "search_path="+schema, 1)
		e.t.Cleanup(func() { _, _ = e.pool.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE") })
		sockDir, err := os.MkdirTemp("", "hyd")
		if err != nil {
			e.t.Fatal(err)
		}
		e.t.Cleanup(func() { os.RemoveAll(sockDir) })
		r = &sso.Runner{Binary: bin, Dir: sockDir, DSN: dsn, Schema: schema, Log: log}
	}
	s := sso.New(e.pool, box, r, e.server.dir, log)
	s.SetLinkedMFA(e.server.auth)
	e.server.sso = s
	e.server.dir.SetSessionRevoker(s)
	if r != nil {
		ready := make(chan struct{}, 1)
		r.OnReady = func(ctx context.Context) {
			s.Reconcile(ctx)
			select {
			case ready <- struct{}{}:
			default:
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); r.Run(ctx) }()
		e.t.Cleanup(func() { cancel(); <-done })
		e.server.ssoProxy = r.Proxy()
		e.hydraReady = ready
	}
	e.srv.Config.Handler = e.server.Handler()
	return r != nil
}

// waitHydra waits until Hydra answers (after the SSO is enabled).
func (e *testEnv) waitHydra() {
	e.t.Helper()
	select {
	case <-e.hydraReady:
	case <-time.After(90 * time.Second):
		e.t.Fatal("Hydra did not start")
	}
}

// browserClient reaches every host name at the test server: the issuer's
// pages and the API, as a browser on the SSO's name would.
func (e *testEnv) browserClient() *client {
	jar, _ := cookiejar.New(nil)
	addr := e.srv.Listener.Addr().String()
	return &client{env: e, base: ssoIssuer, hc: &http.Client{
		Jar: jar,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test server certificate.
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       20 * time.Second,
	}}
}

// follow requests u and follows the redirects through Hydra until one
// leaves it (a sign-in page or the application).
func (c *client) follow(u string) *url.URL {
	c.env.t.Helper()
	for range 10 {
		resp, err := c.hc.Get(u)
		if err != nil {
			c.env.t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
			c.env.t.Fatalf("GET %s: %d %s", u, resp.StatusCode, body)
		}
		loc, err := resp.Request.URL.Parse(resp.Header.Get("Location"))
		if err != nil {
			c.env.t.Fatal(err)
		}
		if loc.Host != "sso.example.test" || !sso.PublicPath(loc.Path) {
			return loc
		}
		u = loc.String()
	}
	c.env.t.Fatal("too many redirects")
	return nil
}

func totpOf(t *testing.T, setup map[string]any) []byte {
	t.Helper()
	secret, err := auth.DecodeTOTPSecret(setup["secret"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

func strs(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func TestSSODisabledAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	if b := admin.must(200, "GET", "/sign-in", nil); b["enabled"] != false || b["domain"] != "entreprise.lan" {
		t.Fatalf("status = %v", b)
	}
	admin.expectErr(409, "sso_disabled", "GET", "/sso/settings", nil)
	admin.expectErr(409, "sso_disabled", "GET", "/sso/clients", nil)
	c := env.client()
	c.expectErr(409, "sso_disabled", "POST", "/sign-in", map[string]string{"username": "x", "password": "y"})
	c.expectErr(401, "unauthorized", "GET", "/account", nil)
	c.expectErr(401, "unauthorized", "GET", "/sign-in/session", nil)
}

func TestSSOAPI(t *testing.T) {
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	withHydra := env.useSSO()
	// The issuer's name is restricted to the single sign-on: the sign-in
	// through Hydra below goes through that filter.
	env.server.ssoHosts = &ssoHostCache{load: func(context.Context) (map[string]bool, error) {
		return map[string]bool{"sso.example.test": true}, nil
	}}

	// A directory user with a temporary password.
	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Emma", "family_name": "Moreau"})
	user := cu["user"].(map[string]any)
	uid, login, temp := user["id"].(string), user["login"].(string), cu["password"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })

	// Settings: off by default, audited, read-only administrators read.
	if b := admin.must(200, "GET", "/sso/settings", nil); b["enabled"] != false {
		t.Fatalf("settings = %v", b)
	}
	if f := fields(t, admin.do("PUT", "/sso/settings", map[string]any{"enabled": true, "issuer": "http://sso.example.test"})); f["issuer"] == "" {
		t.Errorf("http issuer: %v", f)
	}
	st := admin.must(200, "PUT", "/sso/settings", map[string]any{"enabled": true, "issuer": ssoIssuer + "/", "require_mfa": true, "session_hours": 8})
	if st["issuer"] != ssoIssuer || st["enabled"] != true {
		t.Fatalf("settings = %v", st)
	}
	if strings.Contains(admin.do("GET", "/audit?action=sso.settings", nil).raw, "secret") {
		t.Error("SSO secrets in the audit log")
	}
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	roSecret, roCodes := ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/sso/settings", nil)
	ro.must(200, "GET", "/sso/clients", nil)
	ro.expectErr(403, "forbidden", "PUT", "/sso/settings", map[string]any{"enabled": false})
	ro.expectErr(403, "forbidden", "POST", "/sso/clients", map[string]any{"name": "x", "kind": "web"})
	ro.expectErr(403, "forbidden", "DELETE", "/users/"+uid+"/sso/sessions", nil)
	ro.expectErr(403, "forbidden", "DELETE", "/users/"+uid+"/sso/mfa", nil)
	if b := ro.must(200, "GET", "/sign-in", nil); b["enabled"] != true {
		t.Fatalf("status = %v", b)
	}
	testServiceOUs(t, env, admin, ro)

	// Sign-in: temporary password, then the authenticator app.
	u := env.client()
	u.expectErr(401, "invalid_credentials", "POST", "/sign-in", map[string]string{"username": login, "password": "Mauvais-passw0rd"})
	u.expectErr(401, "invalid_credentials", "POST", "/sign-in", map[string]string{"username": "inconnu.x", "password": temp})
	if b := u.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": temp}); b["stage"] != sso.StagePassword {
		t.Fatalf("stage = %v", b)
	}
	if b := u.must(200, "GET", "/sign-in/session", nil); b["login"] != login || b["stage"] != sso.StagePassword {
		t.Fatalf("session = %v", b)
	}
	u.expectErr(403, "stage_required", "GET", "/account", nil)
	u.expectErr(403, "stage_required", "POST", "/sign-in/totp", nil)
	const newPass = "Nouveau-passw0rd-SSO"
	u.expectErr(422, "invalid_current_password", "POST", "/sign-in/password", map[string]string{"current_password": "Mauvais-passw0rd", "new_password": newPass})
	if b := u.must(200, "POST", "/sign-in/password", map[string]string{"current_password": temp, "new_password": newPass}); b["stage"] != sso.StageEnroll {
		t.Fatalf("after password = %v", b)
	}
	setup := u.must(200, "POST", "/sign-in/totp", nil)
	if !strings.HasPrefix(setup["uri"].(string), "otpauth://totp/") {
		t.Fatalf("setup = %v", setup)
	}
	secret := totpOf(t, setup)
	u.expectErr(401, "invalid_code", "POST", "/sign-in/totp/confirm", map[string]string{"code": "000000"})
	b := u.must(200, "POST", "/sign-in/totp/confirm", map[string]string{"code": auth.GenerateTOTP(secret, time.Now())})
	codes := strs(b["recovery_codes"])
	if b["stage"] != sso.StageFull || len(codes) == 0 {
		t.Fatalf("confirm = %v", b)
	}

	// Mon espace.
	acc := u.must(200, "GET", "/account", nil)
	if acc["user"].(map[string]any)["login"] != login || acc["mfa"].(map[string]any)["totp"] != true {
		t.Fatalf("account = %v", acc)
	}
	if apps := u.must(200, "GET", "/account/apps", nil)["apps"].([]any); len(apps) != 0 {
		t.Errorf("apps = %v", apps)
	}
	// Changing the second factor needs a code of the current one, not
	// only the open session.
	u.expectErr(400, "invalid_json", "POST", "/account/recovery-codes", nil)
	u.expectErr(422, "invalid_current_code", "POST", "/account/recovery-codes", map[string]string{"current_code": ""})
	u.expectErr(422, "invalid_current_code", "POST", "/account/recovery-codes", map[string]string{"current_code": "AAAA-BBBB-CCCC"})
	if codes2 := strs(u.must(200, "POST", "/account/recovery-codes", map[string]string{"current_code": codes[len(codes)-1]})["recovery_codes"]); len(codes2) != len(codes) || codes2[0] == codes[0] {
		t.Errorf("new recovery codes = %v", codes2)
	} else {
		codes = codes2
	}
	u.expectErr(422, "invalid_current_code", "POST", "/sign-in/totp", nil)
	u.expectErr(422, "invalid_current_code", "POST", "/sign-in/totp", map[string]string{"current_code": "000000"})
	if r := u.must(200, "POST", "/sign-in/totp", map[string]string{"current_code": codes[len(codes)-1]}); r["uri"] == nil {
		t.Errorf("replace the app = %v", r)
	}
	ap := u.must(201, "POST", "/account/app-passwords", map[string]any{"name": "Messagerie du téléphone", "usages": []string{"imap", "smtp"}})
	if !strings.HasPrefix(ap["password"].(string), "lds_app_") {
		t.Fatalf("app password = %v", ap)
	}
	apID := ap["app_password"].(map[string]any)["id"].(string)
	if ps := u.must(200, "GET", "/account/app-passwords", nil)["app_passwords"].([]any); len(ps) != 1 {
		t.Errorf("app passwords = %v", ps)
	}
	u.must(204, "DELETE", "/account/app-passwords/"+apID, nil)
	u.expectErr(404, "not_found", "DELETE", "/account/app-passwords/"+apID, nil)

	// A second session: the second factor first (a recovery code).
	u2 := env.client()
	if b := u2.must(200, "POST", "/sign-in", map[string]string{"username": login + "@entreprise.lan", "password": newPass}); b["stage"] != sso.StageMFA {
		t.Fatalf("second sign-in = %v", b)
	}
	u2.expectErr(403, "stage_required", "GET", "/account/sessions", nil)
	u2.expectErr(401, "invalid_code", "POST", "/sign-in/mfa", map[string]string{"code": "000000"})
	if b := u2.must(200, "POST", "/sign-in/mfa", map[string]string{"code": codes[0]}); b["stage"] != sso.StageFull {
		t.Fatalf("mfa = %v", b)
	}
	testSignInLog(t, env, admin, ro, uid, login)
	sessions := u.must(200, "GET", "/account/sessions", nil)["sessions"].([]any)
	if len(sessions) != 2 {
		t.Fatalf("sessions = %v", sessions)
	}
	var other string
	for _, s := range sessions {
		if m := s.(map[string]any); m["current"] != true {
			other = m["id"].(string)
		}
	}
	u.must(204, "DELETE", "/account/sessions/"+other, nil)
	u2.expectErr(401, "unauthorized", "GET", "/account", nil)
	u2.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": newPass})
	u2.must(200, "POST", "/sign-in/mfa", map[string]string{"code": codes[1]})
	if b := u.must(200, "POST", "/account/sessions/revoke-others", nil); b["revoked"] != float64(1) {
		t.Fatalf("revoke others = %v", b)
	}
	u2.expectErr(401, "unauthorized", "GET", "/account", nil)

	// Wrong codes count against the user, whatever the session: a right
	// password does not clear them, the 5th in a row ends the pending
	// sign-in, 10 lock the second factor (audit item 6).
	wrong := map[string]string{"code": "000000"}
	signIn := func() {
		t.Helper()
		if b := u2.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": newPass}); b["stage"] != sso.StageMFA {
			t.Fatalf("sign-in = %v", b)
		}
	}
	for range 2 {
		signIn()
		for range auth.MFASessionTries - 1 {
			u2.expectErr(401, "invalid_code", "POST", "/sign-in/mfa", wrong)
		}
		u2.expectErr(401, "too_many_codes", "POST", "/sign-in/mfa", wrong)
		u2.expectErr(401, "unauthorized", "GET", "/sign-in/session", nil)
	}
	signIn()
	u2.expectErr(401, "too_many_codes", "POST", "/sign-in/mfa", map[string]string{"code": codes[2]})
	if _, err := env.pool.Exec(context.Background(), `UPDATE user_mfa SET locked_until = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	signIn()
	u2.must(200, "POST", "/sign-in/mfa", map[string]string{"code": codes[2]})
	var failures int
	if err := env.pool.QueryRow(context.Background(), `SELECT failures FROM user_mfa`).Scan(&failures); err != nil || failures != 0 {
		t.Fatalf("failures = %d, %v", failures, err)
	}
	u2.must(204, "POST", "/sign-in/sign-out", nil)

	// Administrators: sessions and second factor of a user.
	us := admin.must(200, "GET", "/users/"+uid+"/sso", nil)
	if us["mfa"].(map[string]any)["totp"] != true || len(us["sessions"].([]any)) != 1 {
		t.Fatalf("user sso = %v", us)
	}
	// The console reads app_names: always a list.
	if names, ok := us["sessions"].([]any)[0].(map[string]any)["app_names"].([]any); !ok || names == nil {
		t.Fatalf("user sso sessions = %v", us["sessions"])
	}
	if b := admin.must(200, "DELETE", "/users/"+uid+"/sso/sessions", nil); b["revoked"] != float64(1) {
		t.Fatalf("revoke = %v", b)
	}
	u.expectErr(401, "unauthorized", "GET", "/account", nil)
	admin.must(204, "DELETE", "/users/"+uid+"/sso/mfa", nil)
	if b := u.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": newPass}); b["stage"] != sso.StageEnroll {
		t.Fatalf("after MFA reset = %v", b)
	}
	u.must(204, "POST", "/sign-in/sign-out", nil)
	u.expectErr(401, "unauthorized", "GET", "/sign-in/session", nil)

	testLinkedAdminMFA(t, env, admin, u, uid, login, newPass, roSecret, roCodes)
	for _, a := range []string{"sso.settings", "sso.sign_in", "user.mfa.enable", "user.mfa.recovery_codes", "user.mfa.reset",
		"sso.session.revoke", "sso.session.revoke_others", "sso.session.revoke_all", "users.password.change"} {
		if ev := admin.must(200, "GET", "/audit?action="+a, nil)["events"].([]any); len(ev) == 0 {
			t.Errorf("no %s audit entry", a)
		}
	}

	if !withHydra {
		admin.expectErr(503, "sso_unavailable", "POST", "/sso/clients", map[string]any{"name": "Wiki", "kind": "web", "redirect_uris": []string{"https://wiki.example.test/cb"}})
		admin.expectErr(404, "not_found", "GET", "/sso/clients/wiki", nil)
		t.Skip("LIBREDS_TEST_HYDRA not set: applications and OpenID Connect flows not tested")
	}
	env.waitHydra()
	testSSOApps(t, env, admin, ro, uid, login, newPass)
}

// testLinkedAdminMFA covers a console administrator mirrored in the
// directory (here the read-only administrator, linked to the test user):
// the single sign-on asks for the console's authenticator app or one of
// its recovery codes, with the console's replay protection, and the
// user's own second factor cannot be set up or changed.
func testLinkedAdminMFA(t *testing.T, env *testEnv, admin, u *client, uid, login, password string, secret []byte, codes []string) {
	t.Helper()
	ctx := context.Background()
	link := func(guid string, disabled bool) {
		t.Helper()
		if _, err := env.pool.Exec(ctx, `UPDATE accounts SET directory_guid = $1, disabled = $2 WHERE username = 'lecture1'`, guid, disabled); err != nil {
			t.Fatal(err)
		}
	}
	link(uid, false)

	// No enrollment: the console's authenticator app is asked for.
	if b := u.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": password}); b["stage"] != sso.StageMFA {
		t.Fatalf("linked sign-in = %v", b)
	}
	u.expectErr(403, "stage_required", "POST", "/sign-in/totp", nil)
	code := auth.GenerateTOTP(secret, time.Now().Add(30*time.Second))
	if b := u.must(200, "POST", "/sign-in/mfa", map[string]string{"code": code}); b["stage"] != sso.StageFull {
		t.Fatalf("linked mfa = %v", b)
	}
	acc := u.must(200, "GET", "/account", nil)["mfa"].(map[string]any)
	if acc["console"] != true || acc["totp"] != true || acc["recovery_codes"] != float64(len(codes)) {
		t.Fatalf("linked account mfa = %v", acc)
	}
	u.expectErr(409, "console_mfa", "POST", "/sign-in/totp", nil)
	u.expectErr(409, "console_mfa", "POST", "/account/recovery-codes", map[string]string{"current_code": "123456"})
	if m := admin.must(200, "GET", "/users/"+uid+"/sso", nil)["mfa"].(map[string]any); m["console"] != true {
		t.Fatalf("user sso mfa = %v", m)
	}
	u.must(204, "POST", "/sign-in/sign-out", nil)

	// The code was used: not again, here or in the console.
	u.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": password})
	u.expectErr(401, "invalid_code", "POST", "/sign-in/mfa", map[string]string{"code": code})
	c := env.client()
	c.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": "Lecture-passw0rd"})
	c.expectErr(401, "invalid_code", "POST", "/auth/mfa", map[string]string{"code": code})

	// A console recovery code is used once.
	if b := u.must(200, "POST", "/sign-in/mfa", map[string]string{"code": codes[0]}); b["stage"] != sso.StageFull {
		t.Fatalf("recovery code = %v", b)
	}
	if acc := u.must(200, "GET", "/account", nil)["mfa"].(map[string]any); acc["recovery_codes"] != float64(len(codes)-1) {
		t.Fatalf("recovery codes left = %v", acc)
	}
	u.must(204, "POST", "/sign-in/sign-out", nil)
	u.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": password})
	u.expectErr(401, "invalid_code", "POST", "/sign-in/mfa", map[string]string{"code": codes[0]})
	c.expectErr(401, "invalid_code", "POST", "/auth/mfa", map[string]string{"code": codes[0]})
	u.must(204, "POST", "/sign-in/sign-out", nil)

	// Wrong codes in the single sign-on count against the console account.
	if _, err := env.pool.Exec(ctx, `UPDATE accounts SET mfa_failures = 0 WHERE username = 'lecture1'`); err != nil {
		t.Fatal(err)
	}
	u.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": password})
	for range auth.MFASessionTries - 1 {
		u.expectErr(401, "invalid_code", "POST", "/sign-in/mfa", map[string]string{"code": "000000"})
	}
	u.expectErr(401, "too_many_codes", "POST", "/sign-in/mfa", map[string]string{"code": "000000"})
	var failures int
	if err := env.pool.QueryRow(ctx, `SELECT mfa_failures FROM accounts WHERE username = 'lecture1'`).Scan(&failures); err != nil || failures != auth.MFASessionTries {
		t.Fatalf("console account failures = %d, %v", failures, err)
	}
	if _, err := env.pool.Exec(ctx, `UPDATE accounts SET mfa_failures = 0 WHERE username = 'lecture1'`); err != nil {
		t.Fatal(err)
	}

	// A disabled console account no longer stands for the user's factor.
	link(uid, true)
	if b := u.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": password}); b["stage"] != sso.StageEnroll {
		t.Fatalf("disabled console account = %v", b)
	}
	u.must(204, "POST", "/sign-in/sign-out", nil)
	link("", false)
}

// testSSOApps covers the applications, the service accounts and the
// sign-in through Hydra.
func testSSOApps(t *testing.T, env *testEnv, admin, ro *client, uid, login, password string) {
	t.Helper()
	// Applications.
	f := fields(t, admin.do("POST", "/sso/clients", map[string]any{"name": "Wiki", "kind": "web", "redirect_uris": []string{"http://wiki.example.test/cb"}}))
	if f["redirect_uris"] == "" {
		t.Errorf("http redirect accepted: %v", f)
	}
	cr := admin.must(201, "POST", "/sso/clients", map[string]any{
		"name": "Wiki", "kind": "web", "redirect_uris": []string{"https://wiki.example.test/cb"},
		"post_logout_uris": []string{"https://wiki.example.test/"}, "home_url": "https://wiki.example.test/",
	})
	app := cr["client"].(map[string]any)
	id, secret := app["id"].(string), cr["secret"].(string)
	if id != "wiki" || len(secret) < 32 {
		t.Fatalf("created = %v", cr)
	}
	if strings.Contains(admin.do("GET", "/audit?limit=200", nil).raw, secret) {
		t.Error("client secret in the audit log")
	}
	if g := admin.must(200, "GET", "/sso/clients/"+id, nil); g["secret_hint"] != secret[len(secret)-4:] {
		t.Errorf("client = %v", g)
	}
	admin.expectErr(422, "validation_failed", "PATCH", "/sso/clients/"+id, map[string]any{"kind": "spa"})
	if p := admin.must(200, "PATCH", "/sso/clients/"+id, map[string]any{"name": "Wiki interne"}); p["name"] != "Wiki interne" {
		t.Errorf("patched = %v", p)
	}

	// Groups: the application asks only for openid, profile and email
	// (like an identity broker) but receives the user's groups.
	dn := admin.must(200, "GET", "/users/"+uid, nil)["dn"].(string)
	var gids []string
	for _, name := range []string{"Test SSO Wiki", "Test SSO Autre"} {
		g := admin.must(201, "POST", "/groups", map[string]any{"name": name})
		gid := g["id"].(string)
		t.Cleanup(func() { admin.do("DELETE", "/groups/"+gid, nil) })
		admin.must(200, "POST", "/groups/"+gid+"/members", map[string]any{"add": []string{dn}})
		gids = append(gids, gid)
	}
	if f := fields(t, admin.do("PATCH", "/sso/clients/"+id, map[string]any{"groups_claim": "allowed"})); f["groups_claim"] != "allowed_groups_required" {
		t.Errorf("allowed without allowed groups: %v", f)
	}
	if f := fields(t, admin.do("PATCH", "/sso/clients/"+id, map[string]any{"groups_claim": "toujours"})); f["groups_claim"] != "invalid" {
		t.Errorf("unknown groups claim: %v", f)
	}
	if p := admin.must(200, "PATCH", "/sso/clients/"+id, map[string]any{"groups_claim": "always"}); p["groups_claim"] != "always" {
		t.Fatalf("groups claim = %v", p)
	}

	// Sign-in through Hydra: authorization code flow.
	br := env.browserClient()
	br.expectErr(404, "not_found", "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	q := url.Values{"client_id": {id}, "response_type": {"code"}, "scope": {"openid profile email"},
		"redirect_uri": {"https://wiki.example.test/cb"}, "state": {"etat-0123456789"}, "nonce": {"nonce-0123456789"}}
	loc := br.follow(ssoIssuer + "/oauth2/auth?" + q.Encode())
	challenge := loc.Query().Get("login_challenge")
	if loc.Path != sso.LoginPath || challenge == "" {
		t.Fatalf("login page = %s", loc)
	}
	if info := br.must(200, "GET", "/sign-in/login?login_challenge="+url.QueryEscape(challenge), nil); info["app"].(map[string]any)["name"] != "Wiki interne" {
		t.Fatalf("login info = %v", info)
	}
	br.expectErr(401, "unauthorized", "POST", "/sign-in/login", map[string]string{"challenge": challenge})
	br.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": password})
	setup := br.must(200, "POST", "/sign-in/totp", nil)
	brTOTP := totpOf(t, setup)
	br.must(200, "POST", "/sign-in/totp/confirm", map[string]string{"code": auth.GenerateTOTP(brTOTP, time.Now())})
	to := br.must(200, "POST", "/sign-in/login", map[string]string{"challenge": challenge})["redirect_to"].(string)
	loc = br.follow(to)
	consent := loc.Query().Get("consent_challenge")
	if loc.Path != sso.ConsentPath || consent == "" {
		t.Fatalf("consent page = %s", loc)
	}
	to = br.must(200, "POST", "/sign-in/consent", map[string]string{"challenge": consent})["redirect_to"].(string)
	loc = br.follow(to)
	code := loc.Query().Get("code")
	if loc.Host != "wiki.example.test" || code == "" || loc.Query().Get("state") != "etat-0123456789" {
		t.Fatalf("back to the application = %s", loc)
	}
	tok := tokenRequest(t, br, id, secret, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"https://wiki.example.test/cb"}})
	testClientCredentials(t, env, admin, br, id, secret)
	testSilentSignIn(t, env, admin, br, id, secret)
	testReauth(t, br, id, login, password, brTOTP)
	testAppAccessLog(t, admin, uid)
	if tok["id_token"] == nil || tok["access_token"] == nil {
		t.Fatalf("tokens = %v", tok)
	}
	// The issuer of the discovery document and of the tokens is the
	// address shown in the console, character for character.
	if iss := idTokenClaims(t, tok["id_token"].(string))["iss"]; iss != ssoIssuer {
		t.Errorf("id_token iss = %q, want %q", iss, ssoIssuer)
	}
	if d := discovery(t, br); d["issuer"] != ssoIssuer {
		t.Errorf("discovery issuer = %q, want %q", d["issuer"], ssoIssuer)
	}
	if gs := strs(idTokenClaims(t, tok["id_token"].(string))["groups"]); !slices.Contains(gs, "Test SSO Wiki") || !slices.Contains(gs, "Test SSO Autre") {
		t.Errorf("id_token groups = %v", gs)
	}
	testTokenPreview(t, admin, ro, id, uid, login, gids)
	acc := br.must(200, "GET", "/account/apps", nil)
	if apps := acc["apps"].([]any); len(apps) != 1 || apps[0].(map[string]any)["name"] != "Wiki interne" {
		t.Errorf("my apps = %v", acc)
	}

	// Logout from the application.
	loc = br.follow(ssoIssuer + "/oauth2/sessions/logout")
	logout := loc.Query().Get("logout_challenge")
	if loc.Path != sso.LogoutPath || logout == "" {
		t.Fatalf("logout page = %s", loc)
	}
	// Without an ID token, any page could have sent the browser there:
	// nothing ends before the user confirms.
	br.expectErr(409, "logout_confirmation_required", "POST", "/sign-in/logout", map[string]string{"challenge": logout})
	br.must(200, "GET", "/sign-in/session", nil)
	br.must(200, "POST", "/sign-in/logout", map[string]any{"challenge": logout, "confirm": true})
	br.expectErr(401, "unauthorized", "GET", "/sign-in/session", nil)
	br.expectErr(410, "sign_in_expired", "POST", "/sign-in/consent", map[string]string{"challenge": "inconnu"})

	// Service account: client credentials, then the LibreDS API with the
	// granted permissions only.
	f = fields(t, admin.do("POST", "/sso/clients", map[string]any{"name": "Robot", "kind": "service", "scopes": []string{"tout.faire"}}))
	if f["scopes"] == "" {
		t.Errorf("unknown scope accepted: %v", f)
	}
	sv := admin.must(201, "POST", "/sso/clients", map[string]any{"name": "Robot", "kind": "service", "scopes": []string{"sso.read"}})
	sid, ssecret := sv["client"].(map[string]any)["id"].(string), sv["secret"].(string)
	if sid != "svc-robot" {
		t.Fatalf("service account = %v", sv)
	}
	at := tokenRequest(t, br, sid, ssecret, url.Values{"grant_type": {"client_credentials"}, "scope": {"sso.read"}})["access_token"].(string)
	testTokenAuth(t, admin, br, sid, ssecret)
	testTokenGELF(t, env, admin, br, sid, ssecret)
	testEnrollScope(t, env, admin, br)
	bot := env.client()
	bot.hdr = []string{"Authorization", "Bearer " + at}
	bot.must(200, "GET", "/sso/clients", nil)
	// The same on the issuer's name, restricted to the single sign-on.
	sbot := env.browserClient()
	sbot.hdr = bot.hdr
	sbot.must(200, "GET", "/sso/clients", nil)
	sbot.expectErr(403, "forbidden", "GET", "/users", nil)
	bot.expectErr(403, "forbidden", "PUT", "/sso/settings", map[string]any{"enabled": false})
	bot.expectErr(403, "forbidden", "GET", "/users", nil)
	// A new secret ends the tokens of the old one.
	ns := admin.must(200, "POST", "/sso/clients/"+sid+"/secret", nil)["secret"].(string)
	if ns == ssecret {
		t.Fatal("secret not changed")
	}
	bot.expectErr(401, "unauthorized", "GET", "/sso/clients", nil)
	ro.expectErr(403, "forbidden", "POST", "/sso/clients/"+sid+"/secret", nil)
	ro.expectErr(403, "forbidden", "PATCH", "/sso/clients/"+id, map[string]any{"enabled": false})
	ro.expectErr(403, "forbidden", "DELETE", "/sso/clients/"+id, nil)

	if f := fields(t, admin.do("PATCH", "/sso/clients/"+sid, map[string]any{"groups_claim": "always"})); f["groups_claim"] != "not_allowed" {
		t.Errorf("service account groups claim: %v", f)
	}
	if f := fields(t, admin.do("GET", "/sso/clients/"+sid+"/token-preview?user="+url.QueryEscape(login), nil)); f["kind"] != "no_users" {
		t.Errorf("service account preview: %v", f)
	}
	admin.must(204, "DELETE", "/sso/clients/"+sid, nil)
	admin.must(204, "DELETE", "/sso/clients/"+id, nil)
	admin.expectErr(404, "not_found", "GET", "/sso/clients/"+id, nil)
	for _, a := range []string{"sso.client.create", "sso.client.update", "sso.client.secret", "sso.client.delete"} {
		if ev := admin.must(200, "GET", "/audit?action="+a, nil)["events"].([]any); len(ev) == 0 {
			t.Errorf("no %s audit entry", a)
		}
	}
}

// testEnrollScope covers a service account with devices.enroll only: it
// creates and revokes enrollment tokens, and nothing else on the devices.
func testEnrollScope(t *testing.T, env *testEnv, admin, br *client) {
	t.Helper()
	sv := admin.must(201, "POST", "/sso/clients", map[string]any{"name": "Inscription", "kind": "service", "scopes": []string{"devices.enroll"}})
	id, secret := sv["client"].(map[string]any)["id"].(string), sv["secret"].(string)
	at := tokenRequest(t, br, id, secret, url.Values{"grant_type": {"client_credentials"}, "scope": {"devices.enroll"}})["access_token"].(string)
	bot := env.client()
	bot.hdr = []string{"Authorization", "Bearer " + at}
	tr := bot.must(201, "POST", "/devices/tokens", map[string]any{"name": "Serveur inscrit par un script"})
	if v, _ := tr["value"].(string); !strings.HasPrefix(v, "lds_enr_") || tr["url"] == nil {
		t.Fatalf("token = %v", tr)
	}
	tokID := tr["token"].(map[string]any)["id"].(string)
	bot.expectErr(403, "forbidden", "GET", "/devices", nil)
	bot.expectErr(403, "forbidden", "GET", "/devices/tokens", nil)
	bot.expectErr(403, "forbidden", "DELETE", "/devices/00000000-0000-0000-0000-000000000000", nil)
	bot.expectErr(403, "forbidden", "PUT", "/devices/settings", map[string]any{"short_names": false})
	bot.must(204, "DELETE", "/devices/tokens/"+tokID, nil)
	ev := admin.must(200, "GET", "/audit?action=device_token.create", nil)["events"].([]any)
	if len(ev) == 0 || ev[0].(map[string]any)["actor_name"] != "Inscription" {
		t.Errorf("audit = %v", ev)
	}
	admin.must(204, "DELETE", "/sso/clients/"+id, nil)
}

// testTokenPreview covers the preview of an application's ID token: the
// claims of the scopes, the groups choice and whether the user may sign in.
func testTokenPreview(t *testing.T, admin, ro *client, id, uid, login string, gids []string) {
	t.Helper()
	preview := func(c *client, q string) map[string]any {
		t.Helper()
		return c.must(200, "GET", "/sso/clients/"+id+"/token-preview?"+q, nil)
	}
	p := preview(ro, "user="+url.QueryEscape(login))
	cl := p["claims"].(map[string]any)
	if p["allowed"] != true || cl["iss"] != ssoIssuer || cl["sub"] != uid || cl["preferred_username"] != login ||
		cl["email"] == nil || strs(cl["aud"])[0] != id || strings.Join(strs(p["scopes"]), " ") != "openid profile email" {
		t.Fatalf("preview = %v", p)
	}
	if gs := strs(cl["groups"]); !slices.Contains(gs, "Test SSO Wiki") || !slices.Contains(gs, "Test SSO Autre") {
		t.Errorf("preview groups = %v", gs)
	}
	// Only the application's allowed groups.
	admin.must(200, "PATCH", "/sso/clients/"+id, map[string]any{"allowed_groups": []string{gids[0]}, "groups_claim": "allowed"})
	if gs := strs(preview(admin, "user="+url.QueryEscape(login))["claims"].(map[string]any)["groups"]); len(gs) != 1 || gs[0] != "Test SSO Wiki" {
		t.Errorf("allowed groups only = %v", gs)
	}
	// Not a member of the allowed groups: not allowed.
	admin.must(200, "PATCH", "/sso/clients/"+id, map[string]any{"groups_claim": "requested", "allowed_groups": []string{"00000000-0000-0000-0000-000000000001"}})
	p = preview(admin, "user="+url.QueryEscape(login)+"&scope=openid")
	if p["allowed"] != false || p["claims"].(map[string]any)["groups"] != nil || p["claims"].(map[string]any)["email"] != nil {
		t.Errorf("preview not allowed = %v", p)
	}
	if gs := strs(preview(admin, "user="+url.QueryEscape(login)+"&scope=openid+groups")["claims"].(map[string]any)["groups"]); len(gs) < 2 {
		t.Errorf("requested groups = %v", gs)
	}
	admin.must(200, "PATCH", "/sso/clients/"+id, map[string]any{"allowed_groups": []string{}})
	if f := fields(t, admin.do("GET", "/sso/clients/"+id+"/token-preview?user=personne.inconnue", nil)); f["user"] != "not_found" {
		t.Errorf("unknown user: %v", f)
	}
	if f := fields(t, admin.do("GET", "/sso/clients/"+id+"/token-preview?user="+url.QueryEscape(login)+"&scope=openid+admin", nil)); f["scope"] != "unknown_scope" {
		t.Errorf("unknown scope: %v", f)
	}
	if f := fields(t, admin.do("GET", "/sso/clients/"+id+"/token-preview", nil)); f["user"] != "required" {
		t.Errorf("no user: %v", f)
	}
}

// tokenRequest calls Hydra's token endpoint through the console.
func tokenRequest(t *testing.T, c *client, id, secret string, form url.Values) map[string]any {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ssoIssuer+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
	res, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("token: %d %v %v", res.StatusCode, out, err)
	}
	return out
}

// testTokenAuth switches a client to client_secret_post (secret in the
// form, as some appliances send it) and back.
func testTokenAuth(t *testing.T, admin, br *client, id, secret string) {
	t.Helper()
	if c := admin.must(200, "GET", "/sso/clients/"+id, nil); c["token_auth"] != "client_secret_basic" {
		t.Errorf("default token_auth = %v", c["token_auth"])
	}
	if f := fields(t, admin.do("PATCH", "/sso/clients/"+id, map[string]any{"token_auth": "client_secret_jwt"})); f["token_auth"] != "invalid" {
		t.Errorf("unknown token_auth: %v", f)
	}
	if f := fields(t, admin.do("POST", "/sso/clients", map[string]any{"name": "Navigateur", "kind": "spa",
		"redirect_uris": []string{"https://spa.example.test/cb"}, "token_auth": "client_secret_post"})); f["token_auth"] != "not_allowed" {
		t.Errorf("browser application with a secret method: %v", f)
	}
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"sso.read"}}
	if p := admin.must(200, "PATCH", "/sso/clients/"+id, map[string]any{"token_auth": "client_secret_post"}); p["token_auth"] != "client_secret_post" {
		t.Fatalf("token_auth = %v", p)
	}
	if code, out := rawToken(t, br, id, secret, form, false); code != http.StatusOK || out["access_token"] == nil {
		t.Errorf("client_secret_post: %d %v", code, out)
	}
	if code, out := rawToken(t, br, id, secret, form, true); code != http.StatusUnauthorized || out["error"] != "invalid_client" {
		t.Errorf("basic on a post client: %d %v", code, out)
	}
	admin.must(200, "PATCH", "/sso/clients/"+id, map[string]any{"token_auth": "client_secret_basic"})
	if code, out := rawToken(t, br, id, secret, form, false); code != http.StatusUnauthorized {
		t.Errorf("post on a basic client: %d %v", code, out)
	}
}

// testTokenGELF: a client refused by the token endpoint is exported with
// the client ID it gave, never the secret.
func testTokenGELF(t *testing.T, env *testEnv, admin, br *client, id, secret string) {
	t.Helper()
	admin.must(200, "PUT", "/monitoring/gelf", map[string]any{"enabled": true, "host": "127.0.0.1", "port": 9, "streams": []string{"tokens"}})
	defer admin.must(200, "PUT", "/monitoring/gelf", map[string]any{"enabled": false})
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"sso.read"}}
	wrong := "wrong-" + secret
	if code, _ := rawToken(t, br, id, wrong, form, true); code != http.StatusUnauthorized {
		t.Fatalf("wrong secret (basic): %d", code)
	}
	if code, _ := rawToken(t, br, "svc-inconnu", wrong, form, false); code != http.StatusUnauthorized {
		t.Fatalf("unknown client (post): %d", code)
	}
	if code, out := rawToken(t, br, id, secret, form, true); code != http.StatusOK {
		t.Fatalf("right secret: %d %v", code, out)
	}
	toks := env.queued("tokens")
	if len(toks) != 2 || toks[0].Fields["client_id"] != id || toks[1].Fields["client_id"] != "svc-inconnu" ||
		toks[0].Fields["token_kind"] != "oauth_client" {
		t.Fatalf("queued = %+v", toks)
	}
	var raw string
	_ = env.pool.QueryRow(context.Background(), `SELECT string_agg(payload::text, ' ') FROM gelf_outbox`).Scan(&raw)
	if strings.Contains(raw, secret) {
		t.Fatal("client secret queued")
	}
}

// testReauth: an application asking for a fresh sign-in (prompt=login,
// max_age) is not answered with an older session (audit item 9).
func testReauth(t *testing.T, br *client, id, login, password string, totp []byte) {
	t.Helper()
	authorize := func(extra url.Values) *url.URL {
		t.Helper()
		q := url.Values{"client_id": {id}, "response_type": {"code"}, "scope": {"openid profile"},
			"redirect_uri": {"https://wiki.example.test/cb"}, "state": {"nouveau-0123"}, "nonce": {"nonce-nouveau"}}
		for k, v := range extra {
			q[k] = v
		}
		return br.follow(ssoIssuer + "/oauth2/auth?" + q.Encode())
	}
	backToApp := func(loc *url.URL) *url.URL {
		t.Helper()
		if loc.Path == sso.ConsentPath {
			loc = br.follow(br.must(200, "POST", "/sign-in/consent", map[string]string{"challenge": loc.Query().Get("consent_challenge")})["redirect_to"].(string))
		}
		if loc.Host != "wiki.example.test" {
			t.Fatalf("back to the application = %s", loc)
		}
		return loc
	}
	before := br.must(200, "GET", "/sign-in/session", nil)

	// prompt=login: the open session does not answer, a new sign-in does
	// and replaces it.
	loc := authorize(url.Values{"prompt": {"login"}})
	challenge := loc.Query().Get("login_challenge")
	if loc.Path != sso.LoginPath || challenge == "" {
		t.Fatalf("prompt=login, login = %s", loc)
	}
	br.must(200, "GET", "/sign-in/login?login_challenge="+url.QueryEscape(challenge), nil)
	br.expectErr(409, "reauth_required", "POST", "/sign-in/login", map[string]string{"challenge": challenge})
	if b := br.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": password}); b["stage"] != sso.StageMFA {
		t.Fatalf("sign-in again = %v", b)
	}
	br.must(200, "POST", "/sign-in/mfa", map[string]string{"code": auth.GenerateTOTP(totp, time.Now().Add(30*time.Second))})
	if loc = backToApp(br.follow(br.must(200, "POST", "/sign-in/login", map[string]string{"challenge": challenge})["redirect_to"].(string))); loc.Query().Get("code") == "" {
		t.Fatalf("prompt=login, back to the application = %s", loc)
	}
	if after := br.must(200, "GET", "/sign-in/session", nil); after["expires_at"] == before["expires_at"] {
		t.Fatalf("session not replaced: %v", after)
	}
	if ss := br.must(200, "GET", "/account/sessions", nil)["sessions"].([]any); len(ss) != 1 {
		t.Errorf("sessions after signing in again = %v", ss)
	}

	// max_age: a session young enough answers, an older one does not; a
	// silent request gets login_required.
	loc = authorize(url.Values{"max_age": {"3600"}})
	if loc.Path == sso.LoginPath {
		loc = br.follow(br.must(200, "POST", "/sign-in/login", map[string]string{"challenge": loc.Query().Get("login_challenge")})["redirect_to"].(string))
	}
	if loc = backToApp(loc); loc.Query().Get("code") == "" {
		t.Fatalf("max_age=3600 = %s", loc)
	}
	time.Sleep(2100 * time.Millisecond)
	loc = authorize(url.Values{"max_age": {"1"}})
	if loc.Path != sso.LoginPath {
		t.Fatalf("max_age=1, login = %s", loc)
	}
	br.expectErr(409, "reauth_required", "POST", "/sign-in/login", map[string]string{"challenge": loc.Query().Get("login_challenge")})
	loc = authorize(url.Values{"max_age": {"1"}, "prompt": {"none"}})
	if loc.Path == sso.LoginPath {
		loc = br.follow(br.must(200, "POST", "/sign-in/login", map[string]string{"challenge": loc.Query().Get("login_challenge")})["redirect_to"].(string))
	}
	if loc.Host != "wiki.example.test" || loc.Query().Get("error") != "login_required" {
		t.Fatalf("silent max_age=1 = %s", loc)
	}
}

// testSilentSignIn: an application already used asks again with
// prompt=none (no page shown to the user), as some appliances do.
func testSilentSignIn(t *testing.T, env *testEnv, admin, br *client, id, secret string) {
	t.Helper()
	q := url.Values{"client_id": {id}, "response_type": {"code"}, "scope": {"openid profile"}, "prompt": {"none"},
		"redirect_uri": {"https://wiki.example.test/cb"}, "state": {"silencieux-0123"}, "nonce": {"nonce-silencieux"}}
	loc := br.follow(ssoIssuer + "/oauth2/auth?" + q.Encode())
	challenge := loc.Query().Get("login_challenge")
	if loc.Path != sso.LoginPath || challenge == "" {
		t.Fatalf("silent sign-in, login = %s", loc)
	}
	loc = br.follow(br.must(200, "POST", "/sign-in/login", map[string]string{"challenge": challenge})["redirect_to"].(string))
	consent := loc.Query().Get("consent_challenge")
	if loc.Path != sso.ConsentPath || consent == "" {
		t.Fatalf("silent sign-in, consent = %s (error %q)", loc, loc.Query().Get("error"))
	}
	loc = br.follow(br.must(200, "POST", "/sign-in/consent", map[string]string{"challenge": consent})["redirect_to"].(string))
	code := loc.Query().Get("code")
	if loc.Host != "wiki.example.test" || code == "" || loc.Query().Get("state") != "silencieux-0123" {
		t.Fatalf("silent sign-in, back to the application = %s", loc)
	}
	if tok := tokenRequest(t, br, id, secret, url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {"https://wiki.example.test/cb"}}); tok["id_token"] == nil {
		t.Errorf("silent sign-in tokens = %v", tok)
	}

	// The session cookie is Lax (sent when an application redirects to
	// the SSO), and re-sent as such to sessions opened before.
	if r := br.do("GET", "/sign-in/session", nil); r.status != http.StatusOK || !strings.Contains(r.header.Get("Set-Cookie"), "SameSite=Lax") {
		t.Errorf("session cookie: %d %q", r.status, r.header.Get("Set-Cookie"))
	}
	silentURL := ssoIssuer + "/oauth2/auth?" + q.Encode()
	// Signed in nowhere: Hydra answers login_required to the application.
	if loc := env.browserClient().follow(silentURL); loc.Host != "wiki.example.test" || loc.Query().Get("error") != "login_required" {
		t.Errorf("silent sign-in without any session = %s", loc)
	}
	// Signed in to LibreDS (Mon espace, Kerberos…) but not to Hydra: the
	// request goes to the sign-in page, which accepts it.
	lds := sessionOnly(t, env, br)
	loc = lds.follow(silentURL)
	challenge = loc.Query().Get("login_challenge")
	if loc.Path != sso.LoginPath || challenge == "" {
		t.Fatalf("silent sign-in with a LibreDS session, login = %s", loc)
	}
	loc = lds.follow(lds.must(200, "POST", "/sign-in/login", map[string]string{"challenge": challenge})["redirect_to"].(string))
	consent = loc.Query().Get("consent_challenge")
	if loc.Path != sso.ConsentPath || consent == "" {
		t.Fatalf("silent sign-in with a LibreDS session, consent = %s", loc)
	}
	loc = lds.follow(lds.must(200, "POST", "/sign-in/consent", map[string]string{"challenge": consent})["redirect_to"].(string))
	if loc.Host != "wiki.example.test" || loc.Query().Get("code") == "" {
		t.Fatalf("silent sign-in with a LibreDS session, back to the application = %s", loc)
	}
	// An application the user may not use: an error for the application,
	// not a page.
	g := admin.must(201, "POST", "/groups", map[string]any{"name": "Test SSO Vide"})
	gid := g["id"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/groups/"+gid, nil) })
	admin.must(200, "PATCH", "/sso/clients/"+id, map[string]any{"allowed_groups": []string{gid}})
	defer admin.must(200, "PATCH", "/sso/clients/"+id, map[string]any{"allowed_groups": []string{}})
	lds = sessionOnly(t, env, br)
	loc = lds.follow(silentURL)
	challenge = loc.Query().Get("login_challenge")
	if loc.Path != sso.LoginPath || challenge == "" {
		t.Fatalf("silent sign-in, not allowed, login = %s", loc)
	}
	loc = lds.follow(lds.must(200, "POST", "/sign-in/login", map[string]string{"challenge": challenge})["redirect_to"].(string))
	if loc.Host != "wiki.example.test" || loc.Query().Get("error") != "access_denied" {
		t.Errorf("silent sign-in, not allowed = %s", loc)
	}
	// Without prompt=none, the same refusal is shown on the sign-in page.
	q2 := url.Values{}
	for k, v := range q {
		q2[k] = v
	}
	q2.Del("prompt")
	loc = lds.follow(ssoIssuer + "/oauth2/auth?" + q2.Encode())
	lds.expectErr(403, "app_not_allowed", "POST", "/sign-in/login", map[string]string{"challenge": loc.Query().Get("login_challenge")})
}

// sessionOnly returns a browser holding only the LibreDS session of br,
// without Hydra's cookies.
func sessionOnly(t *testing.T, env *testEnv, br *client) *client {
	t.Helper()
	u, _ := url.Parse(ssoIssuer)
	c := env.browserClient()
	for _, ck := range br.hc.Jar.Cookies(u) {
		if ck.Name == sso.SessionCookie {
			c.hc.Jar.SetCookies(u, []*http.Cookie{{Name: ck.Name, Value: ck.Value, Path: "/"}})
			return c
		}
	}
	t.Fatal("no LibreDS session cookie")
	return nil
}

// testClientCredentials lets a web application get a token without a
// user (appliances that check their secret this way): refused by default,
// and the token never opens the LibreDS API.
func testClientCredentials(t *testing.T, env *testEnv, admin, br *client, id, secret string) {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"}}
	if code, out := rawToken(t, br, id, secret, form, true); code != http.StatusBadRequest || out["error"] != "unauthorized_client" {
		t.Errorf("client credentials by default: %d %v", code, out)
	}
	if f := fields(t, admin.do("POST", "/sso/clients", map[string]any{"name": "Robot bis", "kind": "service",
		"scopes": []string{"sso.read"}, "client_credentials": true})); f["client_credentials"] != "not_allowed" {
		t.Errorf("client_credentials on a service account: %v", f)
	}
	if p := admin.must(200, "PATCH", "/sso/clients/"+id, map[string]any{"client_credentials": true}); p["client_credentials"] != true {
		t.Fatalf("client_credentials = %v", p)
	}
	code, out := rawToken(t, br, id, secret, form, true)
	if code != http.StatusOK || out["access_token"] == nil {
		t.Fatalf("client credentials allowed: %d %v", code, out)
	}
	if code, out := rawToken(t, br, id, "mauvais-secret", form, true); code != http.StatusUnauthorized || out["error"] != "invalid_client" {
		t.Errorf("wrong secret: %d %v", code, out)
	}
	bot := env.client()
	bot.hdr = []string{"Authorization", "Bearer " + out["access_token"].(string)}
	if r := bot.do("GET", "/sso/clients", nil); r.status != http.StatusUnauthorized {
		t.Errorf("API with an application token: %d", r.status)
	}
	admin.must(200, "PATCH", "/sso/clients/"+id, map[string]any{"client_credentials": false})
	if code, _ := rawToken(t, br, id, secret, form, true); code != http.StatusBadRequest {
		t.Errorf("client credentials after turning it off: %d", code)
	}
}

// rawToken calls the token endpoint with the secret in the Basic header
// or in the form, and returns the status and the body.
func rawToken(t *testing.T, c *client, id, secret string, form url.Values, basic bool) (int, map[string]any) {
	t.Helper()
	f := url.Values{}
	for k, v := range form {
		f[k] = v
	}
	if !basic {
		f.Set("client_id", id)
		f.Set("client_secret", secret)
	}
	req, err := http.NewRequest(http.MethodPost, ssoIssuer+"/oauth2/token", strings.NewReader(f.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		req.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
	}
	res, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// idTokenClaims decodes the payload of a JWT (not verified).
func idTokenClaims(t *testing.T, jwt string) map[string]any {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", jwt)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// discovery reads the OpenID Connect discovery document.
func discovery(t *testing.T, c *client) map[string]any {
	t.Helper()
	res, err := c.hc.Get(ssoIssuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// testServiceOUs: the accounts of a service OU never sign in to the single
// sign-on, so they are never asked to set up a second factor.
func testServiceOUs(t *testing.T, env *testEnv, admin, ro *client) {
	t.Helper()
	var rootOU, usersID string
	for _, o := range admin.must(200, "GET", "/ous", nil)["ous"].([]any) {
		o := o.(map[string]any)
		switch {
		case o["name"] == "Utilisateurs":
			rootOU = o["dn"].(string)
		case o["container"] == true && o["name"] == "Users":
			usersID = o["id"].(string)
		}
	}
	ou := admin.must(201, "POST", "/ous", map[string]any{"name": "Systeme Test", "parent": rootOU})
	ouID, ouDN := ou["id"].(string), ou["dn"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/ous/"+ouID, nil) })
	const pw = "Service-passw0rd-1"
	newUser := func(given, family, ou string) (string, string) {
		t.Helper()
		in := map[string]any{"given_name": given, "family_name": family}
		if ou != "" {
			in["ou"] = ou
		}
		u := admin.must(201, "POST", "/users", in)["user"].(map[string]any)
		id := u["id"].(string)
		t.Cleanup(func() { admin.do("DELETE", "/users/"+id, nil) })
		admin.must(200, "POST", "/users/"+id+"/password", map[string]any{"password": pw, "must_change_password": false})
		return id, u["login"].(string)
	}
	svcID, svcLogin := newUser("Sauvegarde", "Service", ouDN)
	personID, personLogin := newUser("Hugo", "Petit", "")

	// Before: asked to set up a second factor, like everyone.
	svc := env.client()
	if b := svc.must(200, "POST", "/sign-in", map[string]string{"username": svcLogin, "password": pw}); b["stage"] != sso.StageEnroll {
		t.Fatalf("before = %v", b)
	}
	person := env.client()
	if b := person.must(200, "POST", "/sign-in", map[string]string{"username": personLogin, "password": pw}); b["stage"] != sso.StageEnroll {
		t.Fatalf("person = %v", b)
	}

	if f := fields(t, admin.do("PUT", "/sso/settings", map[string]any{"service_ous": []string{usersID}})); f["service_ous"] != "invalid" {
		t.Fatalf("CN=Users as service OU: %v", f)
	}
	ro.expectErr(403, "forbidden", "PUT", "/sso/settings", map[string]any{"service_ous": []string{ouID}})
	st := admin.must(200, "PUT", "/sso/settings", map[string]any{"service_ous": []string{ouID}})
	if got, _ := st["service_ous"].([]any); len(got) != 1 || got[0] != ouID || st["require_mfa"] != true {
		t.Fatalf("settings = %v", st)
	}
	if !strings.Contains(admin.do("GET", "/audit?action=sso.settings", nil).raw, ouID) {
		t.Error("service OUs not in the audit log")
	}
	// Service accounts are flagged; their password works at once and never
	// expires, at the creation and after a reset.
	userByID := func(id string) map[string]any {
		t.Helper()
		for _, x := range admin.must(200, "GET", "/users", nil)["users"].([]any) {
			if x := x.(map[string]any); x["id"] == id {
				return x
			}
		}
		t.Fatalf("user %s not listed", id)
		return nil
	}
	if userByID(svcID)["service_account"] != true || userByID(personID)["service_account"] != nil {
		t.Fatalf("service_account: %v / %v", userByID(svcID), userByID(personID))
	}
	admin.must(200, "POST", "/users/"+svcID+"/password", map[string]any{})
	if u := userByID(svcID); u["must_change_password"] != false || u["password_never_expires"] != true {
		t.Fatalf("service account after reset = %v", u)
	}
	admin.must(200, "POST", "/users/"+svcID+"/password", map[string]any{"password": pw, "must_change_password": false})
	created := admin.must(201, "POST", "/users", map[string]any{"given_name": "Annuaire", "family_name": "Lecture", "ou": ouDN})
	cu := created["user"].(map[string]any)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+cu["id"].(string), nil) })
	if cu["service_account"] != true || cu["must_change_password"] != false || cu["password_never_expires"] != true || created["password"] == "" {
		t.Fatalf("created service account = %v", created)
	}
	// The session opened before is over; the account no longer signs in.
	svc.expectErr(401, "unauthorized", "GET", "/sign-in/session", nil)
	svc.expectErr(401, "invalid_credentials", "POST", "/sign-in", map[string]string{"username": svcLogin, "password": "Mauvais-passw0rd"})
	svc.expectErr(403, "service_account", "POST", "/sign-in", map[string]string{"username": svcLogin, "password": pw})
	// Others are not affected, until moved into the OU.
	person.must(200, "GET", "/sign-in/session", nil)
	admin.must(200, "POST", "/users/"+personID+"/move", map[string]any{"ou": ouDN})
	person.expectErr(401, "unauthorized", "GET", "/sign-in/session", nil)
	person.expectErr(403, "service_account", "POST", "/sign-in", map[string]string{"username": personLogin, "password": pw})

	if st := admin.must(200, "PUT", "/sso/settings", map[string]any{"service_ous": []string{}}); len(st["service_ous"].([]any)) != 0 {
		t.Fatalf("emptied = %v", st)
	}
	if b := svc.must(200, "POST", "/sign-in", map[string]string{"username": svcLogin, "password": pw}); b["stage"] != sso.StageEnroll {
		t.Fatalf("after = %v", b)
	}
}

// testSignInLog checks the sign-in log and the MFA overview after the
// sign-ins of TestSSOAPI: a wrong password, a wrong code, the
// authenticator app set up, a recovery code.
func testSignInLog(t *testing.T, env *testEnv, admin, ro *client, uid, login string) {
	t.Helper()
	b := ro.must(200, "GET", "/sign-ins?source=sso&account_id="+uid, nil)
	var reasons, methods []string
	for _, e := range b["sign_ins"].([]any) {
		m := e.(map[string]any)
		if m["source"] != "sso" || m["account"] != login || m["account_id"] != uid {
			t.Errorf("sign-in = %v", m)
		}
		if r, ok := m["reason"].(string); ok {
			reasons = append(reasons, r)
		}
		if m["outcome"] == "success" {
			ms := strs(m["methods"])
			if len(ms) == 0 || ms[0] != sso.MethodPassword {
				t.Errorf("success without its methods: %v", m)
			}
			methods = append(methods, ms...)
		}
	}
	for _, want := range []string{"invalid_credentials", "bad_code"} {
		if !slices.Contains(reasons, want) {
			t.Errorf("reasons = %v, want %s", reasons, want)
		}
	}
	for _, want := range []string{sso.MethodOTP, sso.MethodRecovery} {
		if !slices.Contains(methods, want) {
			t.Errorf("methods = %v, want %s", methods, want)
		}
	}
	sum := b["summary"].(map[string]any)
	if sum["success"].(float64) < 2 || sum["failure"].(float64) < 2 {
		t.Errorf("summary = %v", sum)
	}

	// The console's own sign-ins, with the method; filters.
	cs := admin.must(200, "GET", "/sign-ins?source=console&outcome=success&q="+adminUser, nil)["sign_ins"].([]any)
	if len(cs) == 0 || cs[0].(map[string]any)["account"] != adminUser || len(strs(cs[0].(map[string]any)["methods"])) != 1 {
		t.Errorf("console sign-ins = %v", cs)
	}
	for _, e := range admin.must(200, "GET", "/sign-ins?outcome=failure&limit=500", nil)["sign_ins"].([]any) {
		if e.(map[string]any)["outcome"] != "failure" {
			t.Errorf("outcome filter: %v", e)
		}
	}
	// Repeated failures of one name from one address.
	for range 3 {
		env.client().expectErr(401, "invalid_credentials", "POST", "/sign-in", map[string]string{"username": login, "password": "Encore-mauvais-1"})
	}
	rep := admin.must(200, "GET", "/sign-ins", nil)["summary"].(map[string]any)["repeated"].([]any)
	found := false
	for _, r := range rep {
		if m := r.(map[string]any); m["account"] == strings.ToLower(login) && m["failures"].(float64) >= 3 {
			found = true
		}
	}
	if !found {
		t.Errorf("repeated failures = %v", rep)
	}
	// Pages: the cursor, no summary after the first page.
	p1 := admin.must(200, "GET", "/sign-ins?limit=1", nil)
	p2 := admin.must(200, "GET", fmt.Sprintf("/sign-ins?limit=1&before=%v", p1["next_before"]), nil)
	if p2["summary"] != nil || len(p2["sign_ins"].([]any)) != 1 ||
		p2["sign_ins"].([]any)[0].(map[string]any)["id"].(float64) >= p1["sign_ins"].([]any)[0].(map[string]any)["id"].(float64) {
		t.Errorf("second page = %v", p2)
	}
	admin.expectErr(422, "validation_failed", "GET", "/sign-ins?source=radius", nil)
	admin.expectErr(422, "validation_failed", "GET", "/sign-ins?since=hier", nil)
	admin.expectErr(422, "validation_failed", "GET", "/sign-ins?limit=501", nil)

	// MFA overview: the user's app and recovery codes, the console
	// accounts for whoever may read them.
	ov := ro.must(200, "GET", "/mfa/overview", nil)
	if ov["sso_enabled"] != true || ov["require_mfa"] != true || ov["admins"] == nil {
		t.Fatalf("overview = %v", ov)
	}
	var me map[string]any
	for _, x := range ov["users"].([]any) {
		if m := x.(map[string]any); m["id"] == uid {
			me = m
		}
	}
	if me == nil || me["totp"] != true || me["recovery_codes"].(float64) < 1 || me["service"] != false || me["last_sign_in_at"] == nil {
		t.Errorf("user in the overview = %v", me)
	}
	var adm map[string]any
	for _, x := range ov["admins"].([]any) {
		if m := x.(map[string]any); m["username"] == adminUser {
			adm = m
		}
	}
	if adm == nil || adm["totp"] != true {
		t.Errorf("admin in the overview = %v", adm)
	}
	if strings.Contains(fmt.Sprint(ov), "totp_secret") {
		t.Error("secret in the overview")
	}
	// Without users.read: refused; with users.read but not admins.read:
	// no console accounts.
	dns := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "dns1", "roles": []string{"dns_admin"}})["initial_password"].(string)
	dns.must(200, "POST", "/auth/login", map[string]string{"username": "dns1", "password": pass})
	dns.enroll()
	dns.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Dns-admin-passw0rd"})
	dns.expectErr(403, "forbidden", "GET", "/mfa/overview", nil)
	dns.must(200, "GET", "/sign-ins", nil)
	hd := env.client()
	pass = admin.must(201, "POST", "/admins", map[string]any{"username": "helpdesk1", "roles": []string{"helpdesk"}})["initial_password"].(string)
	hd.must(200, "POST", "/auth/login", map[string]string{"username": "helpdesk1", "password": pass})
	hd.enroll()
	hd.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Helpdesk-passw0rd"})
	if ov := hd.must(200, "GET", "/mfa/overview", nil); ov["admins"] != nil || len(ov["users"].([]any)) == 0 {
		t.Errorf("helpdesk overview = %v", ov)
	}
}

// testAppAccessLog checks that the applications answered for a user
// are in the sign-in log: given, and refused (not in the groups).
func testAppAccessLog(t *testing.T, admin *client, uid string) {
	t.Helper()
	var ok, refused bool
	for _, e := range admin.must(200, "GET", "/sign-ins?source=app&account_id="+uid+"&limit=500", nil)["sign_ins"].([]any) {
		m := e.(map[string]any)
		if m["app_name"] != "Wiki interne" || m["app_id"] == "" {
			t.Errorf("application sign-in = %v", m)
		}
		ok = ok || m["outcome"] == "success"
		refused = refused || (m["outcome"] == "failure" && m["reason"] == "app_not_allowed")
	}
	if !ok || !refused {
		t.Errorf("application sign-ins in the log: given %v, refused %v", ok, refused)
	}
}
