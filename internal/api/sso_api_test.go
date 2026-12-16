package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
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
	if codes2 := strs(u.must(200, "POST", "/account/recovery-codes", nil)["recovery_codes"]); len(codes2) != len(codes) || codes2[0] == codes[0] {
		t.Errorf("new recovery codes = %v", codes2)
	} else {
		codes = codes2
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

	// Administrators: sessions and second factor of a user.
	us := admin.must(200, "GET", "/users/"+uid+"/sso", nil)
	if us["mfa"].(map[string]any)["totp"] != true || len(us["sessions"].([]any)) != 1 {
		t.Fatalf("user sso = %v", us)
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
	testSSOApps(t, env, admin, ro, login, newPass)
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
	u.expectErr(409, "console_mfa", "POST", "/account/recovery-codes", nil)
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
func testSSOApps(t *testing.T, env *testEnv, admin, ro *client, login, password string) {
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
	br.must(200, "POST", "/sign-in/totp/confirm", map[string]string{"code": auth.GenerateTOTP(totpOf(t, setup), time.Now())})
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
	br.must(200, "POST", "/sign-in/logout", map[string]string{"challenge": logout})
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

	admin.must(204, "DELETE", "/sso/clients/"+sid, nil)
	admin.must(204, "DELETE", "/sso/clients/"+id, nil)
	admin.expectErr(404, "not_found", "GET", "/sso/clients/"+id, nil)
	for _, a := range []string{"sso.client.create", "sso.client.update", "sso.client.secret", "sso.client.delete"} {
		if ev := admin.must(200, "GET", "/audit?action="+a, nil)["events"].([]any); len(ev) == 0 {
			t.Errorf("no %s audit entry", a)
		}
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
