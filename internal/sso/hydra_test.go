package sso

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/testdb"
)

// startHydra runs the Hydra binary named by LIBREDS_TEST_HYDRA with its
// tables in a throw-away schema of the test database.
func startHydra(t *testing.T, pool *pgxpool.Pool, dir Directory) (*Service, *Runner) {
	t.Helper()
	bin := os.Getenv("LIBREDS_TEST_HYDRA")
	if bin == "" {
		t.Skip("LIBREDS_TEST_HYDRA not set: skipping the Hydra test")
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "hydra_test_" + hex.EncodeToString(b)
	dsn, err := HydraDSN(os.Getenv(testdb.EnvVar))
	if err != nil {
		t.Fatal(err)
	}
	dsn = strings.Replace(dsn, "search_path="+Schema, "search_path="+schema, 1)
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil {
			t.Logf("drop %s: %v", schema, err)
		}
	})
	// Unix socket paths are short: not under the test's temp dir.
	sockDir, err := os.MkdirTemp("", "hyd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	r := &Runner{Binary: bin, Dir: sockDir, DSN: dsn, Schema: schema, Log: quietLog()}
	s := newService(t, pool, r, dir)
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
	t.Cleanup(func() { cancel(); <-done })
	enable(t, s, false)
	select {
	case <-ready:
	case <-time.After(90 * time.Second):
		t.Fatal("Hydra did not start")
	}
	return s, r
}

// browser is an HTTP client that reaches the issuer (sso.example.test)
// at the test server and does not follow redirects.
func browser(t *testing.T, srv *httptest.Server) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	addr := srv.Listener.Addr().String()
	return &http.Client{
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
	}
}

// follow requests u and follows redirects through Hydra until one
// leaves it (a sign-in page or the application); it returns that URL.
func follow(t *testing.T, c *http.Client, u string) *url.URL {
	t.Helper()
	for range 10 {
		resp, err := c.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("GET %s: %d %s", u, resp.StatusCode, body)
		}
		loc, err := resp.Request.URL.Parse(resp.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if loc.Host != "sso.example.test" || !PublicPath(loc.Path) {
			return loc
		}
		u = loc.String()
	}
	t.Fatal("too many redirects")
	return nil
}

func claimsOf(t *testing.T, jwt string) map[string]any {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", jwt)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestHydra(t *testing.T) {
	pool := testdb.New(t)
	dir := newFakeDir()
	staff := directory.Group{GUID: "0b1e2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", Name: "Personnel"}
	u := dir.add("a.martin", "Mot-de-passe-1", staff)
	s, r := startHydra(t, pool, dir)
	ctx := adminCtx()

	srv := httptest.NewTLSServer(r.Proxy())
	t.Cleanup(srv.Close)
	c := browser(t, srv)

	// Discovery: the issuer is the console's address.
	resp, err := c.Get("https://sso.example.test/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var disco map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&disco)
	resp.Body.Close()
	if disco["issuer"] != "https://sso.example.test" || !slices.Contains(toStrings(disco["scopes_supported"]), "groups") {
		t.Fatalf("discovery = %v", disco)
	}

	app, secret, err := s.CreateClient(ctx, ClientInput{
		Kind: KindWeb, Name: ptr("Wiki interne"),
		RedirectURIs:   &[]string{"https://wiki.example.test/callback"},
		PostLogoutURIs: &[]string{"https://wiki.example.test/"},
		AllowedGroups:  &[]string{staff.GUID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if app.ID != "wiki-interne" || len(secret) != 32 || app.SecretHint != secret[28:] {
		t.Fatalf("client = %+v", app)
	}

	// Authorization code flow, with the sign-in pages played here.
	q := url.Values{
		"client_id": {app.ID}, "response_type": {"code"}, "scope": {"openid profile email groups offline_access"},
		"redirect_uri": {"https://wiki.example.test/callback"}, "state": {"etat-0123456789"}, "nonce": {"nonce-0123456789"},
	}
	loc := follow(t, c, "https://sso.example.test/oauth2/auth?"+q.Encode())
	if loc.Path != LoginPath {
		t.Fatalf("login redirect = %s", loc)
	}
	challenge := loc.Query().Get("login_challenge")
	if info, err := s.LoginInfo(ctx, challenge); err != nil || info.Name != "Wiki interne" {
		t.Fatalf("login info = %+v, %v", info, err)
	}
	_, sess, err := s.SignIn(ctx, "a.martin", "Mot-de-passe-1", "192.0.2.10", "test")
	if err != nil || sess.Stage != StageFull {
		t.Fatalf("sign-in = %v, %v", sess.Stage, err)
	}
	to, err := s.AcceptLogin(ctx, challenge, &sess)
	if err != nil {
		t.Fatal(err)
	}
	loc = follow(t, c, to)
	if loc.Path != ConsentPath {
		t.Fatalf("consent redirect = %s", loc)
	}
	to, _, err = s.Consent(ctx, loc.Query().Get("consent_challenge"))
	if err != nil {
		t.Fatal(err)
	}
	loc = follow(t, c, to)
	if loc.Host != "wiki.example.test" || loc.Query().Get("state") != "etat-0123456789" || loc.Query().Get("code") == "" {
		t.Fatalf("callback = %s", loc)
	}

	tok := exchange(t, c, app.ID, secret, url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {"https://wiki.example.test/callback"},
	})
	id := claimsOf(t, tok["id_token"].(string))
	if id["sub"] != u.GUID || id["email"] != "a.martin@example.test" || id["preferred_username"] != "a.martin" ||
		id["nonce"] != "nonce-0123456789" || !slices.Contains(toStrings(id["groups"]), "Personnel") {
		t.Fatalf("id token = %v", id)
	}
	// User info.
	req, _ := http.NewRequest(http.MethodGet, "https://sso.example.test/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok["access_token"].(string))
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&info)
	resp.Body.Close()
	if info["sub"] != u.GUID || info["email"] != "a.martin@example.test" {
		t.Fatalf("userinfo = %v", info)
	}
	if apps, _ := s.UserApps(ctx, u); len(apps) != 1 || apps[0].URL != "https://wiki.example.test/" {
		t.Fatalf("apps = %+v", apps)
	}

	// Silent sign-in: Hydra remembers the session, LibreDS confirms it.
	loc = follow(t, c, "https://sso.example.test/oauth2/auth?"+q.Encode())
	if loc.Path != LoginPath {
		t.Fatalf("second login redirect = %s", loc)
	}
	if to, err = s.AcceptLogin(ctx, loc.Query().Get("login_challenge"), &sess); err != nil {
		t.Fatal(err)
	}
	loc = follow(t, c, to)
	to, _, err = s.Consent(ctx, loc.Query().Get("consent_challenge"))
	if err != nil {
		t.Fatal(err)
	}
	if loc = follow(t, c, to); loc.Query().Get("code") == "" {
		t.Fatalf("second callback = %s", loc)
	}

	// Conditional access for the application: a second factor first (the
	// session goes back to set one up, then answers the same request);
	// the consent records the rules' results. Then a refusal.
	dir.add("e.roux", "Mot-de-passe-5", staff)
	rule, err := s.CreateCARule(ctx, CARuleInput{
		Name: ptr("Wiki : double authentification"), Condition: ptr(CAAlways), Action: ptr(CAMFA), Apps: &[]string{app.ID}, State: ptr(CAStateOn),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, esess, err := s.SignIn(ctx, "e.roux", "Mot-de-passe-5", "192.0.2.12", "test")
	if err != nil || esess.Stage != StageFull {
		t.Fatalf("sign-in for the rule = %v, %v", esess.Stage, err)
	}
	cca := browser(t, srv)
	loc = follow(t, cca, "https://sso.example.test/oauth2/auth?"+q.Encode())
	ech := loc.Query().Get("login_challenge")
	if _, err := s.AcceptLogin(ctx, ech, &esess); !errors.Is(err, ErrStepUp) || esess.Stage != StageEnroll || esess.Token() == "" {
		t.Fatalf("step-up = %v, stage %s", err, esess.Stage)
	}
	setup, err := s.EnrollBegin(ctx, esess, "")
	if err != nil {
		t.Fatal(err)
	}
	totp, err := auth.DecodeTOTPSecret(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnrollConfirm(ctx, &esess, auth.GenerateTOTP(totp, time.Now())); err != nil || esess.Stage != StageFull {
		t.Fatalf("enroll = %v, %v", esess.Stage, err)
	}
	if to, err = s.AcceptLogin(ctx, ech, &esess); err != nil {
		t.Fatalf("after the second factor: %v", err)
	}
	loc = follow(t, cca, to)
	if _, _, err = s.Consent(ctx, loc.Query().Get("consent_challenge")); err != nil {
		t.Fatal(err)
	}
	var caRaw string
	if err := pool.QueryRow(context.Background(), `SELECT details->'ca'->0->>'outcome' || '/' || (details->>'reason' IS NULL)::text
FROM audit_events WHERE action = 'sso.app_access' AND target_name = 'e.roux' ORDER BY id DESC LIMIT 1`).Scan(&caRaw); err != nil || caRaw != "satisfied/true" {
		t.Fatalf("access record = %q, %v", caRaw, err)
	}
	if _, err := s.UpdateCARule(ctx, rule.ID, CARuleInput{Action: ptr(CABlock)}); err != nil {
		t.Fatal(err)
	}
	loc = follow(t, cca, "https://sso.example.test/oauth2/auth?"+q.Encode())
	if _, err := s.AcceptLogin(ctx, loc.Query().Get("login_challenge"), &esess); !errors.Is(err, ErrCABlocked) {
		t.Fatalf("blocked application: %v", err)
	}
	if err := s.DeleteCARule(ctx, rule.ID); err != nil {
		t.Fatal(err)
	}

	// A user outside the application's groups is refused.
	other := dir.add("b.durand", "Mot-de-passe-2")
	_, osess, _ := s.SignIn(ctx, "b.durand", "Mot-de-passe-2", "192.0.2.11", "test")
	c2 := browser(t, srv)
	loc = follow(t, c2, "https://sso.example.test/oauth2/auth?"+q.Encode())
	if _, err := s.AcceptLogin(ctx, loc.Query().Get("login_challenge"), &osess); !errors.Is(err, ErrAppNotAllowed) {
		t.Fatalf("outside the groups: %v", err)
	}
	if apps, _ := s.UserApps(ctx, other); len(apps) != 0 {
		t.Fatalf("apps of another user = %+v", apps)
	}

	// Departure: the refresh token stops working.
	if _, err := s.RevokeUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if code, body := tokenStatus(t, c, app.ID, secret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}); code == http.StatusOK {
		t.Fatalf("refresh after revocation: %s", body)
	}

	// Service account: client credentials, token accepted with its scopes.
	svc, ssecret, err := s.CreateClient(ctx, ClientInput{Kind: KindService, Name: ptr("Inventaire"), Scopes: &[]string{"devices.read users.read"}})
	if err != nil {
		t.Fatal(err)
	}
	if svc.ID != "svc-inventaire" {
		t.Fatalf("service id = %s", svc.ID)
	}
	at := exchange(t, c, svc.ID, ssecret, url.Values{"grant_type": {"client_credentials"}, "scope": {"users.read"}})["access_token"].(string)
	sa, err := s.AuthenticateToken(ctx, at)
	if err != nil || sa.ID != svc.ID || !slices.Equal(sa.Scopes, []string{"users.read"}) {
		t.Fatalf("service token = %+v, %v", sa, err)
	}
	if code, _ := tokenStatus(t, c, svc.ID, ssecret, url.Values{"grant_type": {"client_credentials"}, "scope": {"admins.write"}}); code == http.StatusOK {
		t.Fatal("a scope outside the account's was granted")
	}
	// A new secret: the former one and its tokens stop working.
	newSecret, err := s.RotateSecret(ctx, svc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateToken(ctx, at); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("token after rotation: %v", err)
	}
	if code, _ := tokenStatus(t, c, svc.ID, ssecret, url.Values{"grant_type": {"client_credentials"}}); code == http.StatusOK {
		t.Fatal("former secret still accepted")
	}
	exchange(t, c, svc.ID, newSecret, url.Values{"grant_type": {"client_credentials"}})

	// Reconciliation: a client removed from Hydra comes back (with a
	// secret to regenerate), an unknown one goes away.
	h := r.Admin()
	if err := h.DeleteClient(ctx, app.ID); err != nil {
		t.Fatal(err)
	}
	if err := h.CreateClient(ctx, HydraClient{ClientID: "intrus", GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "client_secret_basic", ClientSecret: "un-secret-de-test-suffisamment-long"}); err != nil {
		t.Fatal(err)
	}
	s.Reconcile(ctx)
	hc, err := h.Clients(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, x := range hc {
		ids = append(ids, x.ClientID)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"svc-inventaire", "wiki-interne"}) {
		t.Fatalf("Hydra clients = %v", ids)
	}
	if again, _ := s.Client(ctx, app.ID); !again.SecretLost {
		t.Fatal("secret_lost not set")
	}

	// Logout from the application ends the LibreDS session too.
	_, sess, _ = s.SignIn(ctx, "a.martin", "Mot-de-passe-1", "192.0.2.10", "test")
	c3 := browser(t, srv)
	loc = follow(t, c3, "https://sso.example.test/oauth2/auth?"+q.Encode())
	to, err = s.AcceptLogin(ctx, loc.Query().Get("login_challenge"), &sess)
	if err != nil {
		t.Fatal(err)
	}
	loc = follow(t, c3, to)
	to, _, _ = s.Consent(ctx, loc.Query().Get("consent_challenge"))
	loc = follow(t, c3, to)
	// The secret was regenerated by the reconciliation: use a new one.
	secret, err = s.RotateSecret(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	tok = exchange(t, c3, app.ID, secret, url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {"https://wiki.example.test/callback"},
	})
	lq := url.Values{"id_token_hint": {tok["id_token"].(string)}, "post_logout_redirect_uri": {"https://wiki.example.test/"}, "state": {"fin"}}
	loc = follow(t, c3, "https://sso.example.test/oauth2/sessions/logout?"+lq.Encode())
	if loc.Path != LogoutPath {
		t.Fatalf("logout redirect = %s", loc)
	}
	to, err = s.Logout(ctx, loc.Query().Get("logout_challenge"), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if loc = follow(t, c3, to); loc.String() != "https://wiki.example.test/?state=fin" {
		t.Fatalf("after logout = %s", loc)
	}
	if list, _ := s.Sessions(ctx, u.GUID); slices.ContainsFunc(list, func(x UserSession) bool { return x.ID == sess.ID }) {
		t.Fatal("LibreDS session still open after the logout")
	}

	// Disabling an application refuses new sign-ins.
	if _, err := s.UpdateClient(ctx, app.ID, ClientInput{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	_, sess, _ = s.SignIn(ctx, "a.martin", "Mot-de-passe-1", "192.0.2.10", "test")
	c4 := browser(t, srv)
	loc = follow(t, c4, "https://sso.example.test/oauth2/auth?"+q.Encode())
	if _, err := s.AcceptLogin(ctx, loc.Query().Get("login_challenge"), &sess); !errors.Is(err, ErrAppNotAllowed) {
		t.Fatalf("disabled application: %v", err)
	}
	if err := s.DeleteClient(ctx, svc.ID); err != nil {
		t.Fatal(err)
	}
	if code, _ := tokenStatus(t, c, svc.ID, newSecret, url.Values{"grant_type": {"client_credentials"}}); code == http.StatusOK {
		t.Fatal("deleted service account still gets tokens")
	}
}

func toStrings(v any) []string {
	var out []string
	if a, ok := v.([]any); ok {
		for _, x := range a {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func tokenStatus(t *testing.T, c *http.Client, id, secret string, form url.Values) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "https://sso.example.test/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func exchange(t *testing.T, c *http.Client, id, secret string, form url.Values) map[string]any {
	t.Helper()
	code, body := tokenStatus(t, c, id, secret, form)
	if code != http.StatusOK {
		t.Fatalf("token: %d %s", code, body)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestSeccompHint: a Hydra killed by a system call filter (SIGSYS) is
// explained in the error.
func TestSeccompHint(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	err := exec.Command("sh", "-c", "kill -SYS $$").Run()
	if h := seccompHint(err); !strings.Contains(h, "SystemCallFilter") {
		t.Errorf("hint for %v = %q", err, h)
	}
	if h := seccompHint(exec.Command("false").Run()); h != "" {
		t.Errorf("hint for a plain failure = %q", h)
	}
}

// TestServiceUnitAllowsHydra: Hydra's Go runtime raises its open files
// limit with setrlimit (@resources) and Hydra chowns its Unix sockets
// with fchownat (@chown, in @privileged), both denied by the libreds unit;
// the unit must allow them again after the deny list (systemd applies
// SystemCallFilter lines in order).
func TestServiceUnitAllowsHydra(t *testing.T) {
	b, err := os.ReadFile("../../packaging/libreds.service")
	if err != nil {
		t.Fatal(err)
	}
	denied, allowed := -1, -1
	limit := false
	for i, l := range strings.Split(string(b), "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(l), "SystemCallFilter=")
		switch {
		case ok && strings.HasPrefix(v, "~") && strings.Contains(v, "@resources"):
			denied = i
		case ok && slices.Contains(strings.Fields(v), "setrlimit") &&
			(slices.Contains(strings.Fields(v), "@chown") || slices.Contains(strings.Fields(v), "fchownat")):
			allowed = i
		case strings.HasPrefix(strings.TrimSpace(l), "LimitNOFILE="):
			limit = true
		}
	}
	if denied >= 0 && allowed < denied {
		t.Errorf("setrlimit and fchownat are denied (line %d) and not allowed after it (line %d)", denied+1, allowed+1)
	}
	if !limit {
		t.Error("LimitNOFILE is not set")
	}
}
