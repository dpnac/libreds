package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/apppass"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/autogroups"
	"github.com/dpnac/libreds/internal/backup"
	"github.com/dpnac/libreds/internal/compliance"
	"github.com/dpnac/libreds/internal/config"
	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/devices"
	"github.com/dpnac/libreds/internal/dirsvc"
	"github.com/dpnac/libreds/internal/elevation"
	"github.com/dpnac/libreds/internal/endpoints"
	"github.com/dpnac/libreds/internal/gelf"
	"github.com/dpnac/libreds/internal/health"
	"github.com/dpnac/libreds/internal/mail"
	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/radius"
	"github.com/dpnac/libreds/internal/rbac"
	"github.com/dpnac/libreds/internal/samba"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/secscore"
	"github.com/dpnac/libreds/internal/smartcard"
	"github.com/dpnac/libreds/internal/sshca"
	"github.com/dpnac/libreds/internal/sshkeys"
	"github.com/dpnac/libreds/internal/tasks"
	"github.com/dpnac/libreds/internal/testdb"
	"github.com/dpnac/libreds/internal/webhooks"
)

// Fictitious test identities only (project rule: no personal data).
const (
	adminUser = "admin"
	adminPass = "Initial-Passw0rd-Test"
)

type testEnv struct {
	t       *testing.T
	srv     *httptest.Server
	server  *Server
	pool    *pgxpool.Pool
	dataDir string
	ep      *endpoints.Service
	// hydraReady receives when Hydra answers (useSSO).
	hydraReady chan struct{}
	// samba is the Samba test DC's connector (useTestDirectory).
	samba *samba.Directory
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newEnv(t, false)
}

// newTLSTestEnv serves the API over HTTPS (httptest certificate).
func newTLSTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newEnv(t, true)
}

func newEnv(t *testing.T, useTLS bool) *testEnv {
	t.Helper()
	pool := testdb.New(t)
	ctx := context.Background()
	if err := rbac.SyncBuiltins(ctx, pool); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	box, err := secretbox.New(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	queue := tasks.New(pool, log)
	dcSvc := dc.NewService(pool, box, queue)
	ep := endpoints.New(pool, box, queue, log)
	devSvc := devices.New(pool, func(ctx context.Context) (devices.Directory, error) { return dcSvc.Directory(ctx) }, dcSvc.AgentDomain)
	devSvc.Box = box
	sshSvc := sshca.New(pool, box)
	devSvc.SSH = sshSvc
	aps := apppass.New(pool)
	dir := dirsvc.New(pool, func(ctx context.Context) (dirsvc.Connector, error) { return dcSvc.Directory(ctx) }, dc.ServiceAccount)
	dir.SetRevoker(aps)
	dir.AddCertificateRevoker(sshSvc)
	radiusSvc := radius.New(pool, box)
	radiusSvc.Dir = func(context.Context) (radius.Directory, error) { return dir, nil }
	scSvc := smartcard.New(pool, box)
	scSvc.Dir = func(context.Context) (smartcard.Directory, error) { return dir, nil }
	scSvc.Domain = func(ctx context.Context) (string, error) {
		o, err := org.Get(ctx, pool)
		return o.ADDomain, err
	}
	scSvc.Organization = func(context.Context) (string, error) { return "Entreprise", nil }
	devSvc.SmartCard = scSvc
	radiusSvc.Certificates = scSvc.RADIUSCertificates
	dir.AddCertificateRevoker(scSvc)
	keys := sshkeys.New(pool)
	devSvc.SSHKeys = keys
	dir.AddCertificateRevoker(keys)
	elev := elevation.New(pool, dir)
	devSvc.Elevations = elev
	dir.AddCertificateRevoker(elev)
	autoSvc := autogroups.New(pool, dir)
	dir.SetManagedGroups(autoSvc)
	backupSvc := backup.New(pool, box, backup.Paths{DataDir: cfg.DataDir, ConfigDir: t.TempDir()}, log)
	backupSvc.TestFolderRoots = []string{filepath.Join(cfg.DataDir, "..")}
	complianceSvc := compliance.New(pool, box)
	complianceSvc.Dir = dir
	authSvc := auth.NewService(pool, box, cfg.Auth)
	scoreSvc := secscore.New(pool)
	scoreSvc.Users, scoreSvc.Groups, scoreSvc.PasswordPolicy = dir.Users, dir.Groups, dir.DomainPasswordPolicy
	scoreSvc.ConsoleAccounts, scoreSvc.Controllers, scoreSvc.Version = authSvc.AccountsMFA, dcSvc.List, "0.21.0"
	s, err := New(Options{
		Config: cfg, Pool: pool, Auth: authSvc,
		DC: dcSvc, Queue: queue, Log: log, Version: "test", Endpoints: ep,
		Dir: dir, AppPasswords: aps,
		Devices:       devSvc,
		SSH:           sshSvc,
		SSHKeys:       keys,
		Elevation:     elev,
		AutoGroups:    autoSvc,
		RADIUS:        radiusSvc,
		SmartCard:     scSvc,
		Mail:          mail.New(pool, box),
		Backups:       backupSvc,
		Webhooks:      webhooks.New(pool, box),
		GELF:          gelf.New(pool),
		Health:        health.New(pool),
		Compliance:    complianceSvc,
		SecurityScore: scoreSvc,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.authRate = newLimiter(100000, 100000)
	srv := httptest.NewUnstartedServer(s.Handler())
	if useTLS {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return &testEnv{t: t, srv: srv, server: s, pool: pool, dataDir: cfg.DataDir, ep: ep}
}

// client is a browser-like client with its own cookie jar.
type client struct {
	env *testEnv
	hc  *http.Client
	// hdr are headers sent with every request (name, value, …).
	hdr []string
	// base replaces the test server's URL (another host name).
	base string
}

// unthrottle lets the next console sign-in through at once (the delays
// after a wrong password are tested in auth.TestLoginThrottle).
func (e *testEnv) unthrottle() {
	e.t.Helper()
	if _, err := e.pool.Exec(context.Background(), `UPDATE login_throttle SET next_attempt_at = now() - interval '1 second'`); err != nil {
		e.t.Fatal(err)
	}
}

func (e *testEnv) client() *client {
	jar, _ := cookiejar.New(nil)
	return &client{env: e, hc: &http.Client{Jar: jar, Transport: e.srv.Client().Transport}}
}

type resp struct {
	status int
	body   map[string]any
	raw    string
	header http.Header
}

func (r resp) errCode() string {
	e, _ := r.body["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

func (c *client) do(method, path string, body any, hdr ...string) resp {
	c.env.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.env.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	base := c.env.srv.URL
	if c.base != "" {
		base = c.base
	}
	req, err := http.NewRequest(method, base+apiPrefix+path, rd)
	if err != nil {
		c.env.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hdr = append(append([]string{}, c.hdr...), hdr...)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := c.hc.Do(req)
	if err != nil {
		c.env.t.Fatal(err)
	}
	defer res.Body.Close()
	out := resp{status: res.StatusCode, body: map[string]any{}, header: res.Header}
	raw, _ := io.ReadAll(res.Body)
	out.raw = string(raw)
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.body); err != nil {
			c.env.t.Fatalf("%s %s: invalid JSON %q", method, path, raw)
		}
	}
	return out
}

func (c *client) must(status int, method, path string, body any) map[string]any {
	c.env.t.Helper()
	r := c.do(method, path, body)
	if r.status != status {
		c.env.t.Fatalf("%s %s = %d %v, want %d", method, path, r.status, r.body, status)
	}
	return r.body
}

func (c *client) expectErr(status int, code, method, path string, body any) {
	c.env.t.Helper()
	r := c.do(method, path, body)
	if r.status != status || r.errCode() != code {
		c.env.t.Fatalf("%s %s = %d %v, want %d %s", method, path, r.status, r.body, status, code)
	}
}

// enroll runs TOTP enrollment and returns the secret and recovery codes.
func (c *client) enroll() ([]byte, []string) {
	c.env.t.Helper()
	b := c.must(200, "POST", "/me/totp", nil)
	secret, err := auth.DecodeTOTPSecret(b["secret"].(string))
	if err != nil {
		c.env.t.Fatal(err)
	}
	c.expectErr(422, "invalid_code", "POST", "/me/totp/confirm", map[string]string{"code": "000000"})
	b = c.must(200, "POST", "/me/totp/confirm", map[string]string{"code": auth.GenerateTOTP(secret, time.Now())})
	var codes []string
	for _, v := range b["recovery_codes"].([]any) {
		codes = append(codes, v.(string))
	}
	return secret, codes
}

// setupBody is a valid setup wizard request (fictitious organisation).
func setupBody(token, username, password string) map[string]any {
	return map[string]any{
		"token": token,
		"organization": map[string]any{
			"name": "Entreprise", "ad_domain": "entreprise.lan", "mail_domain": "entreprise.fr", "login_format": "p.nom",
		},
		"controllers": []map[string]any{
			{"role": "primary", "hostname": "dc1", "address": "10.0.0.10"},
			{"role": "replica", "hostname": "dc2", "address": "10.0.0.11"},
		},
		"admin": map[string]any{"given_name": "Jean", "family_name": "Dupont", "username": username, "password": password},
	}
}

func (e *testEnv) setupAdmin() *client {
	e.t.Helper()
	tok, err := auth.EnsureSetupToken(e.dataDir)
	if err != nil {
		e.t.Fatal(err)
	}
	c := e.client()
	c.must(201, "POST", "/setup", setupBody(tok, adminUser, adminPass))
	return c
}

func TestSignInFlow(t *testing.T) {
	env := newTestEnv(t)
	c := env.client()

	if b := c.must(200, "GET", "/setup", nil); b["required"] != true {
		t.Fatalf("setup required = %v", b["required"])
	}
	tok, err := auth.EnsureSetupToken(env.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	c.expectErr(403, "invalid_setup_token", "POST", "/setup", setupBody("wrong", adminUser, adminPass))
	c.expectErr(422, "password_policy", "POST", "/setup", setupBody(tok, adminUser, "short1"))
	c.expectErr(422, "validation_failed", "POST", "/setup", setupBody(tok, "Bad Name!", adminPass))
	acc := c.must(201, "POST", "/setup", setupBody(tok, adminUser, adminPass))
	if roles := acc["roles"].([]any); len(roles) != 1 || roles[0] != rbac.GlobalAdmin {
		t.Fatalf("first admin roles = %v", roles)
	}
	c.expectErr(409, "setup_done", "POST", "/setup", setupBody(tok, "other", adminPass))

	// Password stage.
	c.expectErr(401, "unauthorized", "GET", "/auth/session", nil)
	c.expectErr(401, "invalid_credentials", "POST", "/auth/login", map[string]string{"username": adminUser, "password": "Wrong-passw0rd"})
	c.expectErr(401, "invalid_credentials", "POST", "/auth/login", map[string]string{"username": "nobody", "password": adminPass})
	env.unthrottle()
	// Organisation domains are accepted after the login, other ones are not.
	for _, u := range []string{adminUser + "@entreprise.lan", adminUser + "@Entreprise.FR", "ENTREPRISE\\" + adminUser} {
		if b := c.must(200, "POST", "/auth/login", map[string]string{"username": u, "password": adminPass}); b["stage"] != "enroll" {
			t.Fatalf("login %s: stage = %v", u, b["stage"])
		}
	}
	c.expectErr(401, "invalid_credentials", "POST", "/auth/login", map[string]string{"username": adminUser + "@example.test", "password": adminPass})
	c.expectErr(401, "invalid_credentials", "POST", "/auth/login", map[string]string{"username": "OTHER\\" + adminUser, "password": adminPass})
	if b := c.must(200, "POST", "/auth/login", map[string]string{"username": "ADMIN", "password": adminPass}); b["stage"] != "enroll" {
		t.Fatalf("stage after password = %v, want enroll", b["stage"])
	}
	c.expectErr(403, "stage_required", "GET", "/audit", nil)
	c.expectErr(403, "stage_required", "POST", "/auth/mfa", map[string]string{"code": "123456"})

	// Enrollment completes sign-in.
	secret, codes := c.enroll()
	if len(codes) != auth.RecoveryCodeCount {
		t.Fatalf("got %d recovery codes", len(codes))
	}
	sess := c.must(200, "GET", "/auth/session", nil)
	if sess["stage"] != "full" || sess["recovery_codes_remaining"] != float64(10) {
		t.Fatalf("session = %v", sess)
	}
	if perms := sess["permissions"].([]any); len(perms) != 1 || perms[0] != "*" {
		t.Fatalf("permissions = %v", perms)
	}
	c.expectErr(409, "totp_enabled", "POST", "/me/totp", nil)
	sys := c.must(200, "GET", "/system", nil)
	if sys["version"] != "test" {
		t.Fatalf("system = %v", sys)
	}
	// The built-in authorities: SSH and smart cards off by default.
	if a, ok := sys["authorities"].(map[string]any); !ok || a["ssh"].(map[string]any)["active"] != false || a["smartcard"].(map[string]any)["active"] != false {
		t.Fatalf("authorities = %v", sys["authorities"])
	}
	c.must(204, "POST", "/auth/logout", nil)
	c.expectErr(401, "unauthorized", "GET", "/auth/session", nil)

	// Second sign-in: recovery code, single use.
	if b := c.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass}); b["stage"] != "mfa" {
		t.Fatalf("stage = %v, want mfa", b["stage"])
	}
	c.expectErr(401, "invalid_code", "POST", "/auth/mfa", map[string]string{"code": "000000"})
	if b := c.must(200, "POST", "/auth/mfa", map[string]string{"code": codes[0]}); b["stage"] != "full" {
		t.Fatalf("stage = %v", b["stage"])
	}
	if s := c.must(200, "GET", "/auth/session", nil); s["recovery_codes_remaining"] != float64(9) {
		t.Fatalf("remaining = %v", s["recovery_codes_remaining"])
	}
	c.must(204, "POST", "/auth/logout", nil)
	c.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	c.expectErr(401, "invalid_code", "POST", "/auth/mfa", map[string]string{"code": codes[0]})

	// TOTP: the step used at enrollment cannot be replayed, the next one works.
	c.expectErr(401, "invalid_code", "POST", "/auth/mfa", map[string]string{"code": auth.GenerateTOTP(secret, time.Now())})
	c.must(200, "POST", "/auth/mfa", map[string]string{"code": auth.GenerateTOTP(secret, time.Now().Add(30*time.Second))})

	// Audit trail.
	ev := c.must(200, "GET", "/audit?limit=200", nil)["events"].([]any)
	var actions []string
	failures := 0
	for _, e := range ev {
		m := e.(map[string]any)
		actions = append(actions, m["action"].(string))
		if m["outcome"] == "failure" {
			failures++
		}
	}
	for _, want := range []string{"setup.first_admin", "auth.login", "auth.mfa.enroll", "auth.logout"} {
		if !slices.Contains(actions, want) {
			t.Errorf("audit lacks %s: %v", want, actions)
		}
	}
	if failures < 4 {
		t.Errorf("expected failed sign-ins in the audit, got %d", failures)
	}
	if b := c.must(200, "GET", "/audit?action=auth.&outcome=failure&limit=2", nil); len(b["events"].([]any)) != 2 || b["next_before"] == nil {
		t.Errorf("filtered page = %v", b)
	}
	c.expectErr(422, "validation_failed", "GET", "/audit?outcome=maybe", nil)
}

func TestAdminsAndRBAC(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	adminID := admin.must(200, "GET", "/auth/session", nil)["account"].(map[string]any)["id"].(string)

	// Create a helpdesk administrator; the one-time password is returned once.
	b := admin.must(201, "POST", "/admins", map[string]any{"username": "helpdesk1", "display_name": "Support", "roles": []string{"helpdesk"}})
	hdPass := b["initial_password"].(string)
	hdID := b["account"].(map[string]any)["id"].(string)
	admin.expectErr(409, "username_taken", "POST", "/admins", map[string]any{"username": "helpdesk1"})
	admin.expectErr(422, "validation_failed", "POST", "/admins", map[string]any{"username": "x2", "roles": []string{"nope"}})

	// First sign-in: enroll TOTP, then change the one-time password.
	hd := env.client()
	hd.must(200, "POST", "/auth/login", map[string]string{"username": "helpdesk1", "password": hdPass})
	hd.enroll()
	if s := hd.must(200, "GET", "/auth/session", nil); s["stage"] != "password" {
		t.Fatalf("stage = %v, want password", s["stage"])
	}
	hd.expectErr(403, "stage_required", "GET", "/audit", nil)
	hd.expectErr(422, "validation_failed", "POST", "/me/password", map[string]string{"current_password": "nope", "new_password": "Another-passw0rd"})
	hd.must(200, "POST", "/me/password", map[string]string{"current_password": hdPass, "new_password": "Another-passw0rd"})

	hd.must(200, "GET", "/audit", nil)
	hd.expectErr(403, "forbidden", "GET", "/admins", nil)
	hd.expectErr(403, "forbidden", "POST", "/admins", map[string]any{"username": "x3"})

	// A delegated account manager cannot touch or create more powerful accounts.
	if _, err := env.server.pool.Exec(context.Background(),
		`INSERT INTO roles (id, name, permissions) VALUES ('account_manager', 'Gestion des comptes', '{admins.read,admins.write,roles.assign,audit.read}')`); err != nil {
		t.Fatal(err)
	}
	admin.must(200, "PUT", "/admins/"+hdID+"/roles", map[string]any{"roles": []string{"account_manager"}})
	hd.must(200, "GET", "/admins", nil)
	hd.expectErr(403, "privilege_escalation", "PUT", "/admins/"+adminID+"/roles", map[string]any{"roles": []string{}})
	hd.expectErr(403, "privilege_escalation", "POST", "/admins/"+adminID+"/reset-password", nil)
	hd.expectErr(403, "privilege_escalation", "PATCH", "/admins/"+adminID, map[string]any{"disabled": true})
	hd.expectErr(403, "privilege_escalation", "POST", "/admins", map[string]any{"username": "x4", "roles": []string{rbac.GlobalAdmin}})
	hd.expectErr(403, "privilege_escalation", "POST", "/admins", map[string]any{"username": "x5", "roles": []string{"helpdesk"}})
	hd.must(201, "POST", "/admins", map[string]any{"username": "x6", "roles": []string{"account_manager"}})

	// The last global administrator stays.
	admin.expectErr(409, "last_global_admin", "PUT", "/admins/"+adminID+"/roles", map[string]any{"roles": []string{"helpdesk"}})
	admin.expectErr(409, "self_disable", "PATCH", "/admins/"+adminID, map[string]any{"disabled": true})

	// Disabling signs the account out; audit keeps before/after.
	admin.must(200, "PATCH", "/admins/"+hdID, map[string]any{"disabled": true})
	hd.expectErr(401, "unauthorized", "GET", "/auth/session", nil)
	ev := admin.must(200, "GET", "/audit?action=admin.update&target_id="+hdID, nil)["events"].([]any)
	if len(ev) != 1 {
		t.Fatalf("admin.update events = %v", ev)
	}
	e := ev[0].(map[string]any)
	if e["before"].(map[string]any)["disabled"] != false || e["after"].(map[string]any)["disabled"] != true || e["actor_name"] != adminUser {
		t.Fatalf("audit event = %v", e)
	}

	// MFA reset forces a new enrollment.
	admin.must(200, "PATCH", "/admins/"+hdID, map[string]any{"disabled": false})
	admin.must(204, "POST", "/admins/"+hdID+"/reset-mfa", nil)
	if b := hd.must(200, "POST", "/auth/login", map[string]string{"username": "helpdesk1", "password": "Another-passw0rd"}); b["stage"] != "enroll" {
		t.Fatalf("stage after MFA reset = %v", b["stage"])
	}

	admin.expectErr(404, "not_found", "GET", "/admins/00000000-0000-0000-0000-000000000000", nil)
	admin.expectErr(404, "not_found", "GET", "/admins/not-a-uuid", nil)
}

// TestLockout: wrong passwords slow down and then block the address that
// types them, not the account (see auth.TestLoginThrottle for the clock).
func TestLockout(t *testing.T) {
	env := newTestEnv(t)
	env.setupAdmin()
	c := env.client()
	wrong := map[string]string{"username": adminUser, "password": "Wrong-passw0rd"}
	c.expectErr(401, "invalid_credentials", "POST", "/auth/login", wrong)
	// At once: refused before the password is checked, with the delay.
	r := c.do("POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	if r.status != 429 || r.errCode() != "login_throttled" || r.header.Get("Retry-After") != "1" {
		t.Fatalf("second attempt = %d %v %v", r.status, r.body, r.header)
	}
	for range env.server.cfg.Auth.MaxFailures - 1 {
		env.unthrottle()
		c.expectErr(401, "invalid_credentials", "POST", "/auth/login", wrong)
	}
	// Blocked: even the right password is refused.
	r = c.do("POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	if r.status != 429 || r.errCode() != "login_throttled" || r.body["error"].(map[string]any)["details"].(map[string]any)["blocked"] != true {
		t.Fatalf("blocked = %d %v", r.status, r.body)
	}
	var n int
	if err := env.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE action = 'auth.login' AND details->>'reason' = 'locked'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("locked audit entries = %d, %v", n, err)
	}
}

// TestMFAGuessing: wrong codes count against the account whatever the
// session, a right password does not clear them, the 5th in a row ends the
// pending sign-in, every MaxFailures lock the account (audit item 6).
func TestMFAGuessing(t *testing.T) {
	env := newTestEnv(t)
	c := env.setupAdmin()
	c.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	secret, _ := c.enroll()
	c.must(204, "POST", "/auth/logout", nil)
	login := func(c *client) {
		t.Helper()
		if b := c.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass}); b["stage"] != "mfa" {
			t.Fatalf("stage = %v", b["stage"])
		}
	}
	wrong := map[string]string{"code": "000000"}

	// A second pending sign-in, opened before the lockout.
	other := env.client()
	login(other)

	login(c)
	for range auth.MFASessionTries - 1 {
		c.expectErr(401, "invalid_code", "POST", "/auth/mfa", wrong)
	}
	c.expectErr(401, "too_many_codes", "POST", "/auth/mfa", wrong)
	c.expectErr(401, "unauthorized", "GET", "/auth/session", nil)

	// The right password does not clear the wrong codes: 5 more lock.
	login(c)
	for range auth.MFASessionTries - 1 {
		c.expectErr(401, "invalid_code", "POST", "/auth/mfa", wrong)
	}
	c.expectErr(401, "too_many_codes", "POST", "/auth/mfa", wrong)
	c.expectErr(401, "invalid_credentials", "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	// The other pending sign-in is over too, even with the right code.
	other.expectErr(401, "too_many_codes", "POST", "/auth/mfa", map[string]string{"code": auth.GenerateTOTP(secret, time.Now())})

	// Once the lockout is over, a right code clears the counter.
	ctx := context.Background()
	if _, err := env.pool.Exec(ctx, `UPDATE accounts SET locked_until = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	login(c)
	c.expectErr(401, "invalid_code", "POST", "/auth/mfa", wrong)
	c.must(200, "POST", "/auth/mfa", map[string]string{"code": auth.GenerateTOTP(secret, time.Now().Add(30*time.Second))})
	var n int
	if err := env.pool.QueryRow(ctx, `SELECT mfa_failures FROM accounts WHERE username = $1`, adminUser).Scan(&n); err != nil || n != 0 {
		t.Fatalf("mfa_failures = %d, %v", n, err)
	}
}

// Replacing the recovery codes needs a code of the current factor: an
// open session alone does not take the second factor over.
func TestRecoveryCodesNeedCurrentCode(t *testing.T) {
	env := newTestEnv(t)
	c := env.setupAdmin()
	c.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	_, codes := c.enroll()
	c.expectErr(400, "invalid_json", "POST", "/me/recovery-codes", nil)
	c.expectErr(422, "invalid_current_code", "POST", "/me/recovery-codes", map[string]string{"current_code": ""})
	b := c.must(200, "POST", "/me/recovery-codes", map[string]string{"current_code": codes[0]})
	if fresh := b["recovery_codes"].([]any); len(fresh) != len(codes) || fresh[0] == codes[0] {
		t.Fatalf("new codes = %v", fresh)
	}
	// The former codes are gone.
	c.expectErr(422, "invalid_current_code", "POST", "/me/recovery-codes", map[string]string{"current_code": codes[1]})
	// Guessing ends the session.
	for range auth.MFASessionTries - 2 {
		c.expectErr(422, "invalid_current_code", "POST", "/me/recovery-codes", map[string]string{"current_code": "000000"})
	}
	c.expectErr(401, "too_many_codes", "POST", "/me/recovery-codes", map[string]string{"current_code": "000000"})
	c.expectErr(401, "unauthorized", "GET", "/auth/session", nil)
	var n int
	if err := env.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE action = 'auth.mfa.recovery_codes'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("recovery codes audit entries = %d, %v", n, err)
	}
}

func TestRequestHardening(t *testing.T) {
	env := newTestEnv(t)
	c := env.client()
	_ = c
	r := c.do("POST", "/auth/login", map[string]string{"username": "a", "password": "b"}, "Origin", "https://attacker.example")
	if r.status != 403 || r.errCode() != "cross_origin" {
		t.Fatalf("cross-origin login = %d %v", r.status, r.body)
	}
	r = c.do("POST", "/auth/login", map[string]string{"username": "a", "password": "b"}, "Sec-Fetch-Site", "cross-site")
	if r.status != 403 {
		t.Fatalf("cross-site fetch = %d", r.status)
	}
	c.expectErr(400, "invalid_json", "POST", "/auth/login", map[string]string{"username": "a", "password": "b", "extra": "c"})
	c.expectErr(404, "not_found", "GET", "/nope", nil)

	env.server.authRate = newLimiter(1, 2)
	c.do("POST", "/auth/login", map[string]string{"username": "a", "password": "b"})
	c.do("POST", "/auth/login", map[string]string{"username": "a", "password": "b"})
	c.expectErr(429, "rate_limited", "POST", "/auth/login", map[string]string{"username": "a", "password": "b"})

	res, err := http.Get(env.srv.URL + "/users/42")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Security-Policy") == "" || res.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("console fallback: %d %v", res.StatusCode, res.Header)
	}
}

func TestSetupWizard(t *testing.T) {
	env := newTestEnv(t)
	c := env.client()
	tok, err := auth.EnsureSetupToken(env.dataDir)
	if err != nil {
		t.Fatal(err)
	}

	// Token check at the first step: a wrong token is refused and audited.
	c.expectErr(403, "invalid_setup_token", "POST", "/setup/token", map[string]string{"token": "wrong"})
	c.must(204, "POST", "/setup/token", map[string]string{"token": " " + tok + " "})

	// Field validation, before anything is stored.
	bad := func(edit func(b map[string]any)) map[string]any {
		b := setupBody(tok, adminUser, adminPass)
		edit(b)
		return b
	}
	cases := map[string]map[string]any{
		"organization.ad_domain": bad(func(b map[string]any) { b["organization"].(map[string]any)["ad_domain"] = "localhost" }),
		"organization.login_format": bad(func(b map[string]any) {
			b["organization"].(map[string]any)["login_format"] = "nope"
		}),
		"controllers[1].address": bad(func(b map[string]any) {
			b["controllers"].([]map[string]any)[1]["address"] = "10.0.0.10"
		}),
		"controllers[0].hostname": bad(func(b map[string]any) {
			b["controllers"].([]map[string]any)[0]["hostname"] = "DC_1"
		}),
		"controllers": bad(func(b map[string]any) { b["controllers"] = []map[string]any{} }),
	}
	for field, body := range cases {
		r := c.do("POST", "/setup", body)
		if r.status != 422 || r.errCode() != "validation_failed" {
			t.Fatalf("%s: status %d %s", field, r.status, r.body)
		}
		e, _ := r.body["error"].(map[string]any)
		d, _ := e["details"].(map[string]any)
		if f, _ := d["fields"].(map[string]any); f[field] == nil {
			t.Fatalf("%s: field not reported: %v", field, r.body)
		}
	}
	if b := c.must(200, "GET", "/setup", nil); b["required"] != true {
		t.Fatal("a rejected setup must not initialise the instance")
	}

	acc := c.must(201, "POST", "/setup", setupBody(tok, "j.dupont", adminPass))
	if acc["given_name"] != "Jean" || acc["family_name"] != "Dupont" || acc["display_name"] != "Jean Dupont" || acc["email"] != "jean.dupont@entreprise.fr" {
		t.Fatalf("account = %v", acc)
	}
	c.expectErr(409, "setup_done", "POST", "/setup/token", map[string]string{"token": tok})

	// The session carries the organisation; the TOTP label uses it.
	c.must(200, "POST", "/auth/login", map[string]string{"username": "j.dupont", "password": adminPass})
	sess := c.must(200, "GET", "/auth/session", nil)
	o, _ := sess["organization"].(map[string]any)
	if o["name"] != "Entreprise" || o["realm"] != "ENTREPRISE.LAN" || o["netbios_name"] != "ENTREPRISE" || o["login_format"] != "p.nom" {
		t.Fatalf("organization = %v", sess["organization"])
	}
	enr := c.must(200, "POST", "/me/totp", nil)
	if uri := enr["otpauth_uri"].(string); !strings.HasPrefix(uri, "otpauth://totp/Entreprise:j.dupont@entreprise.lan?") {
		t.Fatalf("otpauth uri = %s", uri)
	}

	// Stored controllers and audit trail.
	ctx := context.Background()
	dcs, err := org.Controllers(ctx, env.server.pool)
	if err != nil || len(dcs) != 2 || dcs[0].Role != "primary" || dcs[0].Hostname != "dc1" || dcs[1].Address != "10.0.0.11" || dcs[1].Status != "planned" {
		t.Fatalf("controllers = %v, %v", dcs, err)
	}
	var orgEvents, tokenFailures int
	if err := env.server.pool.QueryRow(ctx, `
SELECT count(*) FILTER (WHERE action = 'setup.organization' AND actor_name = 'j.dupont'),
       count(*) FILTER (WHERE action = 'setup.token' AND outcome = 'failure')
FROM audit_events`).Scan(&orgEvents, &tokenFailures); err != nil {
		t.Fatal(err)
	}
	if orgEvents != 1 || tokenFailures != 1 {
		t.Fatalf("audit: setup.organization = %d, setup.token failures = %d", orgEvents, tokenFailures)
	}
}
