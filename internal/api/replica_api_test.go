package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/replica"
)

func auditCount(t *testing.T, e *testEnv, action string) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE action = $1`, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestReplicaJoin: a second LibreDS joins the primary's from its own
// setup wizard, then relays the API to it.
func TestReplicaJoin(t *testing.T) {
	primary := newTLSTestEnv(t)
	admin := primary.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	_, codes := admin.enroll()

	ro := primary.client()
	roPass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecteur1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecteur1", "password": roPass})
	_, roCodes := ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": roPass, "new_password": "Lecteur-passw0rd"})

	rep := newTestEnv(t)
	tok, err := auth.EnsureSetupToken(rep.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	rc := rep.client()

	// Probe: token, address, reachability, then the fingerprint.
	rc.expectErr(403, "invalid_setup_token", "POST", "/setup/replica/probe", map[string]string{"token": "x", "primary": primary.srv.URL})
	r := rc.do("POST", "/setup/replica/probe", map[string]string{"token": tok, "primary": "ftp://dc1"})
	if fields, _ := r.body["error"].(map[string]any)["details"].(map[string]any)["fields"].(map[string]any); r.status != 422 || fields["primary"] != "invalid" {
		t.Fatalf("invalid primary = %d %v", r.status, r.body)
	}
	rc.expectErr(502, "primary_unreachable", "POST", "/setup/replica/probe", map[string]string{"token": tok, "primary": "127.0.0.1:1"})
	sum := sha256.Sum256(primary.srv.Certificate().Raw)
	fp := hex.EncodeToString(sum[:])
	host := strings.TrimPrefix(primary.srv.URL, "https://")
	p := rc.must(200, "POST", "/setup/replica/probe", map[string]string{"token": tok, "primary": host})
	if p["ca_sha256"] != fp || p["url"] != primary.srv.URL {
		t.Fatalf("probe = %v, want %s", p, fp)
	}

	join := func(mod map[string]any) resp {
		body := map[string]any{
			"token": tok, "primary": host, "ca_sha256": strings.ToUpper(fp),
			"username": adminUser, "password": adminPass, "code": codes[0],
			"hostname": "dc2", "address": "10.0.0.21",
		}
		for k, v := range mod {
			body[k] = v
		}
		return rc.do("POST", "/setup/replica", body)
	}
	expect := func(r resp, status int, code string) {
		t.Helper()
		if r.status != status || r.errCode() != code {
			t.Fatalf("join = %d %v, want %d %s", r.status, r.body, status, code)
		}
	}
	expect(join(map[string]any{"ca_sha256": strings.Repeat("ab", 32)}), 409, "fingerprint_mismatch")
	expect(join(map[string]any{"password": "wrong-password"}), 401, "invalid_credentials")
	primary.unthrottle()
	expect(join(map[string]any{"code": "000000"}), 401, "invalid_code")
	// RBAC: a read-only administrator cannot add a controller.
	expect(join(map[string]any{"username": "lecteur1", "password": "Lecteur-passw0rd", "code": roCodes[0]}), 403, "forbidden")
	// The primary itself cannot be taken over.
	expect(join(map[string]any{"hostname": "dc1", "code": codes[0]}), 409, "invalid_state")
	if r := join(map[string]any{"code": codes[1]}); r.status != 201 || r.body["organization"] != "Entreprise" {
		t.Fatalf("join = %d %v", r.status, r.body)
	}

	// The primary: dc2 (planned by the wizard) takes the new address and
	// installs by itself once enrolled.
	var dc2 map[string]any
	for _, c := range admin.must(200, "GET", "/controllers", nil)["controllers"].([]any) {
		if c := c.(map[string]any); c["hostname"] == "dc2" {
			dc2 = c
		}
	}
	if dc2["address"] != "10.0.0.21" || dc2["auto_install"] != true || dc2["enroll_expires_at"] == nil {
		t.Fatalf("dc2 = %v", dc2)
	}
	if n := auditCount(t, primary, "dc.join"); n != 1 {
		t.Fatalf("dc.join audited %d times", n)
	}
	// The sessions opened to join are closed.
	var sessions int
	if err := primary.pool.QueryRow(context.Background(), `SELECT count(*) FROM sessions`).Scan(&sessions); err != nil {
		t.Fatal(err)
	}
	if sessions != 2 {
		t.Fatalf("sessions on the primary = %d, want the 2 browser sessions", sessions)
	}

	// The replica: enrollment left for its companion, setup token gone.
	data, err := os.ReadFile(filepath.Join(rep.dataDir, dcproto.LocalEnrollmentFile))
	if err != nil {
		t.Fatal(err)
	}
	var le dcproto.LocalEnrollment
	if err := json.Unmarshal(data, &le); err != nil || le.URL != primary.srv.URL || le.Token == "" || le.CAFile != filepath.Join(rep.dataDir, PrimaryCAFile) {
		t.Fatalf("local enrollment = %+v, %v", le, err)
	}
	if _, err := os.Stat(le.CAFile); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(rep.dataDir, auth.SetupTokenFile)); !os.IsNotExist(err) {
		t.Fatalf("setup token still there: %v", err)
	}
	if n := auditCount(t, rep, "setup.replica"); n != 1 {
		t.Fatalf("setup.replica audited %d times", n)
	}
	if m, err := replica.Load(context.Background(), rep.pool); err != nil || m == nil || m.PrimaryURL != primary.srv.URL {
		t.Fatalf("replica mode = %+v, %v", m, err)
	}
	// The companion enrolls with the primary using that token.
	e := primary.client().must(200, "POST", "/dc/enroll", map[string]any{"token": le.Token, "hostname": "dc2"})
	if e["role"] != "replica" {
		t.Fatalf("enroll = %v", e)
	}

	// The replica's console now relays the API: sign in and change
	// things there, they are the primary's.
	if b := rc.must(200, "GET", "/setup", nil); b["required"] != false {
		t.Fatalf("setup through the replica = %v", b)
	}
	rc.expectErr(409, "setup_done", "POST", "/setup/replica/probe", map[string]string{"token": tok, "primary": host})
	rc.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	rc.must(200, "POST", "/auth/mfa", map[string]string{"code": codes[2]})
	rc.must(201, "POST", "/controllers", map[string]any{"hostname": "dc4", "address": "10.0.0.14"})
	if n := len(admin.must(200, "GET", "/controllers", nil)["controllers"].([]any)); n != 3 {
		t.Fatalf("controllers on the primary = %d", n)
	}
	if b := rc.must(200, "GET", "/health", nil); b["status"] != "ok" {
		t.Fatalf("local health = %v", b)
	}

	// The primary trusts X-Forwarded-For from the joined replica only.
	for remote, want := range map[string]string{"10.0.0.21:4000": "192.0.2.50", "10.0.0.99:4000": "10.0.0.99"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = remote
		req.Header.Set("X-Forwarded-For", "192.0.2.50")
		if got := primary.server.resolveClientIP(req); got != want {
			t.Fatalf("client IP via %s = %s, want %s", remote, got, want)
		}
	}

	// Primary down: the replica's console says so.
	primary.srv.Close()
	rc.expectErr(502, "primary_unreachable", "GET", "/controllers", nil)
}

func TestPreferAddresses(t *testing.T) {
	h := hostInfo{Addresses: []string{"203.0.113.19", "2001:db8::5", "fd00::5", "100.80.1.6", "10.0.1.6", "192.168.1.5"}}
	got := strings.Join(h.preferAddresses("").Addresses, " ")
	if want := "100.80.1.6 10.0.1.6 192.168.1.5 fd00::5 203.0.113.19 2001:db8::5"; got != want {
		t.Errorf("private first = %s, want %s", got, want)
	}
	h = hostInfo{Addresses: []string{"203.0.113.19", "100.80.1.6", "10.0.1.6"}}
	if got := h.preferAddresses("10.0.1.6").Addresses[0]; got != "10.0.1.6" {
		t.Errorf("reached address first = %s", got)
	}
	// Reached through a name or the public address: private first.
	if got := (hostInfo{Addresses: []string{"203.0.113.19", "10.0.1.6"}}).preferAddresses("libreds.entreprise.lan").Addresses[0]; got != "10.0.1.6" {
		t.Errorf("by name = %s", got)
	}
	if got := (hostInfo{Addresses: []string{"203.0.113.19", "10.0.1.6"}}).preferAddresses("203.0.113.19").Addresses[0]; got != "10.0.1.6" {
		t.Errorf("reached by the public address = %s", got)
	}
}
