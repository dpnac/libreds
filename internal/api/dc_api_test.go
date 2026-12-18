package api

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/dcproto"
)

func TestControllersAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	// The manual flow: installation started from the console.
	if _, err := env.pool.Exec(context.Background(), `UPDATE domain_controllers SET auto_install = false`); err != nil {
		t.Fatal(err)
	}
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	b := admin.must(200, "GET", "/controllers", nil)
	cs := b["controllers"].([]any)
	if len(cs) != 2 || b["admin_password_available"] != false {
		t.Fatalf("controllers = %v", b)
	}
	dc1 := cs[0].(map[string]any)
	dc2 := cs[1].(map[string]any)
	if dc1["hostname"] != "dc1" || dc1["status"] != "planned" || dc2["role"] != "replica" {
		t.Fatalf("controllers = %v", cs)
	}
	id1, id2 := dc1["id"].(string), dc2["id"].(string)

	// Install needs an enrolled companion.
	admin.expectErr(409, "invalid_state", "POST", "/controllers/"+id1+"/install", nil)
	admin.expectErr(404, "not_found", "POST", "/controllers/not-a-uuid/enrollment", nil)
	tok := admin.must(200, "POST", "/controllers/"+id1+"/enrollment", nil)["token"].(string)

	// Companion side.
	comp := env.client()
	comp.expectErr(401, "unauthorized", "POST", "/dc/poll", nil)
	comp.expectErr(403, "invalid_token", "POST", "/dc/enroll", map[string]any{"token": "nope", "hostname": "dc1"})
	comp.expectErr(409, "hostname_mismatch", "POST", "/dc/enroll", map[string]any{"token": tok, "hostname": "srv-autre"})
	e := comp.must(200, "POST", "/dc/enroll", map[string]any{
		"token": tok, "hostname": "dc1.entreprise.lan", "facts": map[string]any{"os": "Debian GNU/Linux 13 (trixie)", "samba_version": "4.22"},
	})
	secret := e["secret"].(string)
	if e["controller_id"] != id1 || e["role"] != "primary" {
		t.Fatalf("enroll = %v", e)
	}
	bearer := []string{"Authorization", "Bearer " + secret}
	if r := comp.do("POST", "/dc/poll", nil, bearer...); r.status != 204 {
		t.Fatalf("idle poll = %d %v", r.status, r.body)
	}

	// The replica waits for the primary.
	tok2 := admin.must(200, "POST", "/controllers/"+id2+"/enrollment", nil)["token"].(string)
	comp.must(200, "POST", "/dc/enroll", map[string]any{"token": tok2, "hostname": "dc2"})
	admin.expectErr(409, "primary_not_ready", "POST", "/controllers/"+id2+"/install", nil)

	if c := admin.must(202, "POST", "/controllers/"+id1+"/install", nil); c["status"] != "installing" {
		t.Fatalf("install = %v", c)
	}
	r := comp.do("POST", "/dc/poll", nil, bearer...)
	if r.status != 200 || r.body["kind"] != "provision" {
		t.Fatalf("poll = %d %v", r.status, r.body)
	}
	jobID := int(r.body["id"].(float64))
	p := r.body["payload"].(map[string]any)
	if p["realm"] != "ENTREPRISE.LAN" || p["hostname"] != "dc1" || p["admin_password"] == "" {
		t.Fatalf("payload = %v", p)
	}
	path := "/dc/jobs/" + strconv.Itoa(jobID) + "/result"
	if r := comp.do("POST", path, map[string]any{"ok": false, "error": "échec de samba-tool", "output": "journal"}, bearer...); r.status != 204 {
		t.Fatalf("result = %d %v", r.status, r.body)
	}
	if r := comp.do("POST", "/dc/heartbeat", map[string]any{"samba_running": false, "errors": []string{"samba arrêté"},
		"facts": map[string]any{"companion_version": "0.4.7", "console_version": "0.4.7"}}, bearer...); r.status != 204 {
		t.Fatalf("heartbeat = %d %v", r.status, r.body)
	}
	// Controllers' policy: the sudo rules for all servers (the default one).
	pr := comp.do("POST", "/dc/policy", nil, bearer...)
	pol := pr.body
	if pr.status != 200 {
		t.Fatalf("policy = %d %v", pr.status, pol)
	}
	if s := pol["sudo"].([]any); pol["netbios"] != "ENTREPRISE" || len(s) != 1 ||
		s[0].(map[string]any)["group"] != "domain admins" || s[0].(map[string]any)["no_password"] != nil {
		t.Fatalf("policy = %v", pol)
	}
	testControllerLAPS(t, admin, comp, bearer, id1, id2)
	c := admin.must(200, "GET", "/controllers", nil)["controllers"].([]any)[0].(map[string]any)
	jobs := c["jobs"].([]any)
	if c["status"] != "failed" || c["error"] != "échec de samba-tool" || len(jobs) != 1 || jobs[0].(map[string]any)["output"] != "journal" {
		t.Fatalf("after failure = %v", c)
	}
	if c["health"].(map[string]any)["errors"].([]any)[0] != "samba arrêté" {
		t.Fatalf("health = %v", c["health"])
	}
	if f := c["facts"].(map[string]any); f["console_version"] != "0.4.7" || f["companion_version"] != "0.4.7" {
		t.Fatalf("facts = %v", f)
	}
	// A development console ("test") cannot compare versions.
	if _, ok := c["version_state"]; ok {
		t.Fatalf("version state = %v", c["version_state"])
	}
	admin.expectErr(409, "directory_not_ready", "POST", "/directory/admin-password", nil)
	admin.expectErr(409, "directory_not_ready", "POST", "/directory/admin-password/rotate", nil)

	// Audit: enrollment (with the failed attempt), install, job.
	for action, n := range map[string]int{"dc.enroll": 3, "dc.enroll_token": 2, "dc.install": 1, "dc.job": 1} {
		if ev := admin.must(200, "GET", "/audit?action="+action, nil)["events"].([]any); len(ev) != n {
			t.Errorf("%s events = %d, want %d", action, len(ev), n)
		}
	}
	ev := admin.must(200, "GET", "/audit?action=dc.job", nil)["events"].([]any)[0].(map[string]any)
	if ev["actor_name"] != "libreds-dc@dc1" || ev["outcome"] != "failure" {
		t.Fatalf("dc.job event = %v", ev)
	}

	// RBAC: read-only administrators see controllers but cannot act.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/controllers", nil)
	ro.expectErr(403, "forbidden", "POST", "/controllers/"+id1+"/enrollment", nil)
	ro.expectErr(403, "forbidden", "POST", "/controllers/"+id1+"/install", nil)
	ro.expectErr(403, "forbidden", "POST", "/directory/admin-password", nil)
	ro.expectErr(403, "forbidden", "POST", "/directory/admin-password/rotate", nil)
	if cs := ro.must(200, "GET", "/controllers/laps", nil)["controllers"].([]any); len(cs) != 2 {
		t.Fatalf("read-only controllers LAPS = %v", cs)
	}
	ro.expectErr(403, "forbidden", "POST", "/controllers/"+id1+"/laps/reveal", nil)
	ro.expectErr(403, "forbidden", "POST", "/controllers/"+id1+"/laps/rotate", nil)
	// The devices administrator reads the computers' passwords, not the
	// controllers' root (audit item 8).
	dev := env.client()
	pass = admin.must(201, "POST", "/admins", map[string]any{"username": "postes1", "roles": []string{"device_admin"}})["initial_password"].(string)
	dev.must(200, "POST", "/auth/login", map[string]string{"username": "postes1", "password": pass})
	dev.enroll()
	dev.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Postes-passw0rd1"})
	dev.expectErr(403, "forbidden", "POST", "/controllers/"+id1+"/laps/reveal", nil)
	dev.expectErr(403, "forbidden", "POST", "/controllers/"+id1+"/laps/rotate", nil)
	if b := dev.must(200, "GET", "/auth/session", nil); slices.Contains(b["permissions"].([]any), any("controllers.secrets")) {
		t.Fatalf("device admin permissions = %v", b["permissions"])
	}
	// A console session is no companion credential.
	ro.expectErr(401, "unauthorized", "POST", "/dc/poll", nil)
	ro.expectErr(401, "unauthorized", "POST", "/dc/policy", nil)
}

func TestAddRemoveController(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	cs := admin.must(200, "GET", "/controllers", nil)["controllers"].([]any)
	id1, id2 := cs[0].(map[string]any)["id"].(string), cs[1].(map[string]any)["id"].(string)

	// Validation and uniqueness.
	r := admin.do("POST", "/controllers", map[string]any{"hostname": "DC 3", "address": "127.0.0.1"})
	fields, _ := r.body["error"].(map[string]any)["details"].(map[string]any)["fields"].(map[string]any)
	if r.status != 422 || fields["hostname"] != "invalid" || fields["address"] != "invalid" {
		t.Fatalf("invalid add = %d %v", r.status, r.body)
	}
	r = admin.do("POST", "/controllers", map[string]any{"hostname": "dc2", "address": "10.0.0.12"})
	if fields, _ := r.body["error"].(map[string]any)["details"].(map[string]any)["fields"].(map[string]any); r.status != 422 || fields["hostname"] != "taken" {
		t.Fatalf("duplicate host = %d %v", r.status, r.body)
	}
	r = admin.do("POST", "/controllers", map[string]any{"hostname": "dc3", "address": "10.0.0.11"})
	if fields, _ := r.body["error"].(map[string]any)["details"].(map[string]any)["fields"].(map[string]any); r.status != 422 || fields["address"] != "taken" {
		t.Fatalf("duplicate address = %d %v", r.status, r.body)
	}

	c := admin.must(201, "POST", "/controllers", map[string]any{"hostname": " DC3 ", "address": "10.0.0.12"})
	if c["role"] != "replica" || c["hostname"] != "dc3" || c["status"] != "planned" {
		t.Fatalf("added = %v", c)
	}
	id3 := c["id"].(string)
	if n := len(admin.must(200, "GET", "/controllers", nil)["controllers"].([]any)); n != 3 {
		t.Fatalf("controllers = %d", n)
	}
	// An enrolled replica can still be removed; the primary cannot.
	if e := admin.must(200, "POST", "/controllers/"+id3+"/enrollment", nil); e["ca_sha256"] != nil {
		t.Fatalf("ca_sha256 without automatic TLS: %v", e)
	}
	env.server.caSHA256 = strings.Repeat("ab", 32)
	if e := admin.must(200, "POST", "/controllers/"+id3+"/enrollment", nil); e["ca_sha256"] != env.server.caSHA256 {
		t.Fatalf("enrollment with automatic TLS = %v", e)
	}
	admin.expectErr(409, "invalid_state", "DELETE", "/controllers/"+id1, nil)
	admin.expectErr(404, "not_found", "DELETE", "/controllers/not-a-uuid", nil)
	if r := admin.do("DELETE", "/controllers/"+id3, nil); r.status != 204 {
		t.Fatalf("delete = %d %v", r.status, r.body)
	}
	if r := admin.do("DELETE", "/controllers/"+id2, nil); r.status != 204 {
		t.Fatalf("delete dc2 = %d %v", r.status, r.body)
	}
	if n := len(admin.must(200, "GET", "/controllers", nil)["controllers"].([]any)); n != 1 {
		t.Fatalf("controllers after delete = %d", n)
	}

	var created, deleted int
	if err := env.server.pool.QueryRow(context.Background(), `
SELECT count(*) FILTER (WHERE action = 'dc.create'), count(*) FILTER (WHERE action = 'dc.delete') FROM audit_events`).
		Scan(&created, &deleted); err != nil {
		t.Fatal(err)
	}
	if created != 1 || deleted != 2 {
		t.Fatalf("audit: dc.create = %d, dc.delete = %d", created, deleted)
	}

	// RBAC: read-only admins cannot add controllers.
	ro := env.client()
	pw := admin.must(201, "POST", "/admins", map[string]any{"username": "lecteur1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecteur1", "password": pw})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pw, "new_password": "Lecteur-passw0rd"})
	ro.must(200, "GET", "/controllers", nil)
	ro.expectErr(403, "forbidden", "POST", "/controllers", map[string]any{"hostname": "dc4", "address": "10.0.0.14"})
}

// TestLocalAutoInstall: the wizard declares this machine as the primary;
// its companion enrolls with the local file and the domain is created
// without a click.
func TestLocalAutoInstall(t *testing.T) {
	env := newTestEnv(t)
	c := env.client()
	st := c.must(200, "GET", "/setup", nil)
	host, _ := st["host"].(map[string]any)
	me, _ := host["hostname"].(string)
	if me == "" {
		t.Skip("no host name")
	}
	tok, err := auth.EnsureSetupToken(env.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	body := setupBody(tok, adminUser, adminPass)
	body["controllers"] = []map[string]any{{"role": "primary", "hostname": me, "address": "10.0.0.10"}}
	c.must(201, "POST", "/setup", body)
	if b := c.must(200, "GET", "/setup", nil); b["host"] != nil {
		t.Fatalf("host after setup = %v", b)
	}

	data, err := os.ReadFile(filepath.Join(env.dataDir, dcproto.LocalEnrollmentFile))
	if err != nil {
		t.Fatal(err)
	}
	var le dcproto.LocalEnrollment
	if err := json.Unmarshal(data, &le); err != nil || le.Token == "" || !strings.HasPrefix(le.URL, "http") {
		t.Fatalf("local enrollment = %+v, %v", le, err)
	}

	comp := env.client()
	e := comp.must(200, "POST", "/dc/enroll", map[string]any{"token": le.Token, "hostname": me})
	bearer := []string{"Authorization", "Bearer " + e["secret"].(string)}
	r := comp.do("POST", "/dc/poll", nil, bearer...)
	if r.status != 200 || r.body["kind"] != "provision" {
		t.Fatalf("poll after local enrollment = %d %v", r.status, r.body)
	}
	c.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	c.enroll()
	ctl := c.must(200, "GET", "/controllers", nil)["controllers"].([]any)[0].(map[string]any)
	if ctl["status"] != "installing" || ctl["auto_install"] != true {
		t.Fatalf("controller = %v", ctl)
	}
}

func TestControllerVersionState(t *testing.T) {
	for _, tc := range []struct {
		console, companion, host, want string
	}{
		{"0.4.8", "0.4.8", "0.4.8", "current"},
		{"0.4.8", "0.4.8", "", "current"},
		{"0.4.8", "0.4.7", "0.4.7", "outdated"},
		{"0.4.8", "0.4.8", "0.4.7", "outdated"},
		{"0.4.8", "0.4.9", "0.4.7", "outdated"},
		{"0.4.8", "0.4.9", "0.4.9", "ahead"},
		{"0.4.8-rc1", "0.4.8~rc1", "0.4.8~rc1", "current"},
		{"0.4.8", "", "", ""},
		{"test", "0.4.8", "0.4.8", ""},
	} {
		if got := versionState(tc.console, dcproto.Facts{Companion: tc.companion, Console: tc.host}); got != tc.want {
			t.Errorf("versionState(%q, %q, %q) = %q, want %q", tc.console, tc.companion, tc.host, got, tc.want)
		}
	}
}

// testControllerLAPS: the companion of the primary (dc1) changes root's
// password when the console asks; the replica's companion (dc2) has not
// announced the feature.
func testControllerLAPS(t *testing.T, admin, comp *client, bearer []string, id1, id2 string) {
	t.Helper()
	lapsOf := func(id string) map[string]any {
		for _, c := range admin.must(200, "GET", "/controllers/laps", nil)["controllers"].([]any) {
			if c := c.(map[string]any); c["id"] == id {
				return c["laps"].(map[string]any)
			}
		}
		t.Fatalf("controller %s not listed", id)
		return nil
	}
	policy := func(body any) map[string]any {
		t.Helper()
		r := comp.do("POST", "/dc/policy", body, bearer...)
		if r.status != 200 {
			t.Fatalf("policy = %d %v", r.status, r.body)
		}
		return r.body
	}
	// Off by default; an older companion (no body) is asked nothing.
	if l := lapsOf(id1); l["enabled"] != false || l["supported"] != false {
		t.Fatalf("laps = %v", l)
	}
	if p := policy(map[string]any{"features": []string{"laps"}}); p["laps"] != nil {
		t.Fatalf("asked while disabled: %v", p)
	}
	admin.expectErr(409, "laps_disabled", "POST", "/controllers/"+id1+"/laps/rotate", nil)
	admin.must(200, "PUT", "/devices/settings", map[string]any{"laps_controllers": true})
	if l := lapsOf(id1); l["enabled"] != true || l["supported"] != true {
		t.Fatalf("laps = %v", l)
	}
	if l := lapsOf(id2); l["supported"] != false {
		t.Fatalf("replica laps = %v", l)
	}
	admin.expectErr(409, "laps_unsupported", "POST", "/controllers/"+id2+"/laps/rotate", nil)
	admin.expectErr(404, "laps_not_set", "POST", "/controllers/"+id1+"/laps/reveal", nil)
	admin.expectErr(404, "not_found", "POST", "/controllers/not-a-uuid/laps/reveal", nil)
	if p := policy(nil); p["laps"] != nil {
		t.Fatalf("old companion asked: %v", p)
	}

	// First password: asked, reported, acknowledged, sealed.
	n1 := policy(map[string]any{"features": []string{"laps"}})["laps"].(map[string]any)["nonce"].(string)
	const pw = "Fictif-Root-7kQ!r2Xv_Pm9"
	p := policy(map[string]any{"features": []string{"laps"}, "laps": map[string]any{"nonce": n1, "account": "root", "password": pw}})
	if p["laps_ack"] != n1 || p["laps"] != nil {
		t.Fatalf("report = %v", p)
	}
	if l := lapsOf(id1); l["account"] != "root" || l["set_at"] == nil || l["pending"] != false || l["next_change"] == nil {
		t.Fatalf("laps = %v", l)
	}
	sec := admin.do("POST", "/controllers/"+id1+"/laps/reveal", nil)
	if sec.status != 200 || sec.body["password"] != pw || sec.body["account"] != "root" || sec.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("reveal = %d %v", sec.status, sec.body)
	}
	if l := admin.must(200, "POST", "/controllers/"+id1+"/laps/rotate", nil); l["pending"] != true || l["pending_reason"] != "manual" {
		t.Fatalf("rotate = %v", l)
	}
	if n2 := policy(map[string]any{"features": []string{"laps"}})["laps"].(map[string]any)["nonce"]; n2 == n1 {
		t.Fatal("same nonce")
	}

	// Audit: change, reveal, request; never the password.
	raw := ""
	for _, a := range []string{"dc.laps_change", "dc.laps_reveal", "dc.laps_rotate"} {
		ev := admin.must(200, "GET", "/audit?action="+a, nil)["events"].([]any)
		if len(ev) != 1 || ev[0].(map[string]any)["target_name"] != "dc1" {
			t.Fatalf("%s events = %v", a, ev)
		}
		raw += fmt.Sprint(ev)
	}
	if strings.Contains(raw, pw) {
		t.Fatal("password in the audit")
	}
}
