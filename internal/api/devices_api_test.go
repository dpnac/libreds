package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/directory"
)

// TestDevicesAPI enrolls a server against the Samba test DC: token,
// computer account with a one-time password, sync, rules, removal.
func TestDevicesAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	_, codes := admin.enroll()

	if ds := admin.must(200, "GET", "/devices", nil)["devices"].([]any); len(ds) != 0 {
		t.Fatalf("devices = %v", ds)
	}
	for _, kind := range []string{"hbac", "sudo"} {
		rs := admin.must(200, "GET", "/policies/"+kind, nil)["rules"].([]any)
		if len(rs) != 1 || rs[0].(map[string]any)["groups"].([]any)[0] != "Domain Admins" {
			t.Fatalf("%s rules = %v", kind, rs)
		}
	}
	if st := admin.must(200, "GET", "/devices/settings", nil); st["short_names"] != true {
		t.Fatalf("settings = %v", st)
	}

	// Tokens.
	admin.expectErr(422, "validation_failed", "POST", "/devices/tokens", map[string]any{"name": "", "uses": 5000})
	admin.expectErr(422, "validation_failed", "POST", "/devices/tokens", map[string]any{"name": "x", "ou": "OU=Absente,DC=example,DC=test"})
	// Windows installer: absent, then served with its SHA-256.
	env.server.agentMSI = newAgentFile(t.TempDir(), "libreds-agent-windows-amd64.msi")
	env.client().expectErr(404, "not_found", "GET", "/agent/windows.msi", nil)
	if tr := admin.must(201, "POST", "/devices/tokens", map[string]any{"name": "Sans MSI"}); tr["windows"] != nil || tr["dns"] != nil {
		t.Fatalf("token = %v", tr)
	}
	// A console named in the AD domain: the commands get a controller as DNS server.
	publicURL := env.server.cfg.HTTP.PublicURL
	if publicURL != "" {
		t.Fatalf("public_url = %q", publicURL)
	}
	env.server.cfg.HTTP.PublicURL = "https://libreds." + strings.ToUpper(os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN"))
	if tr := admin.must(201, "POST", "/devices/tokens", map[string]any{"name": "Console dans le domaine"}); tr["dns"] != os.Getenv("LIBREDS_TEST_SAMBA_ADDRESS") {
		t.Fatalf("token = %v", tr)
	}
	env.server.cfg.HTTP.PublicURL = publicURL
	// Without public_url, the console opened at a name in the domain.
	req := httptest.NewRequest(http.MethodPost, "https://libreds."+os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN")+apiPrefix+"/devices/tokens", nil)
	if base := env.server.baseURL(req); !strings.HasPrefix(base, "https://libreds.") || env.server.consoleDNS(context.Background(), base) != os.Getenv("LIBREDS_TEST_SAMBA_ADDRESS") {
		t.Fatalf("base %q", base)
	}
	msi := []byte("MSI fictif")
	if err := os.WriteFile(env.server.agentMSI.path, msi, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(msi)
	tw := admin.must(201, "POST", "/devices/tokens", map[string]any{"name": "Postes Windows"})["windows"].(map[string]any)
	// Without http.public_url: the address the console was reached at.
	if tw["msi_sha256"] != hex.EncodeToString(sum[:]) || tw["msi_url"] != env.srv.URL+"/api/v1/agent/windows.msi" {
		t.Fatalf("windows = %v", tw)
	}
	res, err := http.Get(env.srv.URL + apiPrefix + "/agent/windows.msi")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != 200 || string(got) != string(msi) || res.Header.Get("X-Checksum-Sha256") != tw["msi_sha256"] {
		t.Fatalf("msi = %d %q %v", res.StatusCode, got, res.Header)
	}
	tr := admin.must(201, "POST", "/devices/tokens", map[string]any{"name": "Serveurs web"})
	value := tr["value"].(string)
	tokID := tr["token"].(map[string]any)["id"].(string)
	if !strings.HasPrefix(value, "lds_enr_"+tokID+"_") {
		t.Fatalf("token %q", value)
	}
	if strings.Contains(admin.do("GET", "/devices/tokens", nil).raw, value[len(value)-10:]) {
		t.Fatal("a token value is listed")
	}

	// Enrollment.
	agent := env.client()
	facts := map[string]any{"hostname": "srvapi1", "fqdn": "srvapi1.example.test", "os": "Debian GNU/Linux 13 (trixie)", "agent_version": "test"}
	// Another last character (the secret may already end with x).
	wrong := value[:len(value)-1] + map[bool]string{true: "y", false: "x"}[strings.HasSuffix(value, "x")]
	agent.expectErr(401, "invalid_token", "POST", "/agent/enroll", map[string]any{"token": wrong, "facts": facts})
	agent.expectErr(422, "validation_failed", "POST", "/agent/enroll", map[string]any{"token": value, "facts": map[string]any{"hostname": "srv_bad"}})
	en := agent.must(200, "POST", "/agent/enroll", map[string]any{"token": value, "facts": facts})
	secret := en["secret"].(string)
	devID := en["device_id"].(string)
	if !strings.HasPrefix(secret, "lds_dev_"+devID+"_") || en["computer_name"] != "SRVAPI1" || len(en["one_time_password"].(string)) < 20 {
		t.Fatalf("enroll = %v", en)
	}
	pol := en["policy"].(map[string]any)
	if pol["short_names"] != true || len(pol["login_groups"].([]any)) != 1 || pol["login_groups"].([]any)[0] != "domain admins" {
		t.Fatalf("policy = %v", pol)
	}
	if s := pol["sudo"].([]any); len(s) != 1 || s[0].(map[string]any)["no_password"] != false {
		t.Fatalf("sudo = %v", s)
	}
	if ctl := pol["domain"].(map[string]any)["controllers"].([]any); len(ctl) != 1 {
		t.Fatalf("controllers = %v", ctl)
	}
	// The computer account exists; the token is used up.
	dev, _ := env.server.devices.List(context.Background())
	if len(dev) != 1 || !strings.HasPrefix(strings.ToLower(dev[0].ComputerDN), "cn=srvapi1,cn=computers,") {
		t.Fatalf("devices = %+v", dev)
	}
	agent.expectErr(401, "invalid_token", "POST", "/agent/enroll", map[string]any{"token": value, "facts": facts})
	value2 := admin.must(201, "POST", "/devices/tokens", map[string]any{"name": "Deux", "uses": 2})["value"].(string)
	agent.expectErr(409, "device_exists", "POST", "/agent/enroll", map[string]any{"token": value2, "facts": facts})

	// Enrolled, not joined yet.
	if d := admin.must(200, "GET", "/devices", nil)["devices"].([]any)[0].(map[string]any); d["joined"] != false || d["up_to_date"] != false {
		t.Fatalf("device = %v", d)
	}

	// Sync.
	agent.expectErr(401, "unauthorized", "POST", "/agent/sync", map[string]any{})
	agent.hdr = []string{"Authorization", "Bearer " + secret}
	sr := agent.must(200, "POST", "/agent/sync", map[string]any{"facts": facts, "applied_revision": pol["revision"]})
	if sr["policy"].(map[string]any)["revision"] != pol["revision"] || sr["interval"].(float64) <= 0 {
		t.Fatalf("sync = %v", sr)
	}
	// An agent restarting sends no revision: the one applied before stays.
	agent.must(200, "POST", "/agent/sync", map[string]any{"facts": facts})
	d0 := admin.must(200, "GET", "/devices", nil)["devices"].([]any)[0].(map[string]any)
	if d0["joined"] != true || d0["up_to_date"] != true || d0["last_seen_at"] == nil {
		t.Fatalf("device = %v", d0)
	}

	// Rules.
	admin.expectErr(422, "validation_failed", "POST", "/policies/hbac", map[string]any{"name": "R", "groups": []string{"Groupe Absent"}, "all_hosts": true})
	admin.expectErr(422, "validation_failed", "POST", "/policies/hbac", map[string]any{"name": "R", "groups": []string{"Domain Users"}})
	admin.expectErr(422, "validation_failed", "POST", "/policies/hbac", map[string]any{"name": "R", "groups": []string{"Domain Users"}, "hosts": []string{"inconnu"}})
	admin.expectErr(409, "name_taken", "POST", "/policies/sudo", map[string]any{"name": "Administrateurs du domaine", "groups": []string{"domain admins"}, "all_hosts": true})
	hb := admin.must(201, "POST", "/policies/hbac", map[string]any{"name": "Utilisateurs sur srvapi1", "groups": []string{"domain users"}, "hosts": []string{devID}})
	if hb["groups"].([]any)[0] != "Domain Users" || hb["enabled"] != true {
		t.Fatalf("rule = %v", hb)
	}
	su := admin.must(201, "POST", "/policies/sudo", map[string]any{"name": "Sans mot de passe", "groups": []string{"Domain Admins"}, "hosts": []string{devID}, "no_password": true})
	admin.must(200, "PUT", "/devices/settings", map[string]any{"short_names": false})
	p2 := agent.must(200, "POST", "/agent/sync", map[string]any{"facts": facts, "applied_revision": pol["revision"]})["policy"].(map[string]any)
	if p2["revision"] == pol["revision"] || p2["short_names"] != false || len(p2["login_groups"].([]any)) != 2 {
		t.Fatalf("policy = %v", p2)
	}
	if s := p2["sudo"].([]any); len(s) != 1 || s[0].(map[string]any)["no_password"] != true {
		t.Fatalf("sudo = %v", s)
	}
	if d := admin.must(200, "GET", "/devices", nil)["devices"].([]any)[0].(map[string]any); d["up_to_date"] != false {
		t.Fatalf("device = %v", d)
	}
	// The console's internal CA goes to the computers.
	env.server.devices.TrustedCAs = []string{"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"}
	pca := agent.must(200, "POST", "/agent/sync", map[string]any{"facts": facts})["policy"].(map[string]any)
	if cas := pca["trusted_cas"].([]any); len(cas) != 1 || cas[0] != env.server.devices.TrustedCAs[0] || pca["revision"] == p2["revision"] {
		t.Fatalf("policy = %v", pca)
	}
	env.server.devices.TrustedCAs = nil
	// The smart card authority and its CRL, when smart cards are on.
	env.server.devices.SmartCard = fakeSmartCardPolicy{CA: "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n", CRL: []byte{1, 2}}
	psc := agent.must(200, "POST", "/agent/sync", map[string]any{"facts": facts})["policy"].(map[string]any)
	if sc, ok := psc["smartcard"].(map[string]any); !ok || sc["ca"] == "" || sc["crl"] != "AQI=" {
		t.Fatalf("policy = %v", psc)
	}
	env.server.devices.SmartCard = nil
	// Disabling the rule takes NOPASSWD away.
	admin.must(200, "PUT", "/policies/sudo/"+su["id"].(string), map[string]any{"name": "Sans mot de passe", "groups": []string{"Domain Admins"}, "hosts": []string{devID}, "no_password": true, "enabled": false})
	p3 := agent.must(200, "POST", "/agent/sync", map[string]any{"facts": facts})["policy"].(map[string]any)
	if p3["sudo"].([]any)[0].(map[string]any)["no_password"] != false {
		t.Fatalf("policy = %v", p3)
	}

	testLAPS(t, env, admin, agent, devID, facts)
	testSSHHost(t, env, admin, agent, devID, facts)
	testAgentUpdate(t, env, admin, agent, devID, codes, hex.EncodeToString(sum[:]), len(msi))

	// Removal: the computer account goes, the secret stops working, rules
	// forget the device.
	admin.must(204, "DELETE", "/devices/"+devID, nil)
	agent.expectErr(401, "unauthorized", "POST", "/agent/sync", map[string]any{})
	conn, err := env.server.devices.Directory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Computer(context.Background(), "srvapi1"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("computer still there: %v", err)
	}
	if hosts := admin.must(200, "GET", "/policies/hbac", nil)["rules"].([]any); len(hosts) != 2 {
		t.Fatalf("rules = %v", hosts)
	}
	for _, r := range admin.must(200, "GET", "/policies/hbac", nil)["rules"].([]any) {
		if h := r.(map[string]any)["hosts"].([]any); len(h) != 0 {
			t.Fatalf("hosts = %v", h)
		}
	}
	admin.must(204, "DELETE", "/policies/hbac/"+hb["id"].(string), nil)
	admin.must(204, "DELETE", "/devices/tokens/"+tokID, nil)
	admin.expectErr(404, "not_found", "DELETE", "/devices/tokens/"+tokID, nil)

	audit := admin.do("GET", "/audit", nil).raw
	for _, a := range []string{"device_token.create", "device.enroll", "hbac_rule.create", "sudo_rule.update", "device_settings.update", "device.delete"} {
		if !strings.Contains(audit, a) {
			t.Errorf("audit lacks %s", a)
		}
	}
	if strings.Contains(audit, secret[len(secret)-12:]) || strings.Contains(audit, en["one_time_password"].(string)) {
		t.Error("a secret is in the audit log")
	}
}

// testAgentUpdate covers the agents' self-update through the API: off by
// default, confirmed with a code, the pilot wave, the order in the sync
// answer (with the MSI's checksum on Windows), the report, a retry.
func testAgentUpdate(t *testing.T, env *testEnv, admin, agent *client, devID string, codes []string, msiSum string, msiSize int) {
	t.Helper()
	env.server.devices.Version = "0.23.0"
	t.Cleanup(func() { env.server.devices.Version = "" })
	o := admin.must(200, "GET", "/agent-updates", nil)
	if o["settings"].(map[string]any)["mode"] != "off" || o["version"] != "0.23.0" || o["updatable"] != true || o["installer"] != true {
		t.Fatalf("overview = %v", o)
	}
	if w := o["windows"].(map[string]any); w["msi_sha256"] != msiSum || !strings.HasSuffix(w["msi_url"].(string), "/api/v1/agent/windows.msi") {
		t.Fatalf("windows = %v", w)
	}
	win := map[string]any{"platform": "windows", "hostname": "srvapi1", "agent_version": "0.22.0", "features": []string{agentproto.FeatureSelfUpdate}}
	if r := agent.must(200, "POST", "/agent/sync", map[string]any{"facts": win}); r["update"] != nil {
		t.Fatalf("order while off: %v", r["update"])
	}
	// RBAC, interactive code, validation.
	ro := env.client()
	p := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture8", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture8", "password": p})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": p, "new_password": "Delegue-passw0rd-8"})
	ro.must(200, "GET", "/agent-updates", nil)
	body := map[string]any{"mode": "pilot", "windows": true, "linux": true, "max_parallel": 5, "window_start": nil, "window_end": nil, "current_code": "000000"}
	ro.expectErr(403, "forbidden", "PUT", "/agent-updates", body)
	ro.expectErr(403, "forbidden", "PUT", "/devices/"+devID+"/agent-update", map[string]any{"pilot": true})
	admin.expectErr(422, "invalid_current_code", "PUT", "/agent-updates", body)
	body["current_code"], body["max_parallel"] = codes[0], 0
	if c := fieldErr(t, admin.do("PUT", "/agent-updates", body), "max_parallel"); c != "out_of_range" {
		t.Fatalf("max_parallel: %q", c)
	}
	body["current_code"], body["max_parallel"] = codes[1], 5
	if o := admin.must(200, "PUT", "/agent-updates", body); o["settings"].(map[string]any)["mode"] != "pilot" {
		t.Fatalf("overview = %v", o)
	}
	// Pilot wave.
	if r := agent.must(200, "POST", "/agent/sync", map[string]any{"facts": win}); r["update"] != nil {
		t.Fatal("order outside the pilot wave")
	}
	admin.expectErr(422, "validation_failed", "PUT", "/devices/"+devID+"/agent-update", map[string]any{})
	admin.expectErr(404, "not_found", "PUT", "/devices/inconnu/agent-update", map[string]any{"pilot": true})
	admin.must(204, "PUT", "/devices/"+devID+"/agent-update", map[string]any{"pilot": true})
	u := agent.must(200, "POST", "/agent/sync", map[string]any{"facts": win})["update"].(map[string]any)
	if u["version"] != "0.23.0" || u["sha256"] != msiSum || u["size"] != float64(msiSize) {
		t.Fatalf("order = %v", u)
	}
	id := u["id"].(string)
	admin.expectErr(409, "update_not_failed", "PUT", "/devices/"+devID+"/agent-update", map[string]any{"retry": true})
	r := agent.must(200, "POST", "/agent/sync", map[string]any{"facts": win,
		"update": map[string]any{"id": id, "version": "0.23.0", "state": "failed", "error": "msiexec a échoué (code 1603)", "output": "Journal"}})
	if r["update_ack"] != id || r["update"] != nil {
		t.Fatalf("report answer = %v", r)
	}
	d := admin.must(200, "GET", "/devices", nil)["devices"].([]any)[0].(map[string]any)["update"].(map[string]any)
	if d["state"] != "failed" || d["failures"] != float64(1) || d["error"] != "msiexec a échoué (code 1603)" || d["pilot"] != true ||
		d["supported"] != true || d["version_state"] != "outdated" || d["output"] != "Journal" {
		t.Fatalf("device update = %v", d)
	}
	admin.must(204, "PUT", "/devices/"+devID+"/agent-update", map[string]any{"retry": true})
	if r := agent.must(200, "POST", "/agent/sync", map[string]any{"facts": win}); r["update"] == nil {
		t.Fatal("no order after the retry")
	}
	o = admin.must(200, "GET", "/agent-updates", nil)
	if c := o["counts"].(map[string]any); c["total"] != float64(1) || c["outdated"] != float64(1) || c["sent"] != float64(1) || c["pilot"] != float64(1) {
		t.Fatalf("counts = %v", c)
	}
	body["current_code"], body["mode"] = codes[2], "off"
	admin.must(200, "PUT", "/agent-updates", body)
	audit := admin.do("GET", "/audit", nil).raw
	for _, a := range []string{"agent_update.settings", "device.update_pilot", "device.update_start", "device.update_finish", "device.update_retry"} {
		if !strings.Contains(audit, a) {
			t.Errorf("audit lacks %s", a)
		}
	}
}

// testLAPS covers the local administrator password: off by default, asked
// of agents that support it, stored sealed, shown with an audit entry,
// changed on demand, failures retried later.
func testLAPS(t *testing.T, env *testEnv, admin, agent *client, devID string, facts map[string]any) {
	t.Helper()
	lapsFacts := map[string]any{}
	for k, v := range facts {
		lapsFacts[k] = v
	}
	lapsFacts["features"] = []string{"laps"}
	device := func() map[string]any {
		for _, d := range admin.must(200, "GET", "/devices", nil)["devices"].([]any) {
			if d.(map[string]any)["id"] == devID {
				return d.(map[string]any)["laps"].(map[string]any)
			}
		}
		t.Fatal("device not listed")
		return nil
	}
	sync := func(f map[string]any, rep map[string]any) map[string]any {
		body := map[string]any{"facts": f}
		if rep != nil {
			body["laps"] = rep
		}
		return agent.must(200, "POST", "/agent/sync", body)
	}

	// Off by default.
	if r := sync(lapsFacts, nil); r["laps"] != nil {
		t.Fatalf("LAPS asked while off: %v", r)
	}
	if l := device(); l["enabled"] != false || l["supported"] != true {
		t.Fatalf("laps = %v", l)
	}
	admin.expectErr(409, "laps_disabled", "POST", "/devices/"+devID+"/laps/rotate", nil)
	admin.expectErr(404, "laps_not_set", "POST", "/devices/"+devID+"/laps/reveal", nil)
	admin.expectErr(422, "validation_failed", "PUT", "/devices/settings", map[string]any{"laps_max_age_days": 0})
	st := admin.must(200, "PUT", "/devices/settings", map[string]any{"laps_linux": true})
	if st["laps_linux"] != true || st["laps_windows"] != false || st["laps_max_age_days"].(float64) != 30 || st["laps_after_read_hours"].(float64) != 8 || st["short_names"] != false {
		t.Fatalf("settings = %v", st)
	}

	// An agent older than 0.5.0 is asked nothing.
	if r := sync(facts, nil); r["laps"] != nil {
		t.Fatalf("LAPS asked of an old agent: %v", r)
	}
	admin.expectErr(409, "laps_unsupported", "POST", "/devices/"+devID+"/laps/rotate", nil)

	// First password.
	n1 := sync(lapsFacts, nil)["laps"].(map[string]any)["nonce"].(string)
	if again := sync(lapsFacts, nil)["laps"].(map[string]any)["nonce"]; again != n1 {
		t.Fatalf("request changed: %v then %v", n1, again)
	}
	if l := device(); l["pending"] != true || l["pending_reason"] != "initial" {
		t.Fatalf("laps = %v", l)
	}
	const pw1, pw2 = "Fictif-Mdp-0001-AbCdEfGh", "Fictif-Mdp-0002-IjKlMnOp"
	r := sync(lapsFacts, map[string]any{"nonce": n1, "account": "root", "password": pw1, "set_at": time.Now().UTC().Format(time.RFC3339)})
	if r["laps_ack"] != n1 || r["laps"] != nil {
		t.Fatalf("report = %v", r)
	}
	// Sent again (acknowledgement lost): acknowledged, stored once.
	if r := sync(lapsFacts, map[string]any{"nonce": n1, "account": "root", "password": pw1}); r["laps_ack"] != n1 || r["laps"] != nil {
		t.Fatalf("report again = %v", r)
	}
	l := device()
	if l["account"] != "root" || l["pending"] != false || l["set_at"] == nil || l["next_change"] == nil || l["has_previous"] != false {
		t.Fatalf("laps = %v", l)
	}
	var sealed []byte
	if err := env.pool.QueryRow(context.Background(), `SELECT password FROM device_laps WHERE device_id = $1`, devID).Scan(&sealed); err != nil || strings.Contains(string(sealed), pw1) {
		t.Fatalf("stored password: %v", err)
	}

	// Shown: by device administrators only, with an audit entry.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.expectErr(403, "forbidden", "POST", "/devices/"+devID+"/laps/reveal", nil)
	ro.expectErr(403, "forbidden", "POST", "/devices/"+devID+"/laps/rotate", nil)
	if l := ro.must(200, "GET", "/devices", nil)["devices"].([]any)[0].(map[string]any)["laps"].(map[string]any); l["account"] != "root" {
		t.Fatalf("read-only laps = %v", l)
	}
	sec := admin.do("POST", "/devices/"+devID+"/laps/reveal", nil)
	if sec.status != 200 || sec.body["password"] != pw1 || sec.body["account"] != "root" || sec.body["changes_at"] == nil || sec.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("reveal = %d %v", sec.status, sec.body)
	}
	first := device()
	if first["revealed_at"] == nil || first["revealed_by"] != adminUser {
		t.Fatalf("laps = %v", first)
	}
	// Showing it again does not postpone the change.
	time.Sleep(10 * time.Millisecond)
	if again := admin.must(200, "POST", "/devices/"+devID+"/laps/reveal", nil); again["changes_at"] != sec.body["changes_at"] {
		t.Fatalf("second reveal moved the change: %v then %v", sec.body["changes_at"], again["changes_at"])
	}
	if l := device(); l["revealed_at"] != first["revealed_at"] {
		t.Fatalf("second reveal = %v", l)
	}

	// Changed on demand; a failure is shown and asked again later.
	if l := admin.must(200, "POST", "/devices/"+devID+"/laps/rotate", nil); l["pending"] != true || l["pending_reason"] != "manual" {
		t.Fatalf("rotate = %v", l)
	}
	n2 := sync(lapsFacts, nil)["laps"].(map[string]any)["nonce"].(string)
	if n2 == n1 {
		t.Fatal("same nonce")
	}
	if r := sync(lapsFacts, map[string]any{"nonce": n2, "error": "chpasswd: échec fictif"}); r["laps_ack"] != n2 || r["laps"] != nil {
		t.Fatalf("failure report = %v", r)
	}
	if l := device(); l["error"] != "chpasswd: échec fictif" || l["pending"] != false {
		t.Fatalf("laps = %v", l)
	}
	if r := sync(lapsFacts, nil); r["laps"] != nil {
		t.Fatalf("asked again at once after a failure: %v", r)
	}
	admin.must(200, "POST", "/devices/"+devID+"/laps/rotate", nil)
	n3 := sync(lapsFacts, nil)["laps"].(map[string]any)["nonce"].(string)
	sync(lapsFacts, map[string]any{"nonce": n3, "account": "root", "password": pw2})
	sec2 := admin.must(200, "POST", "/devices/"+devID+"/laps/reveal", nil)
	if sec2["password"] != pw2 || sec2["previous"].(map[string]any)["password"] != pw1 {
		t.Fatalf("reveal = %v", sec2)
	}
	if l := device(); l["error"] != nil || l["has_previous"] != true {
		t.Fatalf("laps = %v", l)
	}

	// Audit: changes, reveals and requests, never a password.
	raw := admin.do("GET", "/audit?limit=200", nil).raw
	for _, a := range []string{"device.laps_change", "device.laps_reveal", "device.laps_rotate"} {
		if !strings.Contains(raw, a) {
			t.Errorf("no %s in the audit", a)
		}
	}
	if strings.Contains(raw, pw1) || strings.Contains(raw, pw2) {
		t.Error("a password in the audit")
	}
	if n := strings.Count(admin.do("GET", "/audit?action=device.laps_change&limit=50", nil).raw, `"action":"device.laps_change"`); n != 2 {
		t.Errorf("laps_change entries = %d", n)
	}
	admin.must(200, "PUT", "/devices/settings", map[string]any{"laps_linux": false})
}

type fakeSmartCardPolicy agentproto.SmartCardPolicy

func (f fakeSmartCardPolicy) AgentPolicy(context.Context) (*agentproto.SmartCardPolicy, error) {
	p := agentproto.SmartCardPolicy(f)
	return &p, nil
}
