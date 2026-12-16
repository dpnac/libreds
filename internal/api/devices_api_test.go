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

	"github.com/dpnac/libreds/internal/directory"
)

// TestDevicesAPI enrolls a server against the Samba test DC: token,
// computer account with a one-time password, sync, rules, removal.
func TestDevicesAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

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
	// Disabling the rule takes NOPASSWD away.
	admin.must(200, "PUT", "/policies/sudo/"+su["id"].(string), map[string]any{"name": "Sans mot de passe", "groups": []string{"Domain Admins"}, "hosts": []string{devID}, "no_password": true, "enabled": false})
	p3 := agent.must(200, "POST", "/agent/sync", map[string]any{"facts": facts})["policy"].(map[string]any)
	if p3["sudo"].([]any)[0].(map[string]any)["no_password"] != false {
		t.Fatalf("policy = %v", p3)
	}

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
