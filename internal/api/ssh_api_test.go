package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dpnac/libreds/internal/sshcli"
	"github.com/dpnac/libreds/internal/sso"
)

// newSSHKey returns a fresh ed25519 public key in authorized_keys format.
func newSSHKey(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), k
}

// parseCert reads an OpenSSH certificate and checks it certifies key and
// is signed by ca.
func parseCert(t *testing.T, text string, key ssh.PublicKey, ca string) *ssh.Certificate {
	t.Helper()
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil {
		t.Fatalf("certificate %q: %v", text, err)
	}
	c, ok := k.(*ssh.Certificate)
	if !ok {
		t.Fatalf("not a certificate: %q", text)
	}
	caKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ca))
	if err != nil {
		t.Fatal(err)
	}
	if string(c.Key.Marshal()) != string(key.Marshal()) || string(c.SignatureKey.Marshal()) != string(caKey.Marshal()) {
		t.Fatalf("certificate for another key or signed by another CA")
	}
	return c
}

func TestSSHAPI(t *testing.T) {
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	env.useSSO()
	admin.must(200, "PUT", "/sso/settings", map[string]any{"enabled": true, "issuer": ssoIssuer, "require_mfa": false})
	anon := env.client()
	pub, key := newSSHKey(t)

	// Off by default: no keys, nothing public.
	if st := admin.must(200, "GET", "/ssh/settings", nil); st["enabled"] != false || st["user_validity_hours"].(float64) != 12 || st["user_ca"] != nil {
		t.Fatalf("settings = %v", st)
	}
	anon.expectErr(409, "ssh_disabled", "GET", "/ssh/ca", nil)
	anon.expectErr(409, "ssh_disabled", "POST", "/ssh/device", map[string]any{"public_key": pub})
	anon.expectErr(401, "unauthorized", "PUT", "/ssh/settings", map[string]any{"enabled": true})

	// Read-only administrators read, do not change.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/ssh/settings", nil)
	ro.expectErr(403, "forbidden", "PUT", "/ssh/settings", map[string]any{"enabled": true})

	// Enabled: keys created once, kept when off and on again.
	if f := fields(t, admin.do("PUT", "/ssh/settings", map[string]any{"enabled": true, "user_validity_hours": 25})); f["user_validity_hours"] != "out_of_range" {
		t.Fatalf("fields = %v", f)
	}
	st := admin.must(200, "PUT", "/ssh/settings", map[string]any{"enabled": true, "user_validity_hours": 8})
	userCA, hostCA := st["user_ca"].(string), st["host_ca"].(string)
	if !strings.HasPrefix(userCA, "ssh-ed25519 ") || !strings.HasPrefix(hostCA, "ssh-ed25519 ") || userCA == hostCA {
		t.Fatalf("settings = %v", st)
	}
	admin.must(200, "PUT", "/ssh/settings", map[string]any{"enabled": false})
	if st := admin.must(200, "PUT", "/ssh/settings", map[string]any{"enabled": true}); st["user_ca"] != userCA || st["user_validity_hours"].(float64) != 8 {
		t.Fatalf("settings = %v", st)
	}
	ca := anon.must(200, "GET", "/ssh/ca", nil)
	domain := ca["domain"].(string)
	if ca["user_ca"] != userCA || ca["known_hosts"] != "@cert-authority *."+domain+" "+hostCA || domain == "" {
		t.Fatalf("ca = %v", ca)
	}

	// A directory user signed in to Mon espace.
	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Emma", "family_name": "Moreau"})
	user := cu["user"].(map[string]any)
	uid, login, temp := user["id"].(string), user["login"].(string), cu["password"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })
	u := env.client()
	u.expectErr(401, "unauthorized", "GET", "/account/ssh", nil)
	u.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": temp})
	if b := u.must(200, "POST", "/sign-in/password", map[string]string{"current_password": temp, "new_password": "Nouveau-passw0rd-SSH"}); b["stage"] != sso.StageFull {
		t.Fatalf("stage = %v", b)
	}
	// libreds-cli for Windows: absent, then served with its SHA-256.
	env.server.cliWindows = newAgentFile(t.TempDir(), "libreds-cli-windows-amd64.exe")
	u.expectErr(404, "not_found", "GET", "/account/ssh/cli/windows", nil)
	acc := u.must(200, "GET", "/account/ssh", nil)
	principals := []string{strings.ToLower(login), strings.ToLower(login) + "@" + domain}
	if acc["enabled"] != true || !slices.Equal(strs(acc["ca"].(map[string]any)["principals"]), principals) || acc["cli_windows"] != nil {
		t.Fatalf("account = %v", acc)
	}
	exe := []byte("MZ exécutable fictif")
	if err := os.WriteFile(env.server.cliWindows.path, exe, 0o644); err != nil {
		t.Fatal(err)
	}
	exeSum := sha256.Sum256(exe)
	cw, _ := u.must(200, "GET", "/account/ssh", nil)["cli_windows"].(map[string]any)
	if cw["sha256"] != hex.EncodeToString(exeSum[:]) || cw["size"] != float64(len(exe)) || cw["version"] != env.server.version {
		t.Fatalf("cli_windows = %v", cw)
	}
	res, err := u.hc.Get(env.srv.URL + apiPrefix + "/account/ssh/cli/windows")
	if err != nil {
		t.Fatal(err)
	}
	dl, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != 200 || string(dl) != string(exe) || res.Header.Get("X-Checksum-Sha256") != cw["sha256"] ||
		!strings.Contains(res.Header.Get("Content-Disposition"), `filename="libreds-cli.exe"`) {
		t.Fatalf("download = %d %q %v", res.StatusCode, dl, res.Header)
	}
	env.client().expectErr(401, "unauthorized", "GET", "/account/ssh/cli/windows", nil)

	// Certificate from Mon espace.
	if f := fields(t, u.do("POST", "/account/ssh/certificate", map[string]any{"public_key": "ssh-dss AAAA"})); f["public_key"] != "invalid" {
		t.Fatalf("fields = %v", f)
	}
	if f := fields(t, u.do("POST", "/account/ssh/certificate", map[string]any{"public_key": "ssh-mldsa87-p384@openssh.com AAAAB3NzaC1tbGRzYQ=="})); f["public_key"] != "post_quantum" {
		t.Fatalf("post-quantum fields = %v", f)
	}
	c := u.must(201, "POST", "/account/ssh/certificate", map[string]any{"public_key": pub})
	cert := parseCert(t, c["certificate"].(string), key, userCA)
	until := time.Unix(int64(cert.ValidBefore), 0) //nolint:gosec // test.
	if cert.CertType != ssh.UserCert || !slices.Equal(cert.ValidPrincipals, principals) || until.Before(time.Now().Add(7*time.Hour)) || until.After(time.Now().Add(9*time.Hour)) {
		t.Fatalf("certificate = %+v", cert)
	}
	// Extensions: a terminal, agent and port forwarding by default; X11
	// and ~/.ssh/rc only when allowed.
	extensions := func(c *ssh.Certificate) []string {
		var out []string
		for k := range c.Extensions {
			out = append(out, k)
		}
		slices.Sort(out)
		return out
	}
	if got := extensions(cert); !slices.Equal(got, []string{"permit-agent-forwarding", "permit-port-forwarding", "permit-pty"}) {
		t.Fatalf("extensions = %v", got)
	}
	if st := admin.must(200, "GET", "/ssh/settings", nil)["permit"].(map[string]any); st["pty"] != true || st["x11_forwarding"] != false {
		t.Fatalf("permit = %v", st)
	}
	admin.must(200, "PUT", "/ssh/settings", map[string]any{"permit": map[string]bool{"pty": true, "x11_forwarding": true}})
	c2 := u.must(201, "POST", "/account/ssh/certificate", map[string]any{"public_key": pub})
	if got := extensions(parseCert(t, c2["certificate"].(string), key, userCA)); !slices.Equal(got, []string{"permit-X11-forwarding", "permit-pty"}) {
		t.Fatalf("extensions after the change = %v", got)
	}
	admin.must(200, "PUT", "/ssh/settings", map[string]any{"permit": map[string]bool{"pty": true, "agent_forwarding": true, "port_forwarding": true}})

	// libreds-cli itself: the code shown is approved in Mon espace.
	cli, err := sshcli.New(env.srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	cli.HTTP, cli.PollEvery = env.srv.Client(), 20*time.Millisecond
	approved := make(chan int, 1)
	cred, err := cli.Login(context.Background(), "poste-cli", func(code, page string) {
		if !strings.HasSuffix(page, "/compte/ssh?code="+code) {
			t.Errorf("page = %q", page)
		}
		go func() { approved <- u.do("POST", "/account/ssh/device/"+code+"/approve", nil).status }()
	})
	if err != nil || <-approved != 200 || !slices.Equal(cred.Principals, principals) || cred.Cert.CertType != ssh.UserCert {
		t.Fatalf("libreds-cli: %+v, %v", cred, err)
	}
	if got, err := cli.CA(context.Background()); err != nil || got.KnownHosts != ca["known_hosts"] {
		t.Fatalf("CA = %+v, %v", got, err)
	}

	// The device flow step by step: start, approve, then the certificate once.
	cliPub, cliKey := newSSHKey(t)
	anon.expectErr(422, "validation_failed", "POST", "/ssh/device", map[string]any{"public_key": "pas une clé"})
	ds := anon.must(200, "POST", "/ssh/device", map[string]any{"public_key": cliPub, "client_name": "poste-01"})
	code, devCode := ds["user_code"].(string), ds["device_code"].(string)
	if !strings.HasPrefix(devCode, "lds_ssh_") || len(code) != 9 || ds["interval"].(float64) != 5 {
		t.Fatalf("device = %v", ds)
	}
	anon.expectErr(400, "authorization_pending", "POST", "/ssh/device/token", map[string]any{"device_code": devCode})
	anon.expectErr(401, "unauthorized", "POST", "/account/ssh/device/"+code+"/approve", nil)
	u.expectErr(404, "ssh_code_unknown", "GET", "/account/ssh/device/BBBB-BBBB", nil)
	loose := strings.ToLower(strings.ReplaceAll(code, "-", ""))
	if d := u.must(200, "GET", "/account/ssh/device/"+loose, nil); d["client_name"] != "poste-01" || d["fingerprint"] != ssh.FingerprintSHA256(cliKey) {
		t.Fatalf("request = %v", d)
	}
	if a := u.must(200, "POST", "/account/ssh/device/"+code+"/approve", nil); !slices.Equal(strs(a["principals"]), principals) {
		t.Fatalf("approve = %v", a)
	}
	u.expectErr(404, "ssh_code_unknown", "POST", "/account/ssh/device/"+code+"/approve", nil)
	got := anon.must(200, "POST", "/ssh/device/token", map[string]any{"device_code": devCode})
	parseCert(t, got["certificate"].(string), cliKey, userCA)
	anon.expectErr(400, "expired_token", "POST", "/ssh/device/token", map[string]any{"device_code": devCode})
	anon.expectErr(400, "expired_token", "POST", "/ssh/device/token", map[string]any{"device_code": "lds_ssh_inconnu"})

	// Refused.
	ds = anon.must(200, "POST", "/ssh/device", map[string]any{"public_key": cliPub, "client_name": "poste-02"})
	u.must(204, "POST", "/account/ssh/device/"+ds["user_code"].(string)+"/deny", nil)
	anon.expectErr(400, "access_denied", "POST", "/ssh/device/token", map[string]any{"device_code": ds["device_code"]})

	// Audited, without the certificates.
	if n := auditCount(t, env, "ssh.user_cert"); n != 4 {
		t.Errorf("ssh.user_cert entries = %d", n)
	}
	for _, a := range []string{"ssh.settings_update", "ssh.cli_denied"} {
		if auditCount(t, env, a) == 0 {
			t.Errorf("audit lacks %s", a)
		}
	}
	if raw := admin.do("GET", "/audit?action=ssh.", nil).raw; strings.Contains(raw, "ssh-ed25519-cert") || strings.Contains(raw, devCode) {
		t.Error("certificate or device code in the audit log")
	}

	// Off: Mon espace says so, signing is refused.
	admin.must(200, "PUT", "/ssh/settings", map[string]any{"enabled": false})
	if acc := u.must(200, "GET", "/account/ssh", nil); acc["enabled"] != false || acc["ca"] != nil {
		t.Fatalf("account = %v", acc)
	}
	u.expectErr(409, "ssh_disabled", "POST", "/account/ssh/certificate", map[string]any{"public_key": pub})

	// Disabled account: its certificates still valid are revoked, and the
	// servers get their serials.
	admin.must(200, "PUT", "/ssh/settings", map[string]any{"enabled": true})
	if got, _ := env.server.ssh.RevokedSerials(context.Background()); len(got) != 0 {
		t.Fatalf("revoked before = %v", got)
	}
	admin.must(200, "PATCH", "/users/"+uid, map[string]any{"enabled": false})
	revoked, err := env.server.ssh.RevokedSerials(context.Background())
	if err != nil || len(revoked) != 4 || !slices.Contains(revoked, cert.Serial) {
		t.Fatalf("revoked = %v, %v", revoked, err)
	}
	if auditCount(t, env, "ssh.user_cert.revoke") != 1 {
		t.Error("revocation not audited")
	}
}

// testSSHHost covers the SSH part of the agent sync: the user CA in the
// policy and a host certificate for the server's key.
func testSSHHost(t *testing.T, env *testEnv, admin, agent *client, devID string, facts map[string]any) {
	t.Helper()
	hostPub, hostKey := newSSHKey(t)
	sync := func() map[string]any {
		return agent.must(200, "POST", "/agent/sync", map[string]any{"facts": facts, "ssh_host": map[string]any{"public_key": hostPub}})
	}
	if r := sync(); r["policy"].(map[string]any)["ssh"] != nil || r["ssh_host_certificate"] != nil {
		t.Fatalf("SSH while off: %v", r)
	}
	st := admin.must(200, "PUT", "/ssh/settings", map[string]any{"enabled": true})
	r := sync()
	if keys := strs(r["policy"].(map[string]any)["ssh"].(map[string]any)["user_ca_keys"]); len(keys) != 1 || keys[0] != st["user_ca"] {
		t.Fatalf("policy = %v", r["policy"])
	}
	cert := parseCert(t, r["ssh_host_certificate"].(string), hostKey, st["host_ca"].(string))
	if cert.CertType != ssh.HostCert || len(cert.ValidPrincipals) == 0 || cert.ValidPrincipals[0] != "srvapi1" && !slices.Contains(cert.ValidPrincipals, "srvapi1") {
		t.Fatalf("host certificate = %+v", cert)
	}
	// The current certificate is still good: nothing new.
	again := agent.must(200, "POST", "/agent/sync", map[string]any{"facts": facts, "ssh_host": map[string]any{"public_key": hostPub, "certificate": r["ssh_host_certificate"]}})
	if again["ssh_host_certificate"] != nil {
		t.Fatalf("new certificate while the current one is good: %v", again)
	}
	if auditCount(t, env, "ssh.host_cert") != 1 {
		t.Error("host certificate not audited once")
	}
	_ = devID
	admin.must(200, "PUT", "/ssh/settings", map[string]any{"enabled": false})
}
