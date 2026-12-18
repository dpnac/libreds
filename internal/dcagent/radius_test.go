package dcagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/selftls"
)

const (
	radClient1 = "0b6f3a52-1c1e-4a57-9d3e-6f0c2f1a7e01"
	radClient2 = "7c2d9e41-5b8a-4f6e-8c1d-2a3b4c5d6e02"
)

func radiusPolicy() *dcproto.RADIUS {
	return &dcproto.RADIUS{
		Revision: "r1", Domain: "entreprise.lan",
		Clients: []dcproto.RADIUSClient{
			{ID: radClient1, Name: "Borne accueil", Address: "192.0.2.10", Secret: "Secret-Fictif-01", RequireMessageAuthenticator: true},
			{ID: radClient2, Name: "Commutateurs", Address: "198.51.100.0/24", Secret: "Secret-Fictif-02"},
		},
		Rules: []dcproto.RADIUSRule{
			{Name: "Personnel", Clients: []string{radClient1}, Members: []string{"claire.bernard", "louis.petit"}, VLAN: "20"},
			{Name: "Tous", Members: []string{"claire.bernard", "hugo.roux"}},
		},
	}
}

func TestRenderRADIUS(t *testing.T) {
	c := radiusConfig{Policy: radiusPolicy(), Dir: "/etc/freeradius/3.0", Helper: "/usr/bin/libreds-dc", Socket: "/run/libreds-dc/radius.sock", AuthPort: 1812, AcctPort: 1813}
	mods, site, err := RenderRADIUS(c)
	must(t, err)
	for _, want := range []string{
		radiusHeader, "private_key_file = /etc/freeradius/3.0/libreds/server.key", `virtual_server = "libreds-inner"`,
		`ntlm_auth = "/usr/bin/libreds-dc radius-helper /run/libreds-dc/radius.sock mschap peap %{client:shortname} %{%{mschap:User-Name}:-None}`,
		`program = "/usr/bin/libreds-dc radius-helper /run/libreds-dc/radius.sock authz peap %{client:shortname}"`,
		"exec libreds_authz_mschap {", "mschap libreds_mschap_outer {",
	} {
		if !strings.Contains(mods, want) {
			t.Errorf("modules lack %q", want)
		}
	}
	for _, want := range []string{
		"port = 1812", "port = 1813",
		"client " + radClient1 + " {\n\t\tipaddr = 192.0.2.10\n\t\tsecret = \"Secret-Fictif-01\"\n\t\tshortname = " + radClient1 +
			"\n\t\trequire_message_authenticator = yes\n\t\tlimit_proxy_state = yes\n",
		"ipaddr = 198.51.100.0/24\n\t\tsecret = \"Secret-Fictif-02\"\n\t\tshortname = " + radClient2 +
			"\n\t\trequire_message_authenticator = auto\n",
		"ipaddr = 198.51.100.0/24", "server libreds-inner {", "libreds_authz_peap",
	} {
		if !strings.Contains(site, want) {
			t.Errorf("site lacks %q", want)
		}
	}
	// Anything that could escape its quotes is refused.
	for _, bad := range []dcproto.RADIUSClient{
		{ID: radClient1, Address: "192.0.2.10", Secret: `Secret"} client x {`},
		{ID: radClient1, Address: "192.0.2.10", Secret: "Secret\nFictif"},
		{ID: "x { }", Address: "192.0.2.10", Secret: "Secret-Fictif-01"},
		{ID: radClient1, Address: "2001:db8::1", Secret: "Secret-Fictif-01"},
		{ID: radClient1, Address: "0.0.0.0/0", Secret: "Secret-Fictif-01"},
	} {
		p := radiusPolicy()
		p.Clients = []dcproto.RADIUSClient{bad}
		if _, _, err := RenderRADIUS(radiusConfig{Policy: p, Dir: c.Dir, Helper: c.Helper, Socket: c.Socket}); err == nil {
			t.Errorf("client %+v accepted", bad)
		}
	}
	if _, _, err := RenderRADIUS(radiusConfig{Policy: radiusPolicy(), Dir: "/etc/free radius", Helper: c.Helper, Socket: c.Socket}); err == nil {
		t.Error("unsafe path accepted")
	}
	// EAP-TLS only with the smart card authority.
	if strings.Contains(mods, "libreds_tls_client") {
		t.Error("EAP-TLS without a client CA")
	}
	p := radiusPolicy()
	p.ClientCA = "-----BEGIN CERTIFICATE-----"
	mods, site, err = RenderRADIUS(radiusConfig{Policy: p, Dir: c.Dir, Helper: c.Helper, Socket: c.Socket})
	must(t, err)
	if !strings.Contains(mods, "ca_file = /etc/freeradius/3.0/libreds/clients.pem") || !strings.Contains(mods, "\ttls {\n\t\ttls = libreds_tls_client\n") ||
		!strings.Contains(mods, `authz tls %{client:shortname}"`) || !strings.Contains(site, "if (&TLS-Client-Cert-Serial) {\n\t\t\tlibreds_authz_tls") {
		t.Errorf("EAP-TLS:\n%s\n%s", mods, site)
	}
}

// radiusAgent is a test agent with Debian's FreeRADIUS layout installed.
func radiusAgent(t *testing.T) (*Agent, *fakeRunner, *int, *int) {
	t.Helper()
	a, f := testAgent(t, "dc1", "ENTREPRISE.LAN")
	must(t, os.MkdirAll(a.Paths.StateDir, 0o700))
	dir := a.Paths.FreeRADIUS
	for _, d := range []string{"mods-available", "mods-enabled", "sites-available", "sites-enabled"} {
		must(t, os.MkdirAll(filepath.Join(dir, d), 0o755))
	}
	must(t, os.WriteFile(filepath.Join(dir, "radiusd.conf"), []byte("# radiusd\n"), 0o640))
	for _, n := range []string{"mods-available/eap", "sites-available/default", "sites-available/inner-tunnel"} {
		must(t, os.WriteFile(filepath.Join(dir, n), []byte("# "+n+"\n"), 0o640))
	}
	must(t, os.Symlink("../mods-available/eap", filepath.Join(dir, "mods-enabled/eap")))
	must(t, os.Symlink("../sites-available/default", filepath.Join(dir, "sites-enabled/default")))
	must(t, os.Symlink("../sites-available/inner-tunnel", filepath.Join(dir, "sites-enabled/inner-tunnel")))
	a.radiusHelper = "/usr/bin/libreds-dc"
	restarts, stops := new(int), new(int)
	a.radiusRestart = func(context.Context) error { *restarts++; return nil }
	a.radiusStop = func(context.Context) error { *stops++; return nil }
	return a, f, restarts, stops
}

func TestApplyRADIUS(t *testing.T) {
	a, f, restarts, stops := radiusAgent(t)
	ctx := context.Background()
	dir := a.Paths.FreeRADIUS
	must(t, os.WriteFile(a.Paths.SambaConf, []byte("[global]\n\tworkgroup = ENTREPRISE\n\tntlm auth = ntlmv2-only\n[sysvol]\n\tntlm auth = no\n"), 0o644))

	// First policy: Samba accepts MS-CHAPv2, Debian's sites are replaced,
	// the configuration checked, FreeRADIUS restarted, with a
	// self-signed certificate for the companion's key.
	rep := a.radiusReport(ctx)
	if !rep.Installed || rep.PublicKey == "" || rep.CertNotAfter != nil || rep.Revision != "" {
		t.Fatalf("report = %+v", rep)
	}
	must(t, a.applyRADIUS(ctx, radiusPolicy(), "ENTREPRISE"))
	if smb := read(t, a.Paths.SambaConf); !strings.Contains(smb, "[global]\n\tntlm auth = mschapv2-and-ntlmv2-only\n\tworkgroup") ||
		strings.Contains(smb, "ntlmv2-only\n[sysvol]") || !strings.Contains(smb, "[sysvol]\n\tntlm auth = no") {
		t.Fatalf("smb.conf = %s", smb)
	}
	if !f.has("smbcontrol --configfile="+a.Paths.SambaConf+" all reload-config") || !f.has("freeradius -XC -d "+dir) || *restarts != 1 {
		t.Fatalf("calls %v, restarts %d", f.calls, *restarts)
	}
	for _, l := range defaultRADIUSLinks {
		if _, err := os.Lstat(filepath.Join(dir, l)); err == nil {
			t.Errorf("%s still enabled", l)
		}
	}
	if mustReadlink(t, filepath.Join(dir, "sites-enabled/libreds")) != "../sites-available/libreds" ||
		mustReadlink(t, filepath.Join(dir, "mods-enabled/libreds")) != "../mods-available/libreds" {
		t.Fatal("links")
	}
	if fi, err := os.Stat(filepath.Join(dir, "sites-available/libreds")); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("site mode: %v %v", fi, err)
	}
	rep = a.radiusReport(ctx)
	if rep.Revision != "r1" || rep.CertNotAfter == nil || rep.CertCA != "" || rep.CertSHA256 == "" || rep.Error != "" {
		t.Fatalf("report = %+v", rep)
	}
	leaf, ca, err := a.radiusInstalledCert()
	must(t, err)
	if !bytes.Equal(leaf.Raw, ca.Raw) || !slices.Equal(leaf.DNSNames, []string{"radius.entreprise.lan", "dc1.entreprise.lan"}) {
		t.Fatalf("self-signed = %v", leaf.DNSNames)
	}
	if !strings.Contains(read(t, filepath.Join(a.Paths.StateDir, "radius.json")), "Secret-Fictif-01") ||
		a.state.RADIUSRemoved["sites-enabled/default"] != "../sites-available/default" {
		t.Fatalf("state = %+v", a.state)
	}

	// Same policy: nothing rewritten, no restart; the certificate stays.
	f.calls = nil
	must(t, a.applyRADIUS(ctx, radiusPolicy(), "ENTREPRISE"))
	if *restarts != 1 || f.has("freeradius -XC") || f.has("smbcontrol") {
		t.Fatalf("calls %v, restarts %d", f.calls, *restarts)
	}
	if l2, _, _ := a.radiusInstalledCert(); !bytes.Equal(l2.Raw, leaf.Raw) {
		t.Fatal("self-signed certificate replaced")
	}

	// The console signs the key with its CA.
	caDir := filepath.Join(t.TempDir(), "tls")
	_, err = selftls.Ensure(caDir, []string{"console.entreprise.lan"}, time.Now())
	must(t, err)
	caPEM, caSHA, err := selftls.CA(caDir)
	must(t, err)
	pub, err := a.radiusKey()
	must(t, err)
	signed, err := selftls.Sign(caDir, []string{"radius.entreprise.lan", "dc1.entreprise.lan"}, &pub.PublicKey, time.Now())
	must(t, err)
	p := radiusPolicy()
	p.Certificate, p.CA = signed.CertPEM, caPEM
	must(t, a.applyRADIUS(ctx, p, "ENTREPRISE"))
	rep = a.radiusReport(ctx)
	if rep.CertCA != caSHA || *restarts != 2 || read(t, filepath.Join(dir, "libreds/ca.pem")) != caPEM {
		t.Fatalf("report %+v, restarts %d", rep, *restarts)
	}
	// Next rounds: the console sends only its CA; the certificate stays.
	p.Certificate = ""
	must(t, a.applyRADIUS(ctx, p, "ENTREPRISE"))
	if *restarts != 2 || a.radiusReport(ctx).CertCA != caSHA {
		t.Fatal("signed certificate replaced")
	}
	// A certificate for another key is refused; the files stay.
	other := radiusPolicy()
	other.CA = caPEM
	other.Certificate = signedForOtherKey(t, caDir)
	if err := a.applyRADIUS(ctx, other, "ENTREPRISE"); err == nil || !strings.Contains(err.Error(), "clé du serveur") {
		t.Fatalf("other key: %v", err)
	}
	if a.radiusReport(ctx).Error == "" || a.radiusReport(ctx).CertCA != caSHA {
		t.Fatal("error not reported or certificate changed")
	}

	// A configuration FreeRADIUS refuses is rolled back.
	f.fail["freeradius -XC"] = "rlm_eap: Failed to load\n/etc/x[3]: Error loading\nother"
	p2 := radiusPolicy()
	p2.Revision = "r2"
	p2.CA = caPEM
	p2.Clients = p2.Clients[:1]
	before := read(t, filepath.Join(dir, "sites-available/libreds"))
	err = a.applyRADIUS(ctx, p2, "ENTREPRISE")
	if err == nil || !strings.Contains(err.Error(), "Failed to load") || read(t, filepath.Join(dir, "sites-available/libreds")) != before || *restarts != 2 {
		t.Fatalf("refused config: %v, restarts %d", err, *restarts)
	}
	if pol, _ := a.currentRADIUS(); pol.Revision != "r1" {
		t.Fatalf("policy = %s", pol.Revision)
	}
	delete(f.fail, "freeradius -XC")

	// Off: Debian's configuration back, FreeRADIUS stopped.
	must(t, a.applyRADIUS(ctx, nil, ""))
	if *stops != 1 || mustReadlink(t, filepath.Join(dir, "sites-enabled/default")) != "../sites-available/default" ||
		mustReadlink(t, filepath.Join(dir, "mods-enabled/eap")) != "../mods-available/eap" {
		t.Fatalf("stops %d", *stops)
	}
	for _, n := range []string{"sites-enabled/libreds", "sites-available/libreds", "mods-available/libreds", "../../libreds-dc/radius.json"} {
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			t.Errorf("%s left", n)
		}
	}
	if pol, _ := a.currentRADIUS(); pol != nil || a.state.RADIUSRemoved != nil {
		t.Fatal("policy kept")
	}
	// Still off: nothing done.
	must(t, a.applyRADIUS(ctx, nil, ""))
	if *stops != 1 {
		t.Fatal("stopped again")
	}
}

func signedForOtherKey(t *testing.T, caDir string) string {
	t.Helper()
	b := &Agent{Paths: Paths{StateDir: t.TempDir()}}
	k, err := b.radiusKey()
	must(t, err)
	s, err := selftls.Sign(caDir, []string{"radius.entreprise.lan"}, &k.PublicKey, time.Now())
	must(t, err)
	return s.CertPEM
}

func TestRADIUSInstall(t *testing.T) {
	a, f, _, _ := radiusAgent(t)
	must(t, os.Remove(filepath.Join(a.Paths.FreeRADIUS, "radiusd.conf")))
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return now }
	f.fail["apt-get install"] = "E: Could not get lock /var/lib/dpkg/lock-frontend"
	err := a.applyRADIUS(ctx, radiusPolicy(), "ENTREPRISE")
	if err == nil || !strings.Contains(err.Error(), "lock-frontend") || !f.has("apt-get install -y -q freeradius") {
		t.Fatalf("install: %v", err)
	}
	if rep := a.radiusReport(ctx); rep.Installed || !strings.Contains(rep.Error, "FreeRADIUS") {
		t.Fatalf("report = %+v", rep)
	}
	// Not tried again for ten minutes.
	f.calls = nil
	if err := a.applyRADIUS(ctx, radiusPolicy(), "ENTREPRISE"); err == nil || f.has("apt-get") || !strings.Contains(err.Error(), "apt install freeradius") {
		t.Fatalf("retry: %v %v", err, f.calls)
	}
	now = now.Add(11 * time.Minute)
	delete(f.fail, "apt-get install")
	f.calls, f.envs = nil, nil
	must(t, a.applyRADIUS(ctx, radiusPolicy(), "ENTREPRISE"))
	if env := f.envs[slices.IndexFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, "apt-get") })]; !slices.Contains(env, "DEBIAN_FRONTEND=noninteractive") {
		t.Fatalf("env = %v", env)
	}
	if a.radiusReport(ctx).Error != "" {
		t.Fatal("error kept")
	}
}

// fakeNTLM answers like ntlm_auth for the accounts below.
func fakeNTLM(t *testing.T, inputs *[]string) func(context.Context, string) (string, error) {
	t.Helper()
	passwords := map[string]string{"claire.bernard": "Fictif-Passw0rd!", "hugo.roux": "Fictif-Passw0rd!", "louis.petit": "Fictif-Passw0rd!"}
	return func(_ context.Context, in string) (string, error) {
		*inputs = append(*inputs, in)
		f := map[string]string{}
		for _, line := range strings.Split(in, "\n") {
			if k, v, ok := strings.Cut(line, ": "); ok {
				f[strings.TrimSuffix(k, ":")] = strings.TrimSpace(v)
			}
		}
		ub, _ := base64.StdEncoding.DecodeString(f["Username"])
		u := string(ub)
		ch, _ := hex.DecodeString(f["LANMAN-Challenge"])
		switch {
		case u == "emma.moreau":
			return "Authenticated: No\nAuthentication-Error: The referenced account is currently disabled and cannot be logged on to.\n.\n", nil
		case passwords[u] == "":
			return "Authenticated: No\nAuthentication-Error: The specified account does not exist.\n.\n", nil
		case f["NT-Domain"] == "ENTREPRISE" && f["NT-Response"] == hex.EncodeToString(ntResponse(passwords[u], ch)):
			return "Authenticated: Yes\nUser-Session-Key: 91A30B5FA30A781977BBA24F5F5B398E\n.\n", nil
		}
		return "Authenticated: No\nAuthentication-Error: When trying to update a password, this return status indicates that the value provided as the current password is not correct.\n.\n", nil
	}
}

func TestRADIUSHelper(t *testing.T) {
	a, _, _, _ := radiusAgent(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var inputs []string
	a.ntlmAuth = fakeNTLM(t, &inputs)
	done := make(chan error, 1)
	go func() { done <- a.ServeRADIUS(ctx) }()
	sock := a.Paths.RADIUSSocket
	for range 100 {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket: %v %v", fi, err)
	}
	helper := func(env map[string]string, args ...string) (int, string) {
		var out bytes.Buffer
		code := RADIUSHelper(append([]string{sock}, args...), func(k string) string { return env[k] }, &out)
		return code, out.String()
	}
	pap := func(user, pw string) map[string]string {
		return map[string]string{"USER_NAME": `"` + user + `"`, "USER_PASSWORD": pw, "CALLING_STATION_ID": `"02-00-00-00-00-01"`}
	}

	// RADIUS off on this controller: everything refused.
	if code, _ := helper(pap("claire.bernard", `"Fictif-Passw0rd!"`), "pap", "pap", radClient1); code != 1 {
		t.Fatalf("off: %d", code)
	}
	must(t, a.setRADIUSPolicy(radiusPolicy(), "ENTREPRISE"))

	// PAP: the password never reaches a command line; escaped as
	// rlm_exec writes it.
	if code, out := helper(pap(`ENTREPRISE\\Claire.Bernard`, `"Fictif-Passw0rd\041"`), "pap", "pap", radClient1); code != 0 || out != "" {
		t.Fatalf("pap = %d %q", code, out)
	}
	if strings.Contains(strings.Join(inputs, ""), "Fictif-Passw0rd") || !strings.Contains(inputs[0], "Username:: Y2xhaXJlLmJlcm5hcmQ=\n") {
		t.Fatalf("ntlm_auth input = %q", inputs[0])
	}
	if code, out := helper(pap("louis.petit", `"faux"`), "pap", "pap", radClient1); code != 1 || !strings.Contains(out, "0xc000006d") {
		t.Fatalf("bad password = %d %q", code, out)
	}
	if code, _ := helper(pap("emma.moreau", `"Fictif-Passw0rd!"`), "pap", "pap", radClient1); code != 1 {
		t.Fatal("disabled account accepted")
	}

	// Authorization: first matching rule, its VLAN.
	if code, out := helper(map[string]string{"USER_NAME": `"claire.bernard@entreprise.lan"`}, "authz", "pap", radClient1); code != 0 ||
		out != "Tunnel-Type = VLAN, Tunnel-Medium-Type = IEEE-802, Tunnel-Private-Group-Id = \"20\"\n" {
		t.Fatalf("authz = %d %q", code, out)
	}
	if code, out := helper(map[string]string{"USER_NAME": `"claire.bernard"`}, "authz", "pap", radClient2); code != 0 || out != "" {
		t.Fatalf("authz other client = %d %q", code, out)
	}
	if code, _ := helper(map[string]string{"USER_NAME": `"louis.petit"`}, "authz", "peap", radClient2); code != 1 {
		t.Fatal("louis.petit accepted through the switches")
	}

	// EAP-TLS: the account is the card's, not the identity sent.
	tlsEnv := func(serial string) map[string]string {
		return map[string]string{"USER_NAME": `"anonymous"`, "TLS_CLIENT_CERT_SERIAL": `"` + serial + `"`}
	}
	if code, _ := helper(tlsEnv("0a1b"), "authz", "tls", radClient1); code != 1 {
		t.Fatal("EAP-TLS accepted without a client CA")
	}
	tp := radiusPolicy()
	tp.ClientCA = "ca"
	tp.Certificates = []dcproto.RADIUSCertificate{{Serial: "a1b", Login: "Louis.Petit"}}
	must(t, a.setRADIUSPolicy(tp, "ENTREPRISE"))
	if code, out := helper(tlsEnv("00:0A:1B"), "authz", "tls", radClient1); code != 0 || !strings.Contains(out, `"20"`) {
		t.Fatalf("EAP-TLS = %d %q", code, out)
	}
	if code, _ := helper(tlsEnv("0a1c"), "authz", "tls", radClient1); code != 1 {
		t.Fatal("unknown certificate accepted")
	}
	if code, _ := helper(tlsEnv("0a1b"), "authz", "tls", radClient2); code != 1 {
		t.Fatal("louis.petit accepted through the switches by certificate")
	}
	must(t, a.setRADIUSPolicy(radiusPolicy(), "ENTREPRISE"))

	// MS-CHAP: the NT key for rlm_mschap.
	ch := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	resp := hex.EncodeToString(ntResponse("Fictif-Passw0rd!", ch))
	if code, out := helper(nil, "mschap", "peap", radClient1, "hugo.roux", hex.EncodeToString(ch), resp); code != 0 || out != "NT_KEY: 91A30B5FA30A781977BBA24F5F5B398E\n" {
		t.Fatalf("mschap = %d %q", code, out)
	}
	if code, _ := helper(nil, "mschap", "peap", radClient1, "hugo.roux", "00", "00"); code != 1 {
		t.Fatal("bad challenge accepted")
	}
	if code, _ := helper(nil, "unknown", "x", radClient1); code != 2 {
		t.Fatal("unknown mode")
	}

	// Events for the console, then forgotten once sent.
	rep := a.radiusReport(context.Background())
	type ev struct{ user, method, result, reason, rule, vlan string }
	var got []ev
	for _, e := range rep.Events {
		got = append(got, ev{e.User, e.Method, e.Result, e.Reason, e.Rule, e.VLAN})
	}
	want := []ev{
		{"louis.petit", "pap", "reject", "bad_password", "", ""},
		{"emma.moreau", "pap", "reject", "account_disabled", "", ""},
		{"claire.bernard", "pap", "accept", "", "Personnel", "20"},
		{"claire.bernard", "pap", "accept", "", "Tous", ""},
		{"louis.petit", "peap", "reject", "no_rule", "", ""},
		{"anonymous", "tls", "reject", "certificate_refused", "", ""},
		{"louis.petit", "tls", "accept", "", "Personnel", "20"},
		{"anonymous", "tls", "reject", "certificate_refused", "", ""},
		{"louis.petit", "tls", "reject", "no_rule", "", ""},
	}
	if !slices.Equal(got, want) || rep.Events[0].MAC != "02-00-00-00-00-01" || rep.Events[0].Client != radClient1 {
		t.Fatalf("events = %+v", rep.Events)
	}
	a.recordRADIUS(dcproto.RADIUSEvent{User: "nouveau"})
	a.ackRADIUSEvents(len(rep.Events))
	if r := a.radiusReport(context.Background()); len(r.Events) != 1 || r.Events[0].User != "nouveau" {
		t.Fatalf("after ack = %+v", r.Events)
	}

	cancel()
	must(t, <-done)
	if code, _ := helper(pap("claire.bernard", `"x"`), "pap", "pap", radClient1); code != 2 {
		t.Fatal("answered without the companion")
	}
}

func TestRADIUSEventsBounded(t *testing.T) {
	a := &Agent{}
	for i := range radiusMaxEvents + 10 {
		a.recordRADIUS(dcproto.RADIUSEvent{User: strings.Repeat("u", i%3+1)})
	}
	if len(a.radius.events) != radiusMaxEvents {
		t.Fatalf("events = %d", len(a.radius.events))
	}
}

func TestNTResponse(t *testing.T) {
	// RFC 2759, 9.2.
	ch, _ := hex.DecodeString("D02E4386BCE91226")
	if got := strings.ToUpper(hex.EncodeToString(ntHash("clientPass"))); got != "44EBBA8D5312B8D611474411F56989AE" {
		t.Fatalf("NT hash = %s", got)
	}
	if got := strings.ToUpper(hex.EncodeToString(ntResponse("clientPass", ch))); got != "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF" {
		t.Fatalf("response = %s", got)
	}
}

func TestRADIUSText(t *testing.T) {
	for in, want := range map[string]string{
		`"abc"`: "abc", `abc`: "abc", `"a\"b\\c"`: `a"b\c`, `"\303\251t\303\251"`: "été", `"a\nb"`: "a\nb", `"x\"`: `x\`, `""`: "",
	} {
		if got := unquoteRADIUS(in); got != want {
			t.Errorf("unquote(%s) = %q", in, got)
		}
	}
	for in, want := range map[string]string{
		"Claire.Bernard": "claire.bernard", `ENTREPRISE\Claire.Bernard`: "claire.bernard", "claire.bernard@Entreprise.lan": "claire.bernard",
		" hugo.roux ": "hugo.roux", "host/pc01.entreprise.lan": "", "": "", "a\x00b": "", "@entreprise.lan": "",
	} {
		if got := normalizeRADIUSUser(in); got != want {
			t.Errorf("normalize(%q) = %q", in, got)
		}
	}
	for msg, want := range map[string]string{
		"": dcproto.ReasonPassword,
		"When trying to update a password, this return status indicates that the value provided as the current password is not correct.":          dcproto.ReasonPassword,
		"The referenced account is currently disabled and cannot be logged on to.":                                                                dcproto.ReasonDisabled,
		"The user account has been automatically locked because too many invalid logon attempts or password change attempts have been requested.": dcproto.ReasonLocked,
		"The user account has expired.":                                          dcproto.ReasonAccount,
		"The user's password has expired.":                                       dcproto.ReasonExpired,
		"The specified account does not exist.":                                  dcproto.ReasonUnknown,
		"No logon servers are currently available to service the logon request.": dcproto.ReasonError,
	} {
		if got := ntlmReason(msg); got != want {
			t.Errorf("reason(%q) = %q, want %q", msg, got, want)
		}
	}
	if vlanReply("20 x") != nil || len(vlanReply("invites")) != 3 || vlanReply("") != nil {
		t.Error("vlanReply")
	}
}

func TestRADIUSCertificateRenewal(t *testing.T) {
	a, _, restarts, _ := radiusAgent(t)
	ctx := context.Background()
	must(t, os.WriteFile(a.Paths.SambaConf, []byte("[global]\n\tntlm auth = mschapv2-and-ntlmv2-only\n"), 0o644))
	now := time.Now()
	a.now = func() time.Time { return now }
	must(t, a.applyRADIUS(ctx, radiusPolicy(), "ENTREPRISE"))
	first, _, err := a.radiusInstalledCert()
	must(t, err)
	// Near its end, the self-signed certificate is replaced.
	now = first.NotAfter.Add(-10 * 24 * time.Hour)
	must(t, a.applyRADIUS(ctx, radiusPolicy(), "ENTREPRISE"))
	second, _, err := a.radiusInstalledCert()
	must(t, err)
	if bytes.Equal(first.Raw, second.Raw) || *restarts != 2 {
		t.Fatalf("not renewed (restarts %d)", *restarts)
	}
	sum := sha256.Sum256(second.Raw)
	if rep := a.radiusReport(ctx); rep.CertSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("report")
	}
	// Another host name (a renamed controller) also replaces it.
	a.hostname = func() (string, error) { return "dc3", nil }
	must(t, a.applyRADIUS(ctx, radiusPolicy(), "ENTREPRISE"))
	third, _, _ := a.radiusInstalledCert()
	if !slices.Contains(third.DNSNames, "dc3.entreprise.lan") {
		t.Fatalf("names = %v", third.DNSNames)
	}
}

// TestRADIUSDirs: directories left private by UMask=0077 (0.7.0) are made
// reachable again for freerad.
func TestRADIUSDirs(t *testing.T) {
	a, _ := testAgent(t, "dc1", "ENTREPRISE.LAN")
	certs := filepath.Join(a.Paths.FreeRADIUS, "libreds")
	sockDir := filepath.Dir(a.Paths.RADIUSSocket)
	for _, d := range []string{certs, sockDir} {
		must(t, os.MkdirAll(d, 0o700))
		must(t, os.Chmod(d, 0o700))
	}
	must(t, a.radiusDirs(-1))
	for _, d := range []string{certs, sockDir} {
		fi, err := os.Stat(d)
		must(t, err)
		if fi.Mode().Perm() != 0o755 {
			t.Errorf("%s: mode %v", d, fi.Mode().Perm())
		}
	}
}

func TestValidRADIUSSecret(t *testing.T) {
	for s, want := range map[string]bool{
		"Fictif-Secret-1":       true,
		"ancien$secret":         true, // a lone $ is not expanded (secrets of 0.7.5)
		"secret-${confdir}":     false,
		"secret-$ENV{HOME}-123": false,
		`guillemet"dedans`:      false,
		"court":                 false,
	} {
		if got := validRADIUSSecret(s); got != want {
			t.Errorf("validRADIUSSecret(%q) = %v", s, got)
		}
	}
}

func TestRadiusChangeRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	must(t, os.WriteFile(victim, []byte("keep"), 0o600))
	c := &radiusChange{gid: -1}

	// A link where a file goes is refused, never written through.
	link := filepath.Join(dir, "libreds.conf")
	must(t, os.Symlink(victim, link))
	if err := c.write(link, []byte("new"), 0o640); err == nil || !strings.Contains(err.Error(), "lien symbolique") {
		t.Fatalf("write through a link: err = %v", err)
	}
	// A link where an unchanged file sits is not chmod'ed through.
	if err := c.own(link, 0o644); err == nil {
		t.Fatal("own followed a link")
	}
	st, err := os.Stat(victim)
	must(t, err)
	if data, _ := os.ReadFile(victim); string(data) != "keep" || st.Mode().Perm() != 0o600 {
		t.Fatalf("victim changed: %q %v", data, st.Mode().Perm())
	}

	// A regular file is replaced with the given mode.
	file := filepath.Join(dir, "site")
	must(t, os.WriteFile(file, []byte("old"), 0o600))
	must(t, c.write(file, []byte("new"), 0o640))
	st, err = os.Lstat(file)
	must(t, err)
	if data, _ := os.ReadFile(file); string(data) != "new" || st.Mode().Perm() != 0o640 {
		t.Fatalf("file = %q %v", data, st.Mode().Perm())
	}
	c.rollback()
	if data, _ := os.ReadFile(file); string(data) != "old" {
		t.Fatalf("rollback = %q", data)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}
