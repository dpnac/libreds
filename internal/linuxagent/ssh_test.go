package linuxagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/agentproto"
)

var (
	_ agent.SSHHostSystem = (*Linux)(nil)
	_ agent.SSHKeysSystem = (*Linux)(nil)
)

func TestPrincipals(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
	for user, want := range map[string]string{
		"root": "", "alice": "", "Emma.Moreau": "emma.moreau\n", "emma.moreau@example.test": "emma.moreau@example.test\n",
		"": "", "a b": "", "a:b": "", "x\ny": "",
	} {
		var out bytes.Buffer
		if err := Principals(&out, user, strings.NewReader(passwd)); err != nil || out.String() != want {
			t.Errorf("Principals(%q) = %q, %v; want %q", user, out.String(), err, want)
		}
	}
}

func sshKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func hostCert(t *testing.T, ca ssh.Signer, key ssh.PublicKey) string {
	t.Helper()
	c := &ssh.Certificate{Key: key, CertType: ssh.HostCert, ValidPrincipals: []string{"srv-web1"}, ValidBefore: ssh.CertTimeInfinity}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(c))
}

func TestApplySSH(t *testing.T) {
	r := &fakeRunner{}
	a := newTestAgent(t, r)
	ctx := context.Background()
	_, userCA := sshKey(t)
	pol := &agentproto.SSHPolicy{UserCAKeys: []string{userCA}}
	read := func(p string) string {
		b, _ := os.ReadFile(a.path(p))
		return string(b)
	}
	write := func(p, data string) {
		if err := os.MkdirAll(filepath.Dir(a.path(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(a.path(p), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// No SSH server: nothing.
	if err := a.applySSH(ctx, agentproto.Policy{SSH: pol}, false); err != nil || len(r.calls) != 0 {
		t.Fatalf("without sshd: %v, %v", err, r.calls)
	}
	if _, ok := a.SSHHostKey(); ok {
		t.Fatal("host key without sshd")
	}
	// sshd_config without the drop-in directory: said, nothing written.
	write(sshdConfig, "PermitRootLogin no\n")
	if err := a.applySSH(ctx, agentproto.Policy{SSH: pol}, false); err == nil || !strings.Contains(err.Error(), "sshd_config.d") {
		t.Fatalf("err = %v", err)
	}
	write(sshdConfig, "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n")

	// Configured, checked, reloaded.
	if err := a.applySSH(ctx, agentproto.Policy{SSH: pol}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(sshUserCAFile), userCA+"\n") || read(sshdDropIn) != SSHDConf(SSHDOptions{CA: true}) || !r.ran("sshd -t") || !r.ran("systemctl reload ssh") {
		t.Fatalf("drop-in %q, calls %v", read(sshdDropIn), r.calls)
	}
	if !strings.Contains(SSHDConf(SSHDOptions{CA: true}), "AuthorizedPrincipalsCommand /usr/bin/libreds-agent ssh-principals %u\n") {
		t.Fatal(SSHDConf(SSHDOptions{CA: true}))
	}
	if !strings.Contains(SSHDConf(SSHDOptions{CA: true}), "RevokedKeys /etc/ssh/libreds_revoked.krl\n") || len(read(sshRevoked)) == 0 {
		t.Fatalf("revocation list missing: %q", read(sshRevoked))
	}
	r.calls = nil
	if err := a.applySSH(ctx, agentproto.Policy{SSH: pol}, false); err != nil || len(r.calls) != 0 {
		t.Fatalf("unchanged: %v, %v", err, r.calls)
	}
	// Revoked certificates: a new list, read by sshd at each connection.
	empty := read(sshRevoked)
	pol.RevokedSerials = []uint64{42, 7}
	if err := a.applySSH(ctx, agentproto.Policy{SSH: pol}, false); err != nil || len(r.calls) != 0 || read(sshRevoked) == empty {
		t.Fatalf("revoked: %v, %v", err, r.calls)
	}
	if _, err := os.Stat(a.path(sshRevoked) + origSuffix); !os.IsNotExist(err) {
		t.Fatal("former list kept as an administrator's file")
	}
	pol.RevokedSerials = nil

	// Host certificate: for the host key only.
	host, hostPub := sshKey(t)
	if _, ok := a.SSHHostKey(); ok {
		t.Fatal("host key while absent")
	}
	write(sshHostKey, hostPub+" root@srv-web1\n")
	h, ok := a.SSHHostKey()
	if !ok || h.PublicKey != hostPub+" root@srv-web1" || h.Certificate != "" {
		t.Fatalf("host = %+v", h)
	}
	ca, _ := sshKey(t)
	other, _ := sshKey(t)
	st := &agent.State{Policy: agentproto.Policy{SSH: pol}}
	if err := a.InstallSSHHostCertificate(ctx, st, hostCert(t, ca, other.PublicKey())); err == nil {
		t.Fatal("certificate of another key installed")
	}
	cert := hostCert(t, ca, host.PublicKey())
	r.calls = nil
	if err := a.InstallSSHHostCertificate(ctx, st, cert); err != nil {
		t.Fatal(err)
	}
	if h, _ := a.SSHHostKey(); h.Certificate != strings.TrimSpace(cert) || read(sshdDropIn) != SSHDConf(SSHDOptions{CA: true, HostCert: true}) || !r.ran("systemctl reload ssh") {
		t.Fatalf("after install: %q, %v", read(sshdDropIn), r.calls)
	}

	// A configuration sshd refuses is not left in place.
	write(sshdDropIn, "# old\n")
	r.fail = func(name string, _ []string) bool { return name == "sshd" }
	if err := a.applySSH(ctx, agentproto.Policy{SSH: pol}, false); err == nil || read(sshdDropIn) != "# old\n" {
		t.Fatalf("refused: %v, %q", err, read(sshdDropIn))
	}
	r.fail = nil

	// Off: everything the agent wrote goes.
	if err := a.applySSH(ctx, agentproto.Policy{}, false); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{sshdDropIn, sshUserCAFile, sshHostCert, sshRevoked} {
		if _, err := os.Stat(a.path(f)); !os.IsNotExist(err) {
			t.Errorf("%s still there", f)
		}
	}
	if _, err := os.Stat(a.path(sshHostKey)); err != nil {
		t.Error("host key removed")
	}
}

func TestApplySSHKeys(t *testing.T) {
	r := &fakeRunner{}
	a := newTestAgent(t, r)
	ctx := context.Background()
	read := func(p string) string {
		b, _ := os.ReadFile(a.path(p))
		return string(b)
	}
	write := func(p, data string) {
		if err := os.MkdirAll(filepath.Dir(a.path(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(a.path(p), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, k1 := sshKey(t)
	_, k2 := sshKey(t)
	pol := agentproto.Policy{Domain: agentproto.Domain{Name: "Entreprise.lan"}, SSHKeys: []agentproto.SSHUserKeys{
		{User: "C.Martin", Keys: []string{`from="192.0.2.0/24" ` + k1 + " portable", k2}},
		{User: "svc.build", Keys: []string{k2, "bad\nline"}},
		{User: "../etc", Keys: []string{k1}},
	}}
	write(sshdConfig, "Include /etc/ssh/sshd_config.d/*.conf\nAuthorizedKeysFile .ssh/authorized_keys\n")
	if err := a.applySSH(ctx, pol, false); err != nil {
		t.Fatal(err)
	}
	alice := filepath.Join(sshKeysDir, "c.martin@entreprise.lan")
	if got := read(alice); got != header+`from="192.0.2.0/24" `+k1+" portable\n"+k2+"\n" {
		t.Errorf("keys file = %q", got)
	}
	if got := read(filepath.Join(sshKeysDir, "svc.build@entreprise.lan")); got != header+k2+"\n" {
		t.Errorf("service keys = %q", got)
	}
	if st, err := os.Stat(a.path(alice)); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("mode: %v %v", st, err)
	}
	if entries, _ := os.ReadDir(a.path(sshKeysDir)); len(entries) != 2 {
		t.Errorf("files = %v", entries)
	}
	want := SSHDConf(SSHDOptions{KeysFiles: ".ssh/authorized_keys /etc/ssh/libreds_authorized_keys/%u"})
	if read(sshdDropIn) != want || strings.Contains(want, "TrustedUserCAKeys") || !r.ran("sshd -t") || !r.ran("systemctl reload ssh") {
		t.Fatalf("drop-in %q, calls %v", read(sshdDropIn), r.calls)
	}
	// Keys change: files only, sshd reads them at each connection.
	r.calls = nil
	pol.ShortNames = true
	pol.SSHKeys = pol.SSHKeys[:1]
	if err := a.applySSH(ctx, pol, false); err != nil || len(r.calls) != 0 {
		t.Fatalf("keys changed: %v, %v", err, r.calls)
	}
	if entries, _ := os.ReadDir(a.path(sshKeysDir)); len(entries) != 2 || entries[0].Name() != "c.martin" || entries[1].Name() != "c.martin@entreprise.lan" {
		t.Errorf("files after change = %v", entries)
	}
	// With the authority too.
	_, userCA := sshKey(t)
	pol.SSH = &agentproto.SSHPolicy{UserCAKeys: []string{userCA}}
	if err := a.applySSH(ctx, pol, false); err != nil {
		t.Fatal(err)
	}
	if got := read(sshdDropIn); !strings.Contains(got, "AuthorizedKeysFile ") || !strings.Contains(got, "TrustedUserCAKeys ") {
		t.Errorf("drop-in with both = %q", got)
	}
	// Authority off, keys kept: the authority's files go.
	pol.SSH = nil
	if err := a.applySSH(ctx, pol, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(a.path(sshUserCAFile)); !os.IsNotExist(err) || strings.Contains(read(sshdDropIn), "TrustedUserCAKeys") {
		t.Errorf("authority left: %q", read(sshdDropIn))
	}
	// A drop-in read before the agent's that sets AuthorizedKeysFile.
	write("/etc/ssh/sshd_config.d/10-local.conf", "AuthorizedKeysFile none\n")
	if err := a.applySSH(ctx, pol, false); err == nil || !strings.Contains(err.Error(), "10-local.conf") {
		t.Errorf("err = %v", err)
	}
	if err := os.Remove(a.path("/etc/ssh/sshd_config.d/10-local.conf")); err != nil {
		t.Fatal(err)
	}
	// No keys and no authority: everything goes.
	pol.SSHKeys = nil
	if err := a.applySSH(ctx, pol, false); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{sshdDropIn, sshKeysDir} {
		if _, err := os.Stat(a.path(f)); !os.IsNotExist(err) {
			t.Errorf("%s still there", f)
		}
	}
}

func TestAccountFiles(t *testing.T) {
	p := agentproto.Policy{Domain: agentproto.Domain{Name: "Entreprise.lan", NetBIOS: "ENTREPRISE"}, ShortNames: true}
	local := map[string]bool{"root": true, "admin.local": true}
	for _, c := range []struct {
		u    agentproto.SSHUserKeys
		long bool
		want string
	}{
		{agentproto.SSHUserKeys{User: "Agent.Build", UPN: "Agent.Build@Entreprise.fr"}, false,
			`agent.build agent.build@entreprise.lan entreprise\agent.build agent.build@entreprise.fr`},
		{agentproto.SSHUserKeys{User: "agent.build", UPN: "agent.build@entreprise.lan"}, false,
			`agent.build agent.build@entreprise.lan entreprise\agent.build`},
		// Without short names, the bare login may be a local account.
		{agentproto.SSHUserKeys{User: "agent.build", UPN: "build@entreprise.fr"}, true,
			`agent.build@entreprise.lan entreprise\agent.build build@entreprise.fr`},
		// A local account keeps its name.
		{agentproto.SSHUserKeys{User: "admin.local"}, false, `admin.local@entreprise.lan entreprise\admin.local`},
		{agentproto.SSHUserKeys{User: "c.roux", UPN: "@x"}, false, `c.roux c.roux@entreprise.lan entreprise\c.roux`},
		{agentproto.SSHUserKeys{User: "../etc"}, false, ``},
		{agentproto.SSHUserKeys{User: "a@b"}, false, ``},
		{agentproto.SSHUserKeys{User: ""}, false, ``},
	} {
		q := p
		q.ShortNames = !c.long
		if got := strings.Join(accountFiles(c.u, q, local), " "); got != c.want {
			t.Errorf("accountFiles(%+v) = %q; want %q", c.u, got, c.want)
		}
	}
}

func TestApplySSHKeysNames(t *testing.T) {
	r := &fakeRunner{}
	a := newTestAgent(t, r)
	_, k1 := sshKey(t)
	_, k2 := sshKey(t)
	if err := os.MkdirAll(a.path("/etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.path(passwdFile), []byte("root:x:0:0::/root:/bin/bash\nc.roux:x:1000:1000::/home/c.roux:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pol := agentproto.Policy{Domain: agentproto.Domain{Name: "entreprise.lan", NetBIOS: "ENTREPRISE"}, ShortNames: true, SSHKeys: []agentproto.SSHUserKeys{
		{User: "agent.build", UPN: "agent.build@entreprise.fr", Keys: []string{k1}},
		{User: "c.roux", Keys: []string{k2}},
		// Its UPN is another account's name: written under neither.
		{User: "e.moreau", UPN: "agent.build@entreprise.fr", Keys: []string{k2}},
	}}
	if err := a.applySSHKeys(pol); err != nil {
		t.Fatal(err)
	}
	var names []string
	entries, _ := os.ReadDir(a.path(sshKeysDir))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	want := `agent.build agent.build@entreprise.lan c.roux@entreprise.lan e.moreau e.moreau@entreprise.lan entreprise\agent.build entreprise\c.roux entreprise\e.moreau`
	if got := strings.Join(names, " "); got != want {
		t.Errorf("files = %q; want %q", got, want)
	}
	if b, _ := os.ReadFile(filepath.Join(a.path(sshKeysDir), "agent.build@entreprise.lan")); string(b) != header+k1+"\n" {
		t.Errorf("keys = %q", b)
	}
}

func TestCheckKeysFile(t *testing.T) {
	out := "port 22\nauthorizedkeysfile .ssh/authorized_keys\npasswordauthentication yes\n"
	calls := 0
	a := newTestAgent(t, &fakeRunner{})
	a.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls++
		return []byte(out), nil
	}
	ctx := context.Background()
	if err := os.MkdirAll(a.path(sshdDropInDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.path(sshdConfig), []byte("AuthorizedKeysFile .ssh/authorized_keys\nInclude /etc/ssh/sshd_config.d/*.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.checkKeysFile(ctx, true); err == nil || !strings.Contains(err.Error(), "Include") {
		t.Fatalf("err = %v", err)
	}
	// Still wrong: asked again at each run.
	if err := a.checkKeysFile(ctx, true); err == nil || calls != 2 {
		t.Fatalf("again: %v, %d calls", err, calls)
	}
	out = "authorizedkeysfile .ssh/authorized_keys " + sshKeysDir + "/%u\n"
	if err := a.checkKeysFile(ctx, true); err != nil {
		t.Fatal(err)
	}
	// Same configuration: not asked again; changed: asked again.
	if err := a.checkKeysFile(ctx, true); err != nil || calls != 3 {
		t.Fatalf("unchanged: %v, %d calls", err, calls)
	}
	if err := os.WriteFile(filepath.Join(a.path(sshdDropInDir), "50-local.conf"), []byte("PasswordAuthentication no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.checkKeysFile(ctx, true); err != nil || calls != 4 {
		t.Fatalf("changed: %v, %d calls", err, calls)
	}
	// Without keys: nothing asked.
	if err := a.checkKeysFile(ctx, false); err != nil || calls != 4 {
		t.Fatalf("without keys: %v, %d calls", err, calls)
	}
}

func TestKeysFiles(t *testing.T) {
	a := newTestAgent(t, &fakeRunner{})
	for main, want := range map[string]string{
		"":                          defaultKeysFiles + " " + sshKeysDir + "/%u",
		"AuthorizedKeysFile none\n": sshKeysDir + "/%u",
		"#AuthorizedKeysFile x\nMatch User a\n  AuthorizedKeysFile y\n": defaultKeysFiles + " " + sshKeysDir + "/%u",
		"AuthorizedKeysFile /etc/ssh/keys/%u .ssh/authorized_keys\n":    "/etc/ssh/keys/%u .ssh/authorized_keys " + sshKeysDir + "/%u",
	} {
		if got, err := a.keysFiles(main); err != nil || got != want {
			t.Errorf("keysFiles(%q) = %q, %v; want %q", main, got, err, want)
		}
	}
}

func TestSSHPassword(t *testing.T) {
	for _, c := range []struct{ out, want string }{
		{"port 22\nusepam yes\npasswordauthentication yes\nkbdinteractiveauthentication no\n", agentproto.SSHPasswordAllowed},
		{"usepam yes\npasswordauthentication no\nkbdinteractiveauthentication no\n", agentproto.SSHPasswordRefused},
		// Keyboard-interactive asks PAM for the password.
		{"usepam yes\npasswordauthentication no\nkbdinteractiveauthentication yes\n", agentproto.SSHPasswordAllowed},
		{"usepam no\npasswordauthentication no\nkbdinteractiveauthentication yes\n", agentproto.SSHPasswordRefused},
		// OpenSSH before 8.7.
		{"usepam yes\npasswordauthentication no\nchallengeresponseauthentication yes\n", agentproto.SSHPasswordAllowed},
		{"", ""},
	} {
		if got := SSHPasswordFrom([]byte(c.out)); got != c.want {
			t.Errorf("SSHPasswordFrom(%q) = %q, want %q", c.out, got, c.want)
		}
	}

	r := &fakeRunner{}
	a := newTestAgent(t, r)
	if f := a.Facts(&agent.State{}); f.SSHPassword != "" || r.ran("sshd -T") {
		t.Errorf("without sshd: %q, calls %v", f.SSHPassword, r.calls)
	}
	if err := os.MkdirAll(filepath.Dir(a.path(sshdConfig)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.path(sshdConfig), []byte("Include /etc/ssh/sshd_config.d/*.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "sshd" && len(args) == 1 && args[0] == "-T" {
			return []byte("passwordauthentication no\nkbdinteractiveauthentication no\nusepam yes\n"), nil
		}
		return nil, nil
	}
	if f := a.Facts(&agent.State{}); f.SSHPassword != agentproto.SSHPasswordRefused {
		t.Errorf("Facts().SSHPassword = %q", f.SSHPassword)
	}
	a.Run = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("no host keys") }
	if f := a.Facts(&agent.State{}); f.SSHPassword != "" {
		t.Errorf("sshd -T failed: %q", f.SSHPassword)
	}
}
