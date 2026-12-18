package linuxagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/agentproto"
)

var _ agent.SSHHostSystem = (*Linux)(nil)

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
	if err := a.applySSH(ctx, pol, false); err != nil || len(r.calls) != 0 {
		t.Fatalf("without sshd: %v, %v", err, r.calls)
	}
	if _, ok := a.SSHHostKey(); ok {
		t.Fatal("host key without sshd")
	}
	// sshd_config without the drop-in directory: said, nothing written.
	write(sshdConfig, "PermitRootLogin no\n")
	if err := a.applySSH(ctx, pol, false); err == nil || !strings.Contains(err.Error(), "sshd_config.d") {
		t.Fatalf("err = %v", err)
	}
	write(sshdConfig, "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n")

	// Configured, checked, reloaded.
	if err := a.applySSH(ctx, pol, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(sshUserCAFile), userCA+"\n") || read(sshdDropIn) != SSHDConf(false) || !r.ran("sshd -t") || !r.ran("systemctl reload ssh") {
		t.Fatalf("drop-in %q, calls %v", read(sshdDropIn), r.calls)
	}
	if !strings.Contains(SSHDConf(false), "AuthorizedPrincipalsCommand /usr/bin/libreds-agent ssh-principals %u\n") {
		t.Fatal(SSHDConf(false))
	}
	if !strings.Contains(SSHDConf(false), "RevokedKeys /etc/ssh/libreds_revoked.krl\n") || len(read(sshRevoked)) == 0 {
		t.Fatalf("revocation list missing: %q", read(sshRevoked))
	}
	r.calls = nil
	if err := a.applySSH(ctx, pol, false); err != nil || len(r.calls) != 0 {
		t.Fatalf("unchanged: %v, %v", err, r.calls)
	}
	// Revoked certificates: a new list, read by sshd at each connection.
	empty := read(sshRevoked)
	pol.RevokedSerials = []uint64{42, 7}
	if err := a.applySSH(ctx, pol, false); err != nil || len(r.calls) != 0 || read(sshRevoked) == empty {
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
	if h, _ := a.SSHHostKey(); h.Certificate != strings.TrimSpace(cert) || read(sshdDropIn) != SSHDConf(true) || !r.ran("systemctl reload ssh") {
		t.Fatalf("after install: %q, %v", read(sshdDropIn), r.calls)
	}

	// A configuration sshd refuses is not left in place.
	write(sshdDropIn, "# old\n")
	r.fail = func(name string, _ []string) bool { return name == "sshd" }
	if err := a.applySSH(ctx, pol, false); err == nil || read(sshdDropIn) != "# old\n" {
		t.Fatalf("refused: %v, %q", err, read(sshdDropIn))
	}
	r.fail = nil

	// Off: everything the agent wrote goes.
	if err := a.applySSH(ctx, nil, false); err != nil {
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
