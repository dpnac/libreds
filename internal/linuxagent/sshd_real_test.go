package linuxagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/sshca"
	"github.com/dpnac/libreds/internal/testdb"
)

// TestRealSSHD runs OpenSSH's sshd with the agent's configuration and
// certificates from the built-in authority (LIBREDS_TEST_SSHD=1, as root,
// with the database). LIBREDS_TEST_SSHD_USER is a directory-like account
// (known by NSS, not in /etc/passwd), LIBREDS_TEST_SSHD_LOCAL an account
// of /etc/passwd.
func TestRealSSHD(t *testing.T) {
	if os.Getenv("LIBREDS_TEST_SSHD") == "" {
		t.Skip("LIBREDS_TEST_SSHD not set")
	}
	dirUser, localUser := os.Getenv("LIBREDS_TEST_SSHD_USER"), os.Getenv("LIBREDS_TEST_SSHD_LOCAL")
	ctx := context.Background()
	pool := testdb.New(t)
	box, err := secretbox.New(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ca := sshca.New(pool, box)
	on := true
	st, err := ca.UpdateSettings(ctx, sshca.SettingsInput{Enabled: &on})
	if err != nil {
		t.Fatal(err)
	}

	// sshd checks the principals command and its directories: root's,
	// not writable by others (not under /tmp).
	dir, err := os.MkdirTemp("/run", "libreds-sshd-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	bin := filepath.Join(dir, "libreds-agent")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/dpnac/libreds/cmd/libreds-agent").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}

	// Host key and its certificate, as the agent installs them.
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(hostPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	hostPub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey())))
	cert, err := ca.HostCertificate(ctx, "dev1", "srv-test", []string{"srv-test", "srv-test.example.test"}, hostPub, "")
	if err != nil || cert == "" {
		t.Fatalf("host certificate: %q, %v", cert, err)
	}
	a := &Linux{Root: dir, Log: slog.New(slog.DiscardHandler)}
	emptyKRL, err := revocationList(&agentproto.SSHPolicy{UserCAKeys: []string{st.UserCA}})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"host_key":    string(pem.EncodeToMemory(block)),
		sshHostCert:   cert + "\n",
		sshUserCAFile: header + st.UserCA + "\n",
		sshRevoked:    string(emptyKRL),
	}
	for f, data := range files {
		p := a.path(f)
		if !strings.HasPrefix(f, "/") {
			p = filepath.Join(dir, f)
		}
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	dropIn := strings.ReplaceAll(SSHDConf(SSHDOptions{CA: true, HostCert: true, KeysFiles: ".ssh/authorized_keys " + sshKeysDir + "/%u"}),
		"/etc/ssh/", dir+"/etc/ssh/")
	dropIn = strings.ReplaceAll(dropIn, PrincipalsCommand, bin)
	conf := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nPidFile %s\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nLogLevel VERBOSE\n%s",
		port, filepath.Join(dir, "host_key"), filepath.Join(dir, "sshd.pid"), dropIn)
	confFile := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(confFile, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/usr/sbin/sshd", "-t", "-f", confFile).CombinedOutput(); err != nil {
		t.Fatalf("sshd -t: %v %s", err, out)
	}
	// The effective configuration as the agent reads it (Facts.SSHPassword).
	for _, c := range []struct{ from, to, want string }{
		{"", "", agentproto.SSHPasswordRefused},
		{"PasswordAuthentication no", "PasswordAuthentication yes", agentproto.SSHPasswordAllowed},
	} {
		f := confFile
		if c.from != "" {
			f = filepath.Join(dir, "sshd_config.pw")
			if err := os.WriteFile(f, []byte(strings.Replace(conf, c.from, c.to, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out, err := exec.Command("/usr/sbin/sshd", "-T", "-f", f).CombinedOutput()
		if err != nil {
			t.Fatalf("sshd -T: %v %s", err, out)
		}
		if got := SSHPasswordFrom(out); got != c.want {
			t.Errorf("SSHPasswordFrom(%q) = %q, want %q", c.to, got, c.want)
		}
	}
	var log bytes.Buffer
	sshd := exec.Command("/usr/sbin/sshd", "-D", "-e", "-f", confFile)
	sshd.Stderr = &log
	if err := sshd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sshd.Process.Kill(); _ = sshd.Wait() })
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	hostCA, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(st.HostCA))
	var dial func(user string, cs ssh.Signer) (string, error)
	sign := func(certLogin string) (ssh.Signer, error) {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		signer, _ := ssh.NewSignerFromKey(priv)
		uc, err := ca.SignUser(ctx, sshca.UserRequest{PublicKey: string(ssh.MarshalAuthorizedKey(signer.PublicKey())),
			UserID: "u1", Login: certLogin, Domain: "example.test", Source: "account"})
		if err != nil {
			return nil, err
		}
		k, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(uc.Certificate))
		return ssh.NewCertSigner(k.(*ssh.Certificate), signer) //nolint:wrapcheck // test.
	}
	login := func(user, certLogin string) (string, error) {
		cs, err := sign(certLogin)
		if err != nil {
			return "", err
		}
		return dial(user, cs)
	}
	dial = func(user string, cs ssh.Signer) (string, error) {
		checker := &ssh.CertChecker{IsHostAuthority: func(auth ssh.PublicKey, _ string) bool {
			return bytes.Equal(auth.Marshal(), hostCA.Marshal())
		}}
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			return "", err
		}
		// The client knows the server by its name (host certificate).
		cc, chans, reqs, err := ssh.NewClientConn(conn, fmt.Sprintf("srv-test.example.test:%d", port), &ssh.ClientConfig{
			User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(cs)}, HostKeyCallback: checker.CheckHostKey, Timeout: 5 * time.Second})
		if err != nil {
			conn.Close()
			return "", err
		}
		c := ssh.NewClient(cc, chans, reqs)
		defer c.Close()
		s, err := c.NewSession()
		if err != nil {
			return "", err
		}
		out, err := s.Output("id -un")
		return strings.TrimSpace(string(out)), err
	}

	if got, err := login(dirUser, dirUser); err != nil || got != dirUser {
		t.Fatalf("directory account: %q, %v\n%s", got, err, log.String())
	}
	// Another account's certificate, a local account: refused.
	if _, err := login(dirUser, "autre.compte"); err == nil {
		t.Fatal("certificate of another account accepted")
	}
	if localUser != "" {
		if _, err := login(localUser, localUser); err == nil {
			t.Fatal("local account accepted with a certificate")
		}
	}
	// Revoked with its account: refused from the next list, read by sshd
	// at each connection.
	cs, err := sign(dirUser)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := dial(dirUser, cs); err != nil || got != dirUser {
		t.Fatalf("before the revocation: %q, %v", got, err)
	}
	if n, err := ca.RevokeUser(ctx, "u1", dirUser, "disabled"); err != nil || n == 0 {
		t.Fatalf("revoke = %d, %v", n, err)
	}
	serials, err := ca.RevokedSerials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	krl, err := revocationList(&agentproto.SSHPolicy{UserCAKeys: []string{st.UserCA}, RevokedSerials: serials})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.path(sshRevoked), krl, 0o644); err != nil { //nolint:gosec // test.
		t.Fatal(err)
	}
	if _, err := dial(dirUser, cs); err == nil {
		t.Fatalf("revoked certificate accepted\n%s", log.String())
	}
	if got, err := login(dirUser, dirUser); err != nil || got != dirUser {
		t.Fatalf("new certificate after the revocation: %q, %v", got, err)
	}
	// Account keys: written by the agent, read through AuthorizedKeysFile
	// at each connection, limited by from=.
	newSigner := func() (ssh.Signer, string) {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(priv)
		return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	}
	key, keyLine := newSigner()
	elsewhere, elsewhereLine := newSigner()
	pol := agentproto.Policy{ShortNames: true, SSHKeys: []agentproto.SSHUserKeys{{User: dirUser,
		Keys: []string{`from="127.0.0.1,::1" ` + keyLine + " agent", `from="192.0.2.1" ` + elsewhereLine}}}}
	if err := a.applySSHKeys(pol); err != nil {
		t.Fatal(err)
	}
	if got, err := dial(dirUser, key); err != nil || got != dirUser {
		t.Fatalf("account key: %q, %v\n%s", got, err, log.String())
	}
	if _, err := dial(dirUser, elsewhere); err == nil {
		t.Fatal("key accepted outside its from= addresses")
	}
	if localUser != "" {
		if _, err := dial(localUser, key); err == nil {
			t.Fatal("directory account's key accepted for a local account")
		}
	}
	pol.SSHKeys = nil
	if err := a.applySSHKeys(pol); err != nil {
		t.Fatal(err)
	}
	if _, err := dial(dirUser, key); err == nil {
		t.Fatal("removed key accepted")
	}
	if testing.Verbose() {
		t.Log(log.String())
	}
	// Wrong host name: the host certificate does not hold it.
	if _, _, err := (func() (string, string, error) {
		checker := &ssh.CertChecker{IsHostAuthority: func(auth ssh.PublicKey, _ string) bool { return bytes.Equal(auth.Marshal(), hostCA.Marshal()) }}
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			return "", "", err
		}
		defer conn.Close()
		_, _, _, err = ssh.NewClientConn(conn, fmt.Sprintf("autre-serveur:%d", port), &ssh.ClientConfig{User: dirUser, HostKeyCallback: checker.CheckHostKey})
		return "", "", err
	})(); err == nil || !strings.Contains(err.Error(), "principal") {
		t.Fatalf("host certificate for another name: %v", err)
	}
}
