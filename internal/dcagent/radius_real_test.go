//go:build linux

package dcagent

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // G501: RADIUS (RFC 2865) hides User-Password with MD5.
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
)

// TestRADIUSReal configures a real FreeRADIUS (a copy of Debian's
// /etc/freeradius/3.0) with the companion, against the Samba test DC, and
// authenticates with radclient (PAP, MS-CHAP) and eapol_test
// (PEAP-MSCHAPv2). Needs LIBREDS_TEST_FREERADIUS=1, the Samba test DC
// (LIBREDS_TEST_SAMBA_CONF: its smb.conf, with
// ntlm auth = mschapv2-and-ntlmv2-only), freeradius, freeradius-utils,
// eapoltest and samba-tool; runs as root.
func TestRADIUSReal(t *testing.T) {
	if os.Getenv("LIBREDS_TEST_FREERADIUS") == "" {
		t.Skip("LIBREDS_TEST_FREERADIUS not set")
	}
	smbConf := os.Getenv("LIBREDS_TEST_SAMBA_CONF")
	if smbConf == "" {
		smbConf = "/etc/samba/smb.conf"
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := t.TempDir()
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return string(out)
	}

	// The companion's binary is FreeRADIUS' helper.
	bin := filepath.Join(root, "libreds-dc")
	run("go", "build", "-o", bin, "../../cmd/libreds-dc")

	// A test account whose password needs rlm_exec's escapes.
	const login, password = "r.radius", `Rad"ius\Té-Passw0rd`
	samba := func(args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "samba-tool", append(args, "--configfile="+smbConf)...).CombinedOutput()
		return string(out), err
	}
	_, _ = samba("user", "delete", login)
	if out, err := samba("user", "add", login, password); err != nil {
		t.Fatalf("samba-tool: %v %s", err, out)
	}
	t.Cleanup(func() { _, _ = samba("user", "delete", login) })

	// Debian's configuration; FreeRADIUS runs as freerad, as in production,
	// so the test directories must be reachable.
	for d := root; d != filepath.Dir(d) && strings.HasPrefix(d, os.TempDir()) && d != os.TempDir(); d = filepath.Dir(d) {
		must(t, os.Chmod(d, 0o755)) //nolint:gosec // freerad must reach the test files.
	}
	dir := filepath.Join(root, "freeradius")
	run("cp", "-a", "/etc/freeradius/3.0", dir)
	// The companion runs with UMask=0077 (packaging/libreds-dc.service).
	oldMask := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(oldMask) })

	a, _ := testAgent(t, "dc1", "ENTREPRISE.LAN")
	a.runner = ExecRunner{}
	a.Log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	a.Paths.FreeRADIUS = dir
	a.Paths.SambaConf = smbConf
	a.Paths.RADIUSSocket = filepath.Join(root, "run", "radius.sock")
	must(t, os.MkdirAll(a.Paths.StateDir, 0o700))
	a.radiusHelper = bin
	a.radiusPorts = [2]int{18812, 18813}
	var (
		mu   sync.Mutex
		proc *exec.Cmd
		logs bytes.Buffer
	)
	stop := func() {
		mu.Lock()
		defer mu.Unlock()
		if proc != nil {
			_ = proc.Process.Kill()
			_ = proc.Wait()
			proc = nil
		}
	}
	t.Cleanup(stop)
	a.radiusRestart = func(context.Context) error {
		stop()
		mu.Lock()
		logs.Reset()
		proc = exec.CommandContext(ctx, "freeradius", "-X", "-d", dir)
		proc.Stdout, proc.Stderr = &syncWriter{mu: &mu, w: &logs}, &syncWriter{mu: &mu, w: &logs}
		err := proc.Start()
		mu.Unlock()
		if err != nil {
			return err //nolint:wrapcheck // test.
		}
		for range 100 {
			mu.Lock()
			ready := strings.Contains(logs.String(), "Ready to process requests")
			mu.Unlock()
			if ready {
				return nil
			}
			time.Sleep(50 * time.Millisecond)
		}
		return fmt.Errorf("FreeRADIUS not ready:\n%s", logs.String())
	}
	a.radiusStop = func(context.Context) error { stop(); return nil }
	go func() { _ = a.ServeRADIUS(ctx) }()

	const client, secret = "3f1e2d4c-5b6a-4789-8abc-def012345678", "Secret-Fictif-Radius1"
	p := &dcproto.RADIUS{Revision: "real1", Domain: "entreprise.lan",
		Clients: []dcproto.RADIUSClient{{ID: client, Name: "Local", Address: "127.0.0.1", Secret: secret, RequireMessageAuthenticator: true}},
		Rules:   []dcproto.RADIUSRule{{Name: "Wi-Fi", Members: []string{login}, VLAN: "42"}},
	}
	netbios := strings.ToUpper(strings.Split(os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN"), ".")[0])
	dump := func() string { mu.Lock(); defer mu.Unlock(); return logs.String() }
	if err := a.applyRADIUS(ctx, p, netbios); err != nil {
		t.Fatalf("apply: %v\n%s", err, dump())
	}

	radclient := func(attrs string) string {
		cmd := exec.CommandContext(ctx, "radclient", "-x", "-r", "1", "-t", "5", "127.0.0.1:18812", "auth", secret)
		cmd.Stdin = strings.NewReader(attrs)
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	quoted := strings.ReplaceAll(strings.ReplaceAll(password, `\`, `\\`), `"`, `\"`)
	vlan := []string{"Tunnel-Type:0 = VLAN", "Tunnel-Medium-Type:0 = IEEE-802", `Tunnel-Private-Group-Id:0 = "42"`}

	// PAP.
	out := radclient(fmt.Sprintf("User-Name = \"ENTREPRISE\\\\%s\"\nUser-Password = \"%s\"\nCalling-Station-Id = \"02-00-00-00-00-0a\"\n", login, quoted))
	if !strings.Contains(out, "Access-Accept") || !containsAll(out, vlan) {
		t.Fatalf("PAP:\n%s\n%s", out, dump())
	}
	if out := radclient(fmt.Sprintf("User-Name = %q\nUser-Password = \"faux\"\n", login)); !strings.Contains(out, "Access-Reject") {
		t.Fatalf("PAP bad password:\n%s", out)
	}
	// BlastRADIUS: the same request without Message-Authenticator is dropped.
	if got := rawAccessRequest(t, "127.0.0.1:18812", secret, login, "faux"); got != 0 {
		t.Fatalf("request without Message-Authenticator answered with code %d", got)
	}
	// Directory account without a rule.
	admin := os.Getenv("LIBREDS_TEST_SAMBA_USER")
	adminPW := strings.ReplaceAll(strings.ReplaceAll(os.Getenv("LIBREDS_TEST_SAMBA_PASSWORD"), `\`, `\\`), `"`, `\"`)
	if out := radclient(fmt.Sprintf("User-Name = %q\nUser-Password = \"%s\"\n", admin, adminPW)); !strings.Contains(out, "Access-Reject") {
		t.Fatalf("PAP without a rule:\n%s", out)
	}
	// MS-CHAP (a VPN; radclient computes an MS-CHAPv1 response).
	if out := radclient(fmt.Sprintf("User-Name = %q\nMS-CHAP-Password = \"%s\"\n", login, quoted)); !strings.Contains(out, "Access-Accept") ||
		!strings.Contains(out, "MS-CHAP-MPPE-Keys") || !containsAll(out, vlan) {
		t.Fatalf("MS-CHAP:\n%s\n%s", out, dump())
	}

	// PEAP-MSCHAPv2 checking the self-signed certificate (the password as
	// its NT hash: wpa_supplicant has no escapes and reads it as Latin-1).
	eapol := func(conf string) string {
		cfg := filepath.Join(root, "eapol.conf")
		must(t, os.WriteFile(cfg, []byte(conf), 0o600))
		out, _ := exec.CommandContext(ctx, "eapol_test", "-c", cfg, "-a", "127.0.0.1", "-p", "18812", "-s", secret, "-N", "31:s:02-00-00-00-00-0b").CombinedOutput()
		return string(out)
	}
	eap := func(user, pw string) string {
		return eapol(fmt.Sprintf(`network={
	ssid="test"
	key_mgmt=WPA-EAP
	eap=PEAP
	identity="%s"
	anonymous_identity="anonymous"
	password=hash:%x
	ca_cert="%s"
	domain_suffix_match="radius.entreprise.lan"
	phase2="auth=MSCHAPV2"
}
`, user, ntHash(pw), filepath.Join(dir, "libreds", "ca.pem")))
	}
	if out := eap(login, password); !strings.Contains(out, "SUCCESS") || !strings.Contains(out, "Attribute 81 (Tunnel-Private-Group-Id)") {
		t.Fatalf("PEAP:\n%s\n%s", lastLines(out, 40), dump())
	}
	if out := eap(login, "faux"); strings.Contains(out, "\nSUCCESS") {
		t.Fatalf("PEAP bad password:\n%s", lastLines(out, 20))
	}
	// Right password, no rule: refused inside the tunnel.
	if out := eap(admin, os.Getenv("LIBREDS_TEST_SAMBA_PASSWORD")); strings.Contains(out, "\nSUCCESS") || !strings.Contains(out, "Access-Reject") {
		t.Fatalf("PEAP without a rule:\n%s\n%s", lastLines(out, 20), dump())
	}

	// EAP-MSCHAPv2 outside a PEAP tunnel would skip the policies: refused,
	// even for an account a policy allows.
	for _, user := range []string{admin, login} {
		pw := password
		if user == admin {
			pw = os.Getenv("LIBREDS_TEST_SAMBA_PASSWORD")
		}
		if out := eapol(fmt.Sprintf(`network={
	ssid="test"
	key_mgmt=WPA-EAP
	eap=MSCHAPV2
	identity="%s"
	password=hash:%x
}
`, user, ntHash(pw))); strings.Contains(out, "\nSUCCESS") || !strings.Contains(out, "Access-Reject") {
			t.Fatalf("bare EAP-MSCHAPv2 for %s:\n%s\n%s", user, lastLines(out, 20), dump())
		}
	}

	// The decisions, for the console.
	rep := a.radiusReport(ctx)
	var got []string
	for _, e := range rep.Events {
		got = append(got, e.Method+" "+e.Result+" "+e.Reason+" "+e.User+" "+e.VLAN)
	}
	want := []string{
		"pap accept  " + login + " 42",
		"pap reject bad_password " + login + " ",
		"pap reject no_rule " + strings.ToLower(admin) + " ",
		"mschap accept  " + login + " 42",
		"peap accept  " + login + " 42",
		"peap reject bad_password " + login + " ",
		"peap reject no_rule " + strings.ToLower(admin) + " ",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") || rep.Events[0].MAC != "02-00-00-00-00-0a" || rep.Events[4].MAC != "02-00-00-00-00-0b" {
		t.Fatalf("events:\n%s", strings.Join(got, "\n"))
	}
	if rep.Revision != "real1" || rep.CertNotAfter == nil {
		t.Fatalf("report = %+v", rep)
	}

	// Off: Debian's configuration back and accepted by FreeRADIUS.
	must(t, a.applyRADIUS(ctx, nil, ""))
	if out, err := exec.CommandContext(ctx, "freeradius", "-XC", "-d", dir).CombinedOutput(); err != nil {
		t.Fatalf("restored configuration refused: %v\n%s", err, lastLines(string(out), 20))
	}
}

type syncWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(b) //nolint:wrapcheck // test.
}

func containsAll(s string, parts []string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}

func lastLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// rawAccessRequest sends a PAP Access-Request without Message-Authenticator
// and returns the code of the answer, 0 when there is none within 3 s.
func rawAccessRequest(t *testing.T, addr, secret, user, password string) byte {
	t.Helper()
	var auth [16]byte
	if _, err := rand.Read(auth[:]); err != nil {
		t.Fatal(err)
	}
	pw := make([]byte, 16) // RFC 2865 5.2: padded to 16, hidden with MD5(secret + authenticator)
	copy(pw, password)
	h := md5.Sum(append([]byte(secret), auth[:]...)) //nolint:gosec // G401: RADIUS.
	for i := range pw {
		pw[i] ^= h[i]
	}
	pkt := []byte{1, 7, 0, 0}
	pkt = append(pkt, auth[:]...)
	pkt = append(pkt, 1, byte(2+len(user)))
	pkt = append(pkt, user...)
	pkt = append(pkt, 2, byte(2+len(pw)))
	pkt = append(pkt, pw...)
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt))) //nolint:gosec // G115: a few bytes.
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(pkt); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n < 20 {
		return 0
	}
	return buf[0]
}
