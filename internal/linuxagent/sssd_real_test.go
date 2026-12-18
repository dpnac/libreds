package linuxagent

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
)

// TestSSSDWithoutDNS runs the real SSSD with the agent's files while the
// controllers' DNS does not answer (a server whose VPN is down), in a
// private mount and host name namespace (LIBREDS_TEST_SSSD=1, root, sssd,
// ktutil, unshare). With 0.8.1's files on a cloned template (the
// template's name in /etc/hosts, controllers only in resolv.conf), SSSD's
// domain provider waits on DNS for the computer's own name past the
// responders' deadline and SSSD fails to start; with the agent's files it
// starts.
func TestSSSDWithoutDNS(t *testing.T) {
	if os.Getenv("LIBREDS_TEST_SSSD") == "" {
		t.Skip("LIBREDS_TEST_SSSD not set")
	}
	for _, tool := range []string{"sssd", "ktutil", "unshare"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	// Controllers that never answer: DNS queries time out.
	dcs := []string{"127.0.0.2", "127.0.0.3"}
	for _, ip := range dcs {
		u, err := net.ListenPacket("udp", ip+":53")
		if err != nil {
			t.Skipf("black-hole DNS: %v", err)
		}
		l, err := net.Listen("tcp", ip+":53")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = u.Close(); _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				t.Cleanup(func() { _ = c.Close() })
			}
		}()
	}
	p := testPolicy
	p.Domain.Controllers = []agentproto.Controller{{Hostname: "dc1.example.test", Address: dcs[0]}, {Hostname: "dc2.example.test", Address: dcs[1]}}
	run := func(t *testing.T, hosts, resolv string) string {
		t.Helper()
		d := t.TempDir()
		keytab := filepath.Join(d, "krb5.keytab")
		kt := exec.Command("ktutil")
		kt.Stdin = strings.NewReader("addent -password -p host/srv-web1.example.test@EXAMPLE.TEST -k 1 -e aes256-cts-hmac-sha1-96\nsecret-for-test\nwkt " + keytab + "\n")
		if out, err := kt.CombinedOutput(); err != nil {
			t.Fatalf("ktutil: %v %s", err, out)
		}
		conf := strings.Replace(SSSDConf(p, "srv-web1"), "\nid_provider = ad\n", "\nid_provider = ad\nkrb5_keytab = "+keytab+"\n", 1)
		for name, data := range map[string]string{
			"sssd.conf":   conf,
			"hosts":       hosts,
			"resolv.conf": resolv,
			"krb5.conf":   Krb5Conf(p.Domain),
		} {
			if err := os.WriteFile(filepath.Join(d, name), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		script := `set -e
mount --make-rprivate /
hostname srv-web1
mount --bind "$D/hosts" /etc/hosts
mount --bind "$D/resolv.conf" /etc/resolv.conf
mount -t tmpfs none /var/lib/sss
mkdir -p /var/lib/sss/db /var/lib/sss/pipes/private /var/lib/sss/mc /var/lib/sss/pubconf /var/lib/sss/gpo_cache
mount -t tmpfs none /var/log/sssd
mount -t tmpfs none /run
export KRB5_CONFIG="$D/krb5.conf"
timeout 45 sssd -i -c "$D/sssd.conf" --logger=files -d 0x0070 || true
cat /var/log/sssd/*.log
`
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "unshare", "-m", "-u", "sh", "-c", script)
		cmd.Env = append(os.Environ(), "D="+d)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("unshare: %v %s", err, out)
		}
		return string(out)
	}
	const failed = "Failed to connect to backend server"
	t.Run("0.8.1", func(t *testing.T) {
		t.Parallel()
		// The template's /etc/hosts and the controllers alone, with the
		// default five seconds per server.
		old := header + "search example.test\nnameserver " + dcs[0] + "\nnameserver " + dcs[1] + "\n"
		if out := run(t, debianHosts, old); !strings.Contains(out, failed) {
			t.Errorf("SSSD started without its name in /etc/hosts:\n%s", out)
		}
	})
	t.Run("0.8.2", func(t *testing.T) {
		t.Parallel()
		if out := run(t, HostsFile(debianHosts, "srv-web1.example.test", "srv-web1"), ResolvConf(p.Domain.Name, dcs, "")); strings.Contains(out, failed) || !strings.Contains(out, "Starting with debug level") {
			t.Errorf("SSSD did not start:\n%s", out)
		}
	})
}
