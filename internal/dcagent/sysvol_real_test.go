//go:build linux

package dcagent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
)

// sysvolConnectEnv makes the test binary act as "libreds-dc
// sysvol-connect" for the real rsync test: "port|password file".
const sysvolConnectEnv = "LIBREDS_TEST_SYSVOL_CONNECT"

func TestMain(m *testing.M) {
	if v := os.Getenv(sysvolConnectEnv); v != "" {
		port, pw, _ := strings.Cut(v, "|")
		if err := SysvolConnect(context.Background(), os.Args[len(os.Args)-1], port, pw, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "sysvol-connect:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// TestSysvolRealRsync copies SYSVOL with the real rsync daemon (the
// configuration the primary's job writes) and client, through the
// companion's TLS tunnel. Needs LIBREDS_TEST_RSYNC=1, rsync and root
// (the module chroots).
func TestSysvolRealRsync(t *testing.T) {
	if os.Getenv("LIBREDS_TEST_RSYNC") == "" {
		t.Skip("LIBREDS_TEST_RSYNC not set")
	}
	a, _ := testAgent(t, "dc1", "ENTREPRISE.LAN")
	ctx := t.Context()
	must(t, os.MkdirAll(filepath.Join(a.Paths.Sysvol, "entreprise.lan", "scripts"), 0o755))
	must(t, os.WriteFile(filepath.Join(a.Paths.Sysvol, "entreprise.lan", "scripts", "logon.cmd"), []byte("@echo off\r\n"), 0o644))

	// The primary's job writes the module's configuration (TLS).
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	_, rsyncPort, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	a.sysvolProxy = newSysvolProxy("127.0.0.1:0", "127.0.0.1:"+rsyncPort)
	sp, _ := json.Marshal(dcproto.SysvolSourcePayload{Replicas: []string{"127.0.0.1"}, Secret: "Secret-SYSVOL-0123", TLS: true})
	if res := a.runJob(ctx, dcproto.Job{Kind: dcproto.JobSysvolSource, Payload: sp}); !res.OK {
		t.Fatalf("sysvol source = %+v", res)
	}
	confPath := filepath.Join(a.Paths.StateDir, "rsyncd.conf")
	conf := read(t, confPath)
	conf = strings.Replace(conf, fmt.Sprintf("port = %d", dcproto.SysvolLocalPort), "port = "+rsyncPort, 1)
	conf = regexp.MustCompile(`pid file = .*`).ReplaceAllString(conf, "pid file = "+filepath.Join(t.TempDir(), "rsyncd.pid"))
	must(t, os.WriteFile(confPath, []byte(conf), 0o644))
	daemon := exec.CommandContext(ctx, "rsync", "--daemon", "--no-detach", "--config="+confPath)
	must(t, daemon.Start())
	t.Cleanup(func() { _ = daemon.Process.Kill(); _ = daemon.Wait() })
	for range 50 {
		if c, err := net.Dial("tcp", "127.0.0.1:"+rsyncPort); err == nil {
			c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	_, tlsPort, _ := net.SplitHostPort(a.sysvolProxy.addr().String())

	pull := func(secret string) (string, error) {
		t.Helper()
		dir := t.TempDir()
		pw := filepath.Join(dir, "rsync.password")
		must(t, os.WriteFile(pw, []byte(secret+"\n"), 0o600))
		dst := filepath.Join(dir, "sysvol")
		self, err := os.Executable()
		must(t, err)
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cctx, "rsync", "-rlt", "--delete-after", "--timeout=20", "--password-file="+pw,
			"rsync://"+dcproto.SysvolUser+"@127.0.0.1/sysvol/", dst+"/")
		cmd.Env = append(os.Environ(), "RSYNC_CONNECT_PROG="+shellQuote(self)+" %H", sysvolConnectEnv+"="+tlsPort+"|"+pw)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return string(out), fmt.Errorf("rsync: %w: %s", err, out)
		}
		b, err := os.ReadFile(filepath.Join(dst, "entreprise.lan", "scripts", "logon.cmd"))
		return string(b), err
	}
	if got, err := pull("Secret-SYSVOL-0123"); err != nil || got != "@echo off\r\n" {
		t.Fatalf("pull through TLS = %q, %v", got, err)
	}
	if _, err := pull("Mauvais-secret"); err == nil {
		t.Fatal("pull with a wrong secret succeeded")
	}
	// The TLS port does not speak clear rsync.
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	pw := filepath.Join(t.TempDir(), "pw")
	must(t, os.WriteFile(pw, []byte("Secret-SYSVOL-0123\n"), 0o600))
	if out, err := exec.CommandContext(cctx, "rsync", "-rlt", "--timeout=10", "--password-file="+pw, "--port="+tlsPort,
		"rsync://"+dcproto.SysvolUser+"@127.0.0.1/sysvol/", t.TempDir()+"/").CombinedOutput(); err == nil {
		t.Fatalf("clear rsync accepted on the TLS port: %s", out)
	}
}
