package dcagent

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSysvolTLS: the replica reaches the rsync module only with the
// secret, from an allowed address; both ends check each other.
func TestSysvolTLS(t *testing.T) {
	ctx := t.Context()
	// Stand-in rsync module: answers a greeting, then echoes.
	var lc net.ListenConfig
	up, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	must(t, err)
	t.Cleanup(func() { up.Close() })
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Write([]byte("@RSYNCD: 31.0\n"))
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	p := newSysvolProxy("127.0.0.1:0", up.Addr().String())
	var logMu sync.Mutex
	var logBuf strings.Builder
	logf := func(msg string, _ ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		logBuf.WriteString(msg + "\n")
	}
	logs := func() string {
		logMu.Lock()
		defer logMu.Unlock()
		return logBuf.String()
	}
	must(t, p.configure(ctx, logf, true, []string{"127.0.0.1"}, "rsync-secret"))
	_, port, _ := net.SplitHostPort(p.addr().String())

	dir := t.TempDir()
	pw := func(secret string) string {
		f := filepath.Join(dir, secret)
		must(t, os.WriteFile(f, []byte(secret+"\n"), 0o600))
		return f
	}
	connect := func(secret string) (string, error) {
		var out bytes.Buffer
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		err := SysvolConnect(cctx, "127.0.0.1", port, pw(secret), strings.NewReader("hello\n"), &out)
		return out.String(), err
	}
	if out, err := connect("rsync-secret"); err != nil || out != "@RSYNCD: 31.0\nhello\n" {
		t.Fatalf("right secret: %q, %v", out, err)
	}
	if out, err := connect("wrong-secret"); err == nil || out != "" {
		t.Fatalf("wrong secret: %q, %v", out, err)
	}
	waitLog(t, logs, "session refused")

	// A primary that does not know the secret is refused by the replica
	// (someone in the middle answering in its place).
	impostor := newSysvolProxy("127.0.0.1:0", up.Addr().String())
	must(t, impostor.configure(ctx, logf, true, []string{"127.0.0.1"}, "other-secret"))
	_, iport, _ := net.SplitHostPort(impostor.addr().String())
	var out bytes.Buffer
	if err := SysvolConnect(ctx, "127.0.0.1", iport, pw("rsync-secret"), strings.NewReader("x"), &out); err == nil || out.Len() != 0 {
		t.Fatalf("impostor accepted: %q, %v", out.String(), err)
	}

	// Not a replica's address.
	must(t, p.configure(ctx, logf, true, []string{"192.0.2.11"}, "rsync-secret"))
	if out, err := connect("rsync-secret"); err == nil || out != "" {
		t.Fatalf("other address: %q, %v", out, err)
	}
	waitLog(t, logs, "not a replica")

	// Turned off: the port is closed.
	must(t, p.configure(ctx, logf, false, nil, ""))
	if p.addr() != nil {
		t.Fatal("still listening")
	}
}

// waitLog waits for a message logged by the proxy's goroutines.
func waitLog(t *testing.T, logs func() string, want string) {
	t.Helper()
	for range 100 {
		if strings.Contains(logs(), want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("no %q in logs:\n%s", want, logs())
}
