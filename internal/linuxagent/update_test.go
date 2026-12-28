package linuxagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/agent"
)

func TestSelfUpdateLinux(t *testing.T) {
	r := &fakeRunner{}
	a := newTestAgent(t, r)
	// No APT nor systemd-run: no self-update.
	if a.SelfUpdates() {
		t.Fatal("self-update without the tools")
	}
	a.selfUpdate = nil
	for _, p := range []string{"/usr/bin/apt-get", "/usr/bin/systemd-run"} {
		if err := os.MkdirAll(filepath.Dir(a.path(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(a.path(p), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	installed := "installed"
	a.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		r.calls = append(r.calls, append([]string{name}, args...))
		if name == "dpkg-query" {
			return []byte(installed), nil
		}
		return nil, nil
	}
	if !a.SelfUpdates() || a.UsesInstaller() {
		t.Fatal("self-update not announced")
	}
	// Cached: checked once.
	installed = "not-installed"
	if !a.SelfUpdates() {
		t.Fatal("not cached")
	}
	a.selfUpdate = nil
	if a.SelfUpdates() {
		t.Fatal("self-update of an agent not installed from its package")
	}
	// update-run in a transient unit.
	if err := a.StartUpdate(context.Background(), "/var/lib/libreds-agent/update"); err != nil {
		t.Fatal(err)
	}
	last := strings.Join(r.calls[len(r.calls)-1], " ")
	if !strings.HasPrefix(last, "systemd-run --unit libreds-agent-update-") || !strings.HasSuffix(last, " update-run") || !strings.Contains(last, "--collect") {
		t.Fatalf("start = %q", last)
	}
}

// TestInstallUpdateLinux: only libreds-agent and libreds-cli are
// upgraded, never the console installed on the same host.
func TestInstallUpdateLinux(t *testing.T) {
	a := newTestAgent(t, &fakeRunner{})
	var calls []string
	a.UpdateRun = func(_ context.Context, _ []string, name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		calls = append(calls, line)
		if name == "dpkg-query" {
			v := "0.22.0"
			if len(calls) > 3 {
				v = "0.23.0~rc1"
			}
			return "libreds-agent\t" + v + "\tinstalled\nlibreds-cli\t" + v + "\tinstalled\n", nil
		}
		return "", nil
	}
	out, err := a.InstallUpdate(context.Background(), agent.UpdateRequest{ID: "00000000000000aa", Version: "0.23.0-rc1"})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(calls[0], " libreds-agent libreds-cli") || strings.Contains(calls[0], "libreds-dc") {
		t.Fatalf("dpkg-query = %q", calls[0])
	}
	var install string
	for _, c := range calls {
		if strings.HasPrefix(c, "apt-get install") {
			install = c
		}
	}
	if !strings.HasSuffix(install, " libreds-agent=0.23.0~rc1 libreds-cli=0.23.0~rc1") {
		t.Fatalf("install = %q", install)
	}
	// A version the sources do not offer.
	a.UpdateRun = func(_ context.Context, _ []string, name string, args ...string) (string, error) {
		switch name {
		case "dpkg-query":
			return "libreds-agent\t0.22.0\tinstalled\n", nil
		case "apt-cache":
			return "", errors.New("exit 100")
		}
		return "", nil
	}
	if _, err := a.InstallUpdate(context.Background(), agent.UpdateRequest{Version: "0.23.0"}); err == nil || !strings.Contains(err.Error(), "n'est pas proposée") {
		t.Fatalf("missing version: %v", err)
	}
}
