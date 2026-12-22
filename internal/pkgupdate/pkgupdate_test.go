package pkgupdate

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeAPT plays dpkg-query, apt-get and apt-cache on a package table.
type fakeAPT struct {
	installed map[string]string
	available string // version the repository offers
	calls     []string
	failOn    string
}

func (f *fakeAPT) run(_ context.Context, _ []string, name string, args ...string) (string, error) {
	cmd := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, cmd)
	if f.failOn != "" && strings.HasPrefix(cmd, f.failOn) {
		return "E: failure\n", errors.New(name + ": exit status 100")
	}
	switch name {
	case "dpkg-query":
		var b strings.Builder
		var missing bool
		for _, p := range args[3:] {
			if v, ok := f.installed[p]; ok {
				b.WriteString(p + "\t" + v + "\tinstalled\n")
			} else {
				missing = true
			}
		}
		if missing {
			b.WriteString("dpkg-query: no packages found matching libreds-agent\n")
			return b.String(), errors.New("dpkg-query: exit status 1")
		}
		return b.String(), nil
	case "apt-cache":
		if !strings.HasSuffix(args[1], "="+f.available) {
			return "E: No packages found\n", errors.New("apt-cache: exit status 100")
		}
		return "Package: x\n", nil
	case "apt-get":
		if args[0] == "install" {
			for _, a := range args {
				if p, v, ok := strings.Cut(a, "="); ok && !strings.HasPrefix(a, "Dpkg") && !strings.HasPrefix(a, "DPkg") {
					f.installed[p] = v
				}
			}
		}
		return "ok\n", nil
	}
	return "", errors.New("unexpected " + name)
}

func newUpdater(t *testing.T, f *fakeAPT) *Updater {
	t.Helper()
	return &Updater{Run: f.run, StatusPath: filepath.Join(t.TempDir(), "st", "status.json"),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestInstall(t *testing.T) {
	f := &fakeAPT{installed: map[string]string{"libreds": "0.17.0", "libreds-dc": "0.17.0", "libreds-hydra": "0.17.0", "libreds-cli": "0.19.0"}, available: "0.18.0"}
	u := newUpdater(t, f)
	st := u.Install(context.Background(), Request{ID: "7", Version: "0.18.0"})
	if st.State != StateOK || st.FinishedAt == nil {
		t.Fatalf("status = %+v", st)
	}
	install := f.calls[len(f.calls)-2]
	if !strings.Contains(install, "--only-upgrade --no-install-recommends") ||
		!strings.HasSuffix(install, "libreds=0.18.0 libreds-hydra=0.18.0 libreds-dc=0.18.0") {
		t.Errorf("install = %q", install)
	}
	if st.Packages["libreds-dc"] != "0.18.0" || st.Packages["libreds-cli"] != "0.19.0" {
		t.Errorf("packages = %v", st.Packages)
	}
	read, err := ReadStatus(u.StatusPath)
	if err != nil || read.State != StateOK || read.ID != "7" {
		t.Fatalf("read = %+v, %v", read, err)
	}
	if fi, _ := os.Stat(u.StatusPath); fi.Mode().Perm() != 0o644 {
		t.Errorf("mode = %v", fi.Mode())
	}

	// Already there: nothing to install.
	f.calls = nil
	if st := u.Install(context.Background(), Request{ID: "8", Version: "0.18.0"}); st.State != StateOK {
		t.Fatalf("status = %+v", st)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "apt-get") {
			t.Errorf("ran %q", c)
		}
	}
}

func TestInstallFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		req    Request
		failOn string
		want   string
	}{
		"version": {Request{ID: "1", Version: "0.18.1"}, "", "n'est pas proposée"},
		"update":  {Request{ID: "1", Version: "0.18.0"}, "apt-get update", "apt-get update a échoué"},
		"install": {Request{ID: "1", Version: "0.18.0"}, "apt-get install", "apt-get install a échoué"},
		"invalid": {Request{ID: "1", Version: "0.18.0; rm"}, "", "invalid version"},
		"id":      {Request{ID: "x", Version: "0.18.0"}, "", "invalid update id"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeAPT{installed: map[string]string{"libreds": "0.17.0"}, available: "0.18.0", failOn: tc.failOn}
			u := newUpdater(t, f)
			st := u.Install(context.Background(), tc.req)
			if st.State != StateFailed || !strings.Contains(st.Error, tc.want) {
				t.Fatalf("status = %+v", st)
			}
			if read, err := ReadStatus(u.StatusPath); err != nil || read.State != StateFailed {
				t.Errorf("read = %+v, %v", read, err)
			}
		})
	}
}

func TestRequestFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "update", "request.json")
	if _, err := TakeRequest(path); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("err = %v", err)
	}
	if err := WriteRequest(path, Request{ID: "3", Version: "0.18.0~rc1"}); err != nil {
		t.Fatal(err)
	}
	req, err := TakeRequest(path)
	if err != nil || req.ID != "3" || req.Version != "0.18.0~rc1" {
		t.Fatalf("req = %+v, %v", req, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("request not removed")
	}
	if err := WriteRequest(path, Request{ID: "3", Version: "latest"}); err == nil {
		t.Error("invalid version written")
	}
	// A link is not followed, and removed.
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte(`{"id":"4","version":"0.18.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := TakeRequest(path); err == nil || errors.Is(err, ErrNoRequest) {
		t.Errorf("link followed: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("link kept")
	}
	if _, err := os.Stat(target); err != nil {
		t.Error("link target removed")
	}
}

func TestDebVersion(t *testing.T) {
	for in, want := range map[string]string{"0.18.0": "0.18.0", "v0.18.0-rc1": "0.18.0~rc1", "0.18.0+git": "0.18.0"} {
		if got := DebVersion(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	if !olderThan("0.18.0~rc1", "0.18.0") || olderThan("0.18.0", "0.17.2") || olderThan("0.18.0", "0.18.0") {
		t.Error("olderThan")
	}
}
