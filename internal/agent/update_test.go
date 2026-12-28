package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/pkgupdate"
)

// updateSystem updates itself: update-run runs at once, with a fake
// installer.
type selfUpdater struct {
	installer bool
	installed []UpdateRequest
	starts    int
	fail      error
	stateDir  string
}

func (*selfUpdater) Facts(*State) agentproto.Facts                                { return agentproto.Facts{} }
func (*selfUpdater) Join(context.Context, *State, JoinOptions) error              { return nil }
func (*selfUpdater) ProtectDir(string) error                                      { return nil }
func (*selfUpdater) Apply(context.Context, *State, agentproto.Policy, bool) error { return nil }
func (*selfUpdater) SelfUpdates() bool                                            { return true }
func (s *selfUpdater) UsesInstaller() bool                                        { return s.installer }
func (s *selfUpdater) StartUpdate(ctx context.Context, dir string) error {
	s.starts++
	if dir != UpdateDir(s.stateDir) {
		return errors.New("wrong directory")
	}
	_, err := RunUpdate(ctx, s.stateDir, func(_ context.Context, req UpdateRequest) (string, error) {
		s.installed = append(s.installed, req)
		return "installé", s.fail
	})
	return err
}

func TestSelfUpdate(t *testing.T) {
	msi := []byte("MSI fictif de LibreDS Agent")
	sum := sha256.Sum256(msi)
	good := hex.EncodeToString(sum[:])
	var (
		mu    sync.Mutex
		order *agentproto.AgentUpdate
		reqs  []agentproto.SyncRequest
		acked = map[string]bool{}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/api/v1/agent/windows.msi" {
			_, _ = w.Write(msi)
			return
		}
		var req agentproto.SyncRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		reqs = append(reqs, req)
		resp := agentproto.SyncResponse{Interval: 60, Policy: agentproto.Policy{Revision: "r1"}, Update: order}
		if req.Update != nil {
			resp.UpdateAck = req.Update.ID
			acked[req.Update.ID] = true
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	st, _ := json.Marshal(State{URL: srv.URL, Secret: "lds_dev_fictif", Joined: true})
	if err := os.WriteFile(filepath.Join(dir, "state.json"), st, 0o600); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	sys := &selfUpdater{installer: true, stateDir: dir}
	a := &Agent{StateDir: dir, Version: "0.22.0", Log: slog.New(slog.NewTextHandler(&log, nil)), System: sys}
	if err := a.LoadState(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sync := func() agentproto.SyncRequest {
		t.Helper()
		if _, err := a.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		return reqs[len(reqs)-1]
	}
	status := func() pkgupdate.Status {
		t.Helper()
		s, err := pkgupdate.ReadStatus(UpdateStatusPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	if r := sync(); !slices.Contains(r.Facts.Features, agentproto.FeatureSelfUpdate) || r.Update != nil {
		t.Fatalf("first sync = %+v", r)
	}
	// A wrong checksum: refused before anything runs.
	order = &agentproto.AgentUpdate{ID: "0000000000000001", Version: "0.23.0", SHA256: strings.Repeat("0", 64), Size: int64(len(msi))}
	sync()
	if s := status(); sys.starts != 0 || s.State != pkgupdate.StateFailed || !strings.Contains(s.Error, "empreinte SHA-256") {
		t.Fatalf("bad checksum: starts %d, status %+v", sys.starts, s)
	}
	if _, err := os.Stat(filepath.Join(UpdateDir(dir), InstallerFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused installer kept: %v", err)
	}
	// Reported, acknowledged, then forgotten.
	if r := sync(); r.Update == nil || r.Update.State != pkgupdate.StateFailed || r.Update.ID != "0000000000000001" {
		t.Fatalf("report = %+v", r.Update)
	}
	if a.state.UpdateAcked != "0000000000000001" {
		t.Fatalf("acked = %q", a.state.UpdateAcked)
	}
	order = nil
	if r := sync(); r.Update != nil {
		t.Fatalf("report after ack = %+v", r.Update)
	}
	// Not newer, or malformed: ignored.
	for _, o := range []agentproto.AgentUpdate{
		{ID: "0000000000000002", Version: "0.22.0", SHA256: good, Size: int64(len(msi))},
		{ID: "0000000000000003", Version: "0.21.0", SHA256: good, Size: int64(len(msi))},
		{ID: "../x", Version: "0.23.0", SHA256: good, Size: int64(len(msi))},
		{ID: "0000000000000004", Version: "0.23.0;rm", SHA256: good, Size: int64(len(msi))},
		{ID: "0000000000000005", Version: "0.23.0", SHA256: good, Size: 0},
	} {
		order = &o
		sync()
	}
	if sys.starts != 0 || status().ID != "0000000000000005" {
		t.Fatalf("ignored orders started: %d, %+v", sys.starts, status())
	}
	// The right installer: downloaded, checked, installed.
	order = &agentproto.AgentUpdate{ID: "00000000000000aa", Version: "0.23.0", SHA256: good, Size: int64(len(msi))}
	sync()
	if sys.starts != 1 || len(sys.installed) != 1 || sys.installed[0].SHA256 != good || filepath.Dir(sys.installed[0].File) != UpdateDir(dir) {
		t.Fatalf("install = %d %+v", sys.starts, sys.installed)
	}
	if s := status(); s.State != pkgupdate.StateOK || s.Output != "installé" || s.ID != "00000000000000aa" {
		t.Fatalf("status = %+v", s)
	}
	// The same order again: not run twice.
	sync()
	if sys.starts != 1 {
		t.Fatalf("started again: %d", sys.starts)
	}
	if !acked["00000000000000aa"] || a.state.UpdateAcked != "00000000000000aa" {
		t.Fatalf("ok report not acknowledged: %v %q", acked, a.state.UpdateAcked)
	}
	// The request file is consumed; the installer removed.
	for _, f := range []string{updateRequestFile, InstallerFile} {
		if _, err := os.Stat(filepath.Join(UpdateDir(dir), f)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s kept: %v", f, err)
		}
	}
	if strings.Contains(log.String(), "lds_dev_") {
		t.Fatal("secret in the log")
	}

	// Linux: no download; the installer's failure is reported.
	sys.installer, sys.fail = false, errors.New("apt-get install a échoué")
	order = &agentproto.AgentUpdate{ID: "00000000000000bb", Version: "0.23.0"}
	sync()
	if n := len(sys.installed); n != 2 || sys.installed[1].File != "" {
		t.Fatalf("Linux install = %+v", sys.installed)
	}
	if r := sync(); r.Update == nil || r.Update.State != pkgupdate.StateFailed || r.Update.Error != "apt-get install a échoué" {
		t.Fatalf("Linux report = %+v", r.Update)
	}
}

// TestRunUpdateChecksInstaller: update-run checks the installer again.
func TestRunUpdateChecksInstaller(t *testing.T) {
	dir := t.TempDir()
	udir := UpdateDir(dir)
	if err := os.MkdirAll(udir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(udir, InstallerFile)
	if err := os.WriteFile(file, []byte("remplacé"), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(req UpdateRequest) {
		data, _ := json.Marshal(req)
		if err := os.WriteFile(filepath.Join(udir, updateRequestFile), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ran := false
	install := func(context.Context, UpdateRequest) (string, error) { ran = true; return "", nil }
	write(UpdateRequest{ID: "00000000000000cc", Version: "0.23.0", File: file, SHA256: strings.Repeat("a", 64)})
	st, err := RunUpdate(context.Background(), dir, install)
	if err != nil || ran || st.State != pkgupdate.StateFailed || !strings.Contains(st.Error, "a changé") {
		t.Fatalf("tampered: %+v %v ran=%v", st, err, ran)
	}
	// An installer outside the update folder.
	write(UpdateRequest{ID: "00000000000000dd", Version: "0.23.0", File: filepath.Join(dir, "autre.msi"), SHA256: strings.Repeat("a", 64)})
	if st, _ := RunUpdate(context.Background(), dir, install); ran || st.State != pkgupdate.StateFailed {
		t.Fatalf("outside: %+v", st)
	}
	// No request.
	if _, err := RunUpdate(context.Background(), dir, install); err == nil {
		t.Fatal("no request accepted")
	}
	// A malformed one.
	write(UpdateRequest{ID: "x", Version: "0.23.0"})
	if _, err := RunUpdate(context.Background(), dir, install); err == nil || ran {
		t.Fatal("malformed request accepted")
	}
}
