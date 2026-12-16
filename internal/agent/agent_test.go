package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/agentproto"
)

// restartSystem is a Windows computer waiting for the restart that
// completes its join.
type restartSystem struct{ waiting bool }

func (restartSystem) Facts(*State) agentproto.Facts                   { return agentproto.Facts{} }
func (restartSystem) Join(context.Context, *State, JoinOptions) error { return nil }
func (restartSystem) ProtectDir(string) error                         { return nil }
func (s *restartSystem) Apply(context.Context, *State, agentproto.Policy, bool) error {
	if s.waiting {
		return ErrRestartRequired
	}
	return nil
}

// TestSyncRestartRequired: waiting for the restart is no error in the log,
// is said once, and is reported to the console until the restart.
func TestSyncRestartRequired(t *testing.T) {
	var reqs []agentproto.SyncRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req agentproto.SyncRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		reqs = append(reqs, req)
		_ = json.NewEncoder(w).Encode(agentproto.SyncResponse{Interval: 60, Policy: agentproto.Policy{Revision: "r1"}})
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	st, _ := json.Marshal(State{URL: srv.URL, Secret: "lds_dev_fictif", Joined: true})
	if err := os.WriteFile(filepath.Join(dir, "state.json"), st, 0o600); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	sys := &restartSystem{waiting: true}
	a := &Agent{StateDir: dir, Version: "test", Log: slog.New(slog.NewTextHandler(&log, nil)), System: sys}
	if err := a.LoadState(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for range 3 {
		if _, err := a.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	sys.waiting = false
	if _, err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	out := log.String()
	if strings.Contains(out, "level=ERROR") || strings.Count(out, "après le redémarrage") != 1 { //nolint:misspell // French.
		t.Fatalf("log:\n%s", out)
	}
	if reqs[1].Error != ErrRestartRequired.Error() || reqs[4].Error != "" || reqs[4].AppliedRevision != "r1" {
		t.Fatalf("requests = %+v", reqs)
	}
}
