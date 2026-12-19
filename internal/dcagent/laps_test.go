package dcagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/dcproto"
)

// TestLAPSRoot: the companion changes root's password when the console
// asks, keeps it until acknowledged and reports it at once.
func TestLAPSRoot(t *testing.T) {
	a, _ := testAgent(t, "dc1", "ENTREPRISE.LAN")
	a.Paths.SudoersD = filepath.Join(t.TempDir(), "sudoers.d")
	must(t, os.MkdirAll(a.Paths.StateDir, 0o700))
	var set []string
	var setErr error
	a.setRootPassword = func(_ context.Context, pw string) (string, error) {
		if setErr != nil {
			return "", setErr
		}
		set = append(set, pw)
		return "root", nil
	}
	ctx := context.Background()

	var mu sync.Mutex
	ask, down := "", false
	var reqs []dcproto.PolicyRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var req dcproto.PolicyRequest
		must(t, json.NewDecoder(r.Body).Decode(&req))
		reqs = append(reqs, req)
		p := dcproto.Policy{NetBIOS: "ENTREPRISE", Sudo: []dcproto.SudoGrant{}}
		if req.LAPS != nil {
			p.LAPSAck = req.LAPS.Nonce
			if req.LAPS.Nonce == ask {
				ask = ""
			}
		}
		if ask != "" {
			p.LAPS = &agentproto.LAPSRequest{Nonce: ask}
		}
		_ = json.NewEncoder(w).Encode(p)
	}))
	t.Cleanup(srv.Close)
	a.state = State{URL: srv.URL, Secret: "s3"}
	a.client = srv.Client()

	// Nothing asked: the feature is announced, nothing reported.
	must(t, a.syncPolicy(ctx))
	if len(reqs) != 1 || !slices.Equal(reqs[0].Features, []string{agentproto.FeatureLAPS, dcproto.FeatureRADIUS, dcproto.FeatureTACACS, dcproto.FeatureSmartCard, dcproto.FeatureBackup}) || reqs[0].LAPS != nil {
		t.Fatalf("requests = %+v", reqs)
	}

	// Asked: set, then reported in a second request, acknowledged and
	// forgotten.
	ask = "n1"
	must(t, a.syncPolicy(ctx))
	if len(set) != 1 || len(reqs) != 3 || reqs[2].LAPS == nil || reqs[2].LAPS.Password != set[0] || reqs[2].LAPS.Account != "root" {
		t.Fatalf("set %v requests %+v", set, reqs)
	}
	state, err := os.ReadFile(filepath.Join(a.Paths.StateDir, "state.json"))
	must(t, err)
	if a.state.LAPSPending != nil || strings.Contains(string(state), set[0]) || !strings.Contains(string(state), `"laps_done": "n1"`) {
		t.Fatalf("state after ack: %s", state)
	}

	// Console down right after the change: the password stays in the
	// state and is reported later.
	ask = "n2"
	a.laps().Rotate(ctx, &agentproto.LAPSRequest{Nonce: "n2"})
	down = true
	if err := a.syncPolicy(ctx); err == nil {
		t.Fatal("no error while the console is down")
	}
	state, _ = os.ReadFile(filepath.Join(a.Paths.StateDir, "state.json"))
	if len(set) != 2 || !strings.Contains(string(state), set[1]) {
		t.Fatalf("pending password not kept: %s", state)
	}
	if st, _ := os.Stat(filepath.Join(a.Paths.StateDir, "state.json")); st.Mode().Perm() != 0o600 {
		t.Fatalf("state mode %v", st.Mode())
	}
	down = false
	must(t, a.syncPolicy(ctx))
	if r := reqs[len(reqs)-1]; r.LAPS == nil || r.LAPS.Password != set[1] {
		t.Fatalf("not reported: %+v", reqs)
	}
	must(t, a.syncPolicy(ctx))
	if last := reqs[len(reqs)-1]; last.LAPS != nil || len(set) != 2 {
		t.Fatalf("still reported after ack: %+v", last)
	}

	// A failure is reported, without a password.
	ask, setErr = "n3", errors.New("chpasswd : refusé (fictif)")
	must(t, a.syncPolicy(ctx))
	if r := reqs[len(reqs)-1]; r.LAPS == nil || r.LAPS.Nonce != "n3" || r.LAPS.Password != "" || !strings.Contains(r.LAPS.Error, "refusé") {
		t.Fatalf("failure report: %+v", reqs[len(reqs)-1])
	}
}

func TestChpasswdRootRefuses(t *testing.T) {
	for _, pw := range []string{"", "a:b", "a\nroot:x"} {
		if _, err := chpasswdRoot(context.Background(), pw); err == nil {
			t.Errorf("accepted %q", pw)
		}
	}
}
