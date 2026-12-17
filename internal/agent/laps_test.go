package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/dpnac/libreds/internal/agentproto"
)

// lapsSystem records the passwords it sets.
type lapsSystem struct {
	restartSystem
	set  []string
	fail error
}

func (s *lapsSystem) SetAdminPassword(_ context.Context, pw string) (string, error) {
	if s.fail != nil {
		return "", s.fail
	}
	s.set = append(s.set, pw)
	return "Administrateur", nil
}

// lapsConsole answers syncs: it asks for a change (ask), stores reports
// and acknowledges them, or fails (down).
type lapsConsole struct {
	ask     string
	down    bool
	reports []agentproto.LAPSReport
	facts   agentproto.Facts
}

func (c *lapsConsole) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.down {
		http.Error(w, "indisponible", http.StatusServiceUnavailable)
		return
	}
	var req agentproto.SyncRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	c.facts = req.Facts
	resp := agentproto.SyncResponse{Interval: 60, Policy: agentproto.Policy{Revision: "r1"}}
	if req.LAPS != nil {
		c.reports = append(c.reports, *req.LAPS)
		resp.LAPSAck = req.LAPS.Nonce
		if req.LAPS.Nonce == c.ask {
			c.ask = ""
		}
	}
	if c.ask != "" {
		resp.LAPS = &agentproto.LAPSRequest{Nonce: c.ask}
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func newLAPSAgent(t *testing.T, sys System, st State) (*Agent, *lapsConsole, string) {
	t.Helper()
	c := &lapsConsole{}
	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	st.URL, st.Secret, st.Joined = srv.URL, "lds_dev_fictif", true
	data, _ := json.Marshal(st) //nolint:gosec // test state.
	if err := os.WriteFile(filepath.Join(dir, "state.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	a := &Agent{StateDir: dir, Version: "test", Log: slog.New(slog.NewTextHandler(io.Discard, nil)), System: sys}
	if err := a.LoadState(); err != nil {
		t.Fatal(err)
	}
	return a, c, dir
}

func stateFile(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLAPSRotation(t *testing.T) {
	ctx := context.Background()
	sys := &lapsSystem{}
	a, c, dir := newLAPSAgent(t, sys, State{})
	if _, err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(c.facts.Features) != 1 || c.facts.Features[0] != agentproto.FeatureLAPS {
		t.Fatalf("features = %v", c.facts.Features)
	}

	// Asked: set, reported at once, forgotten once acknowledged.
	c.ask = "n1"
	if _, err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(sys.set) != 1 || len(c.reports) != 1 || c.reports[0].Password != sys.set[0] || c.reports[0].Account != "Administrateur" || c.reports[0].SetAt == "" {
		t.Fatalf("set %v, reports %+v", sys.set, c.reports)
	}
	if a.state.LAPSPending != nil || strings.Contains(stateFile(t, dir), sys.set[0]) {
		t.Fatal("password kept after the acknowledgement")
	}
	// The same request again (late) changes nothing.
	c.ask = "n1"
	if _, err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(sys.set) != 1 {
		t.Fatalf("set again: %v", sys.set)
	}

	// A failure is reported with its message.
	sys.fail = errors.New("mot de passe refusé (fictif)")
	c.ask = "n3"
	if _, err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	last := c.reports[len(c.reports)-1]
	if last.Nonce != "n3" || last.Password != "" || !strings.Contains(last.Error, "refusé") || a.lapsFailure != nil {
		t.Fatalf("failure report = %+v", last)
	}
}

func TestLAPSReportAfterOutage(t *testing.T) {
	ctx := context.Background()
	sys := &lapsSystem{}
	a, c, dir := newLAPSAgent(t, sys, State{})
	c.ask = "n1"
	// The change is applied, then the console answers no more.
	if _, err := a.sync(ctx, true); err != nil {
		t.Fatal(err)
	}
	c.reports = nil
	a.state.LAPSPending = &LAPSPending{Nonce: "n9", Account: "root", Password: "Fictif-Mdp-9999", Applied: true}
	if err := a.saveState(); err != nil {
		t.Fatal(err)
	}
	c.down = true
	if _, err := a.Sync(ctx); err == nil {
		t.Fatal("sync with the console down")
	}
	if !strings.Contains(stateFile(t, dir), "Fictif-Mdp-9999") {
		t.Fatal("pending password not kept")
	}
	// Restarted agent, console back: reported and forgotten.
	c.down = false
	b := &Agent{StateDir: dir, Version: "test", Log: a.Log, System: sys}
	if err := b.LoadState(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(c.reports) != 1 || c.reports[0].Password != "Fictif-Mdp-9999" || b.state.LAPSPending != nil {
		t.Fatalf("reports = %+v", c.reports)
	}
}

// TestLAPSPendingNotApplied: the agent stopped after saving a password
// and before setting it; it is set before being reported.
func TestLAPSPendingNotApplied(t *testing.T) {
	sys := &lapsSystem{}
	a, c, _ := newLAPSAgent(t, sys, State{LAPSPending: &LAPSPending{Nonce: "n1", Password: "Fictif-Mdp-0001"}, LAPSDone: "n1"})
	if _, err := a.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sys.set) != 1 || sys.set[0] != "Fictif-Mdp-0001" || len(c.reports) != 1 || c.reports[0].Account != "Administrateur" {
		t.Fatalf("set %v reports %+v", sys.set, c.reports)
	}
}

// TestNoLAPS: a system without LAPS announces nothing and ignores requests.
func TestNoLAPS(t *testing.T) {
	a, c, _ := newLAPSAgent(t, &restartSystem{}, State{})
	c.ask = "n1"
	if _, err := a.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(c.facts.Features) != 0 || len(c.reports) != 0 {
		t.Fatalf("features %v reports %v", c.facts.Features, c.reports)
	}
}

func TestGeneratePassword(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		pw, err := GeneratePassword()
		if err != nil {
			t.Fatal(err)
		}
		var lower, upper, digit, sym bool
		for _, r := range pw {
			switch {
			case unicode.IsLower(r):
				lower = true
			case unicode.IsUpper(r):
				upper = true
			case unicode.IsDigit(r):
				digit = true
			case strings.ContainsRune(pwSymbols, r):
				sym = true
			default:
				t.Fatalf("unexpected character %q in %q", r, pw)
			}
		}
		if len(pw) != pwLength || !lower || !upper || !digit || !sym || strings.ContainsAny(pw, "0O1lI:") || seen[pw] {
			t.Fatalf("password %q", pw)
		}
		seen[pw] = true
	}
}
