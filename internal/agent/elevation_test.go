package agent

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
)

// elevationSystem records the calls to ExpireElevations.
type elevationSystem struct {
	restartSystem
	expired []time.Time
}

func (*elevationSystem) AppliesElevations() bool { return true }

func (s *elevationSystem) ExpireElevations(_ context.Context, st *State, now time.Time) (bool, error) {
	s.expired = append(s.expired, now)
	st.Managed = map[string][]string{"elevations": {"done"}}
	return true, nil
}

func TestActiveElevations(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	p := agentproto.Policy{Elevations: []agentproto.Elevation{
		{User: "a", Until: "2026-12-20T10:00:00+01:00"}, // ends now
		{User: "b", Until: "2026-12-20T09:00:01Z"},
		{User: "c", Until: "bientôt"},
	}}
	got := ActiveElevations(p, now)
	if len(got) != 1 || got[0].User != "b" || got[0].Until.Location() != time.UTC {
		t.Fatalf("active = %+v", got)
	}
}

func TestElevationFeatureAndOutage(t *testing.T) {
	sys := &elevationSystem{}
	a, c, dir := newLAPSAgent(t, sys, State{})
	if f := a.Facts(); !slices.Contains(f.Features, agentproto.FeatureElevation) {
		t.Fatalf("features = %v", f.Features)
	}
	if _, err := a.Sync(context.Background()); err != nil || len(sys.expired) != 0 {
		t.Fatalf("sync: %v %v", err, sys.expired)
	}
	// The console is down: the loop takes back the ended elevations.
	c.down = true
	if _, err := a.Sync(context.Background()); err == nil {
		t.Fatal("sync with the console down")
	}
	a.expireElevations(context.Background())
	if len(sys.expired) != 1 || !strings.Contains(stateFile(t, dir), `"done"`) {
		t.Fatalf("expire: %v\n%s", sys.expired, stateFile(t, dir))
	}
}
