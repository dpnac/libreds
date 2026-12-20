package agent

import (
	"context"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
)

// ElevationSystem is a System that applies temporary elevations
// (Policy.Elevations): sudo on Linux, the Administrators group on Windows.
type ElevationSystem interface {
	AppliesElevations() bool
	// ExpireElevations takes back the elevations ended by the computer's
	// clock while the console cannot be reached; changed reports a change
	// of st.
	ExpireElevations(ctx context.Context, st *State, now time.Time) (changed bool, err error)
}

// ActiveElevations returns the elevations of p that have not ended at
// now; one whose end cannot be read is over.
func ActiveElevations(p agentproto.Policy, now time.Time) []ElevationUntil {
	var out []ElevationUntil
	for _, e := range p.Elevations {
		until, err := time.Parse(time.RFC3339, e.Until)
		if err != nil || !now.Before(until) {
			continue
		}
		out = append(out, ElevationUntil{Elevation: e, Until: until.UTC()})
	}
	return out
}

// ElevationUntil is an elevation with its end parsed.
type ElevationUntil struct {
	agentproto.Elevation
	Until time.Time
}

// expireElevations runs when the console cannot be reached.
func (a *Agent) expireElevations(ctx context.Context) {
	es, ok := a.System.(ElevationSystem)
	if !ok || !a.state.Joined {
		return
	}
	changed, err := es.ExpireElevations(ctx, &a.state, time.Now())
	if err != nil {
		a.Log.Error("élévation terminée non retirée", "err", err)
	}
	if changed {
		if err := a.saveState(); err != nil {
			a.Log.Error("état non enregistré", "err", err)
		}
	}
}
