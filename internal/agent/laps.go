package agent

import (
	"context"

	"github.com/dpnac/libreds/internal/lapsclient"
)

// AdminPasswordSetter is a System that can change the password of the
// local administrator account (LAPS): the built-in Administrator on
// Windows, root on Linux.
type AdminPasswordSetter interface {
	// SetAdminPassword sets the password and returns the account's name.
	SetAdminPassword(ctx context.Context, password string) (account string, err error)
}

// LAPSPending is a password the console has not acknowledged yet.
type LAPSPending = lapsclient.Pending

// laps returns the LAPS client of the agent, bound to its state.
func (a *Agent) laps() *lapsclient.Client {
	if a.lapsClient == nil {
		a.lapsClient = &lapsclient.Client{Pending: &a.state.LAPSPending, Done: &a.state.LAPSDone, Save: a.saveState, Log: a.Log}
		if s, ok := a.System.(AdminPasswordSetter); ok {
			a.lapsClient.Set = s.SetAdminPassword
		}
	}
	return a.lapsClient
}
