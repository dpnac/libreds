package dcagent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/pkgupdate"
)

// staleUpdate: an update still "running" after it was surely killed (the
// host restarted during it) no longer blocks a new one.
const staleUpdate = 2 * time.Hour

// startUpdate starts the upgrade of the host's LibreDS packages in a
// transient unit (systemd-run): the upgrade restarts libreds-dc, which
// would kill APT if it ran in the companion's own unit.
func (a *Agent) startUpdate(ctx context.Context, l *log, p dcproto.UpdatePayload) error {
	req := pkgupdate.Request{ID: strconv.FormatInt(p.RunID, 10), Version: p.Version}
	if err := req.Check(); err != nil {
		return fmt.Errorf("demande de mise à jour invalide : %w", err)
	}
	if st, err := pkgupdate.ReadStatus(a.Paths.UpdateStatus); err == nil && !st.Finished() {
		if st.ID == req.ID {
			l.printf("La mise à jour %s est déjà en cours.", req.ID)
			return nil
		}
		if time.Since(st.StartedAt) < staleUpdate {
			return fmt.Errorf("la mise à jour %s est encore en cours", st.ID)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("chemin de libreds-dc : %w", err)
	}
	// Running from now on: the console sees it at the next health report.
	st := pkgupdate.Status{ID: req.ID, Version: req.Version, State: pkgupdate.StateRunning, StartedAt: time.Now().UTC()}
	if err := pkgupdate.WriteStatus(a.Paths.UpdateStatus, st); err != nil {
		return err //nolint:wrapcheck // explicit.
	}
	unit := "libreds-dc-update-" + req.ID
	out, err := a.runner.Run(ctx, nil, "systemd-run", "--unit", unit, "--collect", "--quiet",
		"--description", "LibreDS update "+req.Version,
		exe, "update-run", "--id", req.ID, "--version", req.Version, "--status", a.Paths.UpdateStatus)
	l.printf("$ systemd-run --unit %s %s update-run --id %s --version %s\n%s", unit, exe, req.ID, req.Version, out)
	if err != nil {
		now := time.Now().UTC()
		st.State, st.Error, st.FinishedAt = pkgupdate.StateFailed, "systemd-run : "+firstLine(out), &now
		if werr := pkgupdate.WriteStatus(a.Paths.UpdateStatus, st); werr != nil {
			a.Log.Warn("update status not written", "err", werr)
		}
		return fmt.Errorf("lancement de la mise à jour : %w", err)
	}
	a.Log.Info("LibreDS update started", "id", req.ID, "version", req.Version, "unit", unit)
	return nil
}

// updateChanged tells whether the update's status changed since the last
// call (checked every few seconds, so that the console sees the end of an
// update at once).
func (a *Agent) updateChanged() bool {
	st, err := pkgupdate.ReadStatus(a.Paths.UpdateStatus)
	if errors.Is(err, pkgupdate.ErrNoStatus) || err != nil {
		return false
	}
	key := st.ID + "/" + st.State
	if key == a.lastUpdate {
		return false
	}
	first := a.lastUpdate == ""
	a.lastUpdate = key
	return !first
}
