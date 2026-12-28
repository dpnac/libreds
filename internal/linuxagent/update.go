package linuxagent

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/pkgupdate"
)

// selfPackages are the packages the agent updates: itself and
// libreds-cli when installed, never the console nor the companion.
var selfPackages = []string{"libreds-agent", "libreds-cli"}

// SelfUpdates implements agent.UpdateSystem: the agent was installed from
// its Debian package, and APT and systemd-run are there.
func (a *Linux) SelfUpdates() bool {
	if a.selfUpdate == nil {
		ok := a.checkSelfUpdate()
		a.selfUpdate = &ok
	}
	return *a.selfUpdate
}

func (a *Linux) checkSelfUpdate() bool {
	for _, p := range []string{"/usr/bin/apt-get", "/usr/bin/systemd-run"} {
		if _, err := os.Stat(a.path(p)); err != nil {
			return false
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := a.Run(ctx, "dpkg-query", "-W", "-f", "${db:Status-Status}", "libreds-agent")
	return err == nil && strings.TrimSpace(string(out)) == "installed"
}

// UsesInstaller implements agent.UpdateSystem: APT installs the package
// from the server's sources.
func (a *Linux) UsesInstaller() bool { return false }

// StartUpdate implements agent.UpdateSystem: "libreds-agent update-run"
// in a transient unit, since the package restarts the agent's service.
func (a *Linux) StartUpdate(ctx context.Context, _ string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("chemin de libreds-agent : %w", err)
	}
	unit := "libreds-agent-update-" + strconv.FormatInt(a.now().Unix(), 10)
	if _, err := a.Run(ctx, "systemd-run", "--unit", unit, "--collect", "--quiet",
		"--description", "LibreDS agent update", exe, "update-run"); err != nil {
		return fmt.Errorf("systemd-run : %w", err)
	}
	return nil
}

// InstallUpdate is the Linux part of update-run: APT installs the
// version asked of libreds-agent (and libreds-cli).
func (a *Linux) InstallUpdate(ctx context.Context, req agent.UpdateRequest) (string, error) {
	run := a.UpdateRun
	if run == nil {
		run = pkgupdate.ExecRunner
	}
	u := &pkgupdate.Updater{Run: run, Log: a.Log, Packages: selfPackages}
	_, out, err := u.Upgrade(ctx, pkgupdate.DebVersion(req.Version))
	return out, err //nolint:wrapcheck // messages in French.
}
