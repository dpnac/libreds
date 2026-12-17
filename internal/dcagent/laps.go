package dcagent

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/dpnac/libreds/internal/lapsclient"
)

// laps returns the LAPS client of the companion, bound to its state: the
// console may manage the password of root on the controller's host.
func (a *Agent) laps() *lapsclient.Client {
	if a.lapsClient == nil {
		a.lapsClient = &lapsclient.Client{Pending: &a.state.LAPSPending, Done: &a.state.LAPSDone, Set: a.setRootPassword,
			Save: a.saveState, Log: a.Log}
	}
	return a.lapsClient
}

// chpasswdRoot sets root's password with chpasswd, given on its standard
// input (never on the command line, which every local user can read).
func chpasswdRoot(ctx context.Context, password string) (string, error) {
	if password == "" || strings.ContainsAny(password, ":\n\r") {
		return "", errors.New("mot de passe invalide pour chpasswd")
	}
	cmd := exec.CommandContext(ctx, "chpasswd")
	cmd.Stdin = strings.NewReader("root:" + password + "\n")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("chpasswd : %w : %s", err, strings.TrimSpace(string(out)))
	}
	return "root", nil
}
