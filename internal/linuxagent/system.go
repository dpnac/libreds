// Package linuxagent is the Linux system of libreds-agent: it joins the
// server to the Active Directory domain with adcli and the one-time
// password, and applies the policy with SSSD and sudoers: who may log in,
// who may use sudo, how accounts are named.
//
// Every file it writes starts with a "managed by libreds-agent" line and
// is rewritten when it drifts from the policy.
package linuxagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/pkgupdate"
)

// Runner runs a command and returns its combined output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// InputRunner runs a command with data on its standard input.
type InputRunner func(ctx context.Context, input []byte, name string, args ...string) ([]byte, error)

// ExecRunner runs commands for real.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return ExecInputRunner(ctx, nil, name, args...)
}

// ExecInputRunner runs commands for real, with input on stdin.
func ExecInputRunner(ctx context.Context, input []byte, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: fixed system tools.
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(lastLines(string(out), 5)))
	}
	return out, nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// Linux is the agent.System of a Linux server.
type Linux struct {
	// Root prefixes every system path (tests); empty in production.
	Root string
	Log  *slog.Logger
	// Now is the clock (nil: time.Now).
	Now func() time.Time
	Run Runner
	// RunInput runs adcli with the one-time password on its standard
	// input, never on its command line (visible to every local user).
	RunInput InputRunner
	// Hostname returns the short host name (os.Hostname by default).
	Hostname func() (string, error)
	// plainSudo is set once visudo refused NOTAFTER (sudo-rs): the
	// agent then removes ended elevations itself.
	plainSudo bool
	// sshdChecked is the fingerprint of sshd's configuration last found
	// to read the accounts' keys (checkKeysFile).
	sshdChecked string
	// sssdRestart is set while a restart of SSSD failed: tried again at
	// the next run, even if sssd.conf did not change since.
	sssdRestart bool
	// selfUpdate caches SelfUpdates.
	selfUpdate *bool
	// UpdateRun runs APT for update-run (nil: pkgupdate.ExecRunner).
	UpdateRun pkgupdate.Runner
}

// StateDir is where the agent keeps its state on Linux.
const StateDir = "/var/lib/libreds-agent"

// New returns the Linux system with the production paths.
func New(log *slog.Logger) *Linux {
	return &Linux{Log: log, Run: ExecRunner, RunInput: ExecInputRunner, Hostname: os.Hostname}
}

func (a *Linux) path(p string) string { return filepath.Join(a.Root, p) }

func (a *Linux) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// AppliesElevations implements agent.ElevationSystem.
func (a *Linux) AppliesElevations() bool { return true }

// ExpireElevations implements agent.ElevationSystem: sudo refuses an
// ended elevation by itself (NOTAFTER); its line is removed from the
// file.
func (a *Linux) ExpireElevations(ctx context.Context, st *agent.State, _ time.Time) (bool, error) {
	if len(st.Policy.Elevations) == 0 {
		return false, nil
	}
	return false, a.applySudo(ctx, st.Policy)
}

// ProtectDir implements agent.System: the directory is created 0700.
func (a *Linux) ProtectDir(dir string) error {
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory needs x.
		return fmt.Errorf("chmod %s: %w", dir, err)
	}
	return nil
}

// Join implements agent.System: DNS and time on the controllers, then
// Kerberos, the adcli join and home directories.
func (a *Linux) Join(ctx context.Context, st *agent.State, o agent.JoinOptions) error {
	d := st.Policy.Domain
	if !o.NoDNS {
		if err := a.applyDNS(ctx, st, d); err != nil {
			return fmt.Errorf("DNS : %w", err)
		}
	}
	if !o.NoNTP {
		if err := a.applyNTP(ctx, st, d); err != nil {
			return fmt.Errorf("NTP : %w", err)
		}
	}
	if _, err := a.applyKerberos(d); err != nil {
		return fmt.Errorf("kerberos : %w", err)
	}
	if err := a.applyHosts(d.Name); err != nil {
		return fmt.Errorf("/etc/hosts : %w", err)
	}
	if err := a.joinDomain(ctx, st, d); err != nil {
		return err
	}
	return a.enableMkhomedir(ctx)
}

// joinDomain joins with the one-time password, trying each controller.
func (a *Linux) joinDomain(ctx context.Context, st *agent.State, d agentproto.Domain) error {
	if st.OneTimePassword == "" {
		return errors.New("mot de passe à usage unique absent : supprimez cet ordinateur dans la console et réinscrivez-le")
	}
	if len(d.Controllers) == 0 {
		return errors.New("aucun contrôleur de domaine actif")
	}
	host, err := a.shortHostname()
	if err != nil {
		return err
	}
	f := a.Facts(st)
	var last error
	for _, c := range d.Controllers {
		_, err := a.RunInput(ctx, []byte(st.OneTimePassword), "adcli", "join",
			"--domain="+d.Name, "--domain-realm="+d.Realm, "--domain-controller="+c.Hostname,
			"--computer-name="+st.Computer, "--host-fqdn="+host+"."+d.Name,
			"--host-keytab="+a.path("/etc/krb5.keytab"),
			"--os-name="+f.OSID, "--os-version="+f.OSVersion,
			// Signs in as the computer account, with the one-time
			// password, which adcli then replaces.
			"--login-type=computer", "--stdin-password")
		if err == nil {
			a.Log.Info("serveur joint au domaine", "domaine", d.Name, "contrôleur", c.Hostname)
			return nil
		}
		last = err
		a.Log.Warn("jonction refusée par un contrôleur", "contrôleur", c.Hostname, "err", err)
	}
	return fmt.Errorf("jonction au domaine : %w", last)
}
