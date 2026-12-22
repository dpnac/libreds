// Package dcagent is the libreds-dc companion: it enrolls with the LibreDS
// server, pulls jobs (provision, join, SYSVOL), runs them with samba-tool
// and systemd, and reports the controller's health.
package dcagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/pkgupdate"
)

// Paths locate the files the companion reads and writes. Tests point them
// at a temporary directory.
type Paths struct {
	StateDir   string // /etc/libreds-dc
	SambaConf  string // /etc/samba/smb.conf
	SambaPriv  string // /var/lib/samba/private
	Sysvol     string // /var/lib/samba/sysvol
	Krb5Conf   string // /etc/krb5.conf
	ResolvConf string // /etc/resolv.conf
	// With systemd-resolved: its upstream servers, and its drop-ins.
	ResolvedUpstream string // /run/systemd/resolve/resolv.conf
	ResolvedConfD    string // /etc/systemd/resolved.conf.d
	Hosts            string // /etc/hosts
	// Sessions of domain accounts on the controller (pam_winbind).
	PamWinbindConf string // /etc/security/pam_winbind.conf
	PamConfigs     string // /usr/share/pam-configs
	PamSession     string // /etc/pam.d/common-session
	ChronyConfD    string // /etc/chrony/conf.d
	SudoersD       string // /etc/sudoers.d
	NTPSignd       string // /var/lib/samba/ntp_signd
	SystemdDir     string // /etc/systemd/system
	CloudCfgD      string // /etc/cloud/cloud.cfg.d (used only if it exists)
	// ConsoleTLSDir receives the public certificates of the LibreDS console
	// on this host (used only if the console's data directory exists).
	ConsoleTLSDir string // /var/lib/libreds/tls/public
	// FreeRADIUS' configuration, and the socket its helper reaches the
	// companion through.
	FreeRADIUS   string // /etc/freeradius/3.0
	RADIUSSocket string // /run/libreds-dc/radius.sock
	// BackupDir holds the directory's backup while it is sent to the
	// console (a fresh directory per backup, removed afterwards).
	BackupDir string // /var/tmp
	// UpdateStatus is the status of the last update of the LibreDS
	// packages (JobUpdate).
	UpdateStatus string // /var/lib/libreds-dc/update.json
}

// DefaultPaths are the Debian locations.
func DefaultPaths() Paths {
	return Paths{
		StateDir:   "/etc/libreds-dc",
		SambaConf:  "/etc/samba/smb.conf",
		SambaPriv:  "/var/lib/samba/private",
		Sysvol:     "/var/lib/samba/sysvol",
		Krb5Conf:   "/etc/krb5.conf",
		ResolvConf: "/etc/resolv.conf",

		ResolvedUpstream: "/run/systemd/resolve/resolv.conf",
		ResolvedConfD:    "/etc/systemd/resolved.conf.d",

		PamWinbindConf: "/etc/security/pam_winbind.conf",
		PamConfigs:     "/usr/share/pam-configs",
		PamSession:     "/etc/pam.d/common-session",

		Hosts:       "/etc/hosts",
		ChronyConfD: "/etc/chrony/conf.d",
		SudoersD:    "/etc/sudoers.d",
		NTPSignd:    "/var/lib/samba/ntp_signd",
		SystemdDir:  "/etc/systemd/system",
		CloudCfgD:   "/etc/cloud/cloud.cfg.d",

		ConsoleTLSDir: "/var/lib/libreds/tls/public",

		FreeRADIUS:   "/etc/freeradius/3.0",
		RADIUSSocket: "/run/libreds-dc/radius.sock",
		BackupDir:    "/var/tmp",
		UpdateStatus: pkgupdate.CompanionStatusPath,
	}
}

// Runner runs commands. The real one execs; tests record calls.
type Runner interface {
	Run(ctx context.Context, env []string, name string, args ...string) (string, error)
}

// ExecRunner runs commands with os/exec.
type ExecRunner struct{}

// Run implements Runner. Output is stdout and stderr combined.
func (ExecRunner) Run(ctx context.Context, env []string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // running commands is the runner's purpose.
	cmd.Env = append(os.Environ(), env...)
	cmd.Env = append(cmd.Env, "LC_ALL=C")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%s: %w", name, err)
	}
	return out.String(), nil
}

// InputRunner is a Runner that can also feed a command's standard input,
// for secrets that must not appear on a command line (/proc/<pid>/cmdline).
type InputRunner interface {
	RunInput(ctx context.Context, env []string, stdin, name string, args ...string) (string, error)
}

// RunInput implements InputRunner.
func (ExecRunner) RunInput(ctx context.Context, env []string, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // running commands is the runner's purpose.
	cmd.Env = append(os.Environ(), env...)
	cmd.Env = append(cmd.Env, "LC_ALL=C")
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s: %w", name, err)
	}
	return out.String(), nil
}

// log collects the redacted transcript of a job.
type log struct {
	buf     strings.Builder
	secrets []string
}

func (l *log) redact(s string) string {
	for _, sec := range l.secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "********")
		}
	}
	// samba-tool prints the password it generated when none was given.
	if strings.Contains(s, generatedPasswordLabel) {
		lines := strings.Split(s, "\n")
		for i, line := range lines {
			if j := strings.Index(line, generatedPasswordLabel); j >= 0 {
				lines[i] = line[:j+len(generatedPasswordLabel)] + " ********"
			}
		}
		s = strings.Join(lines, "\n")
	}
	return s
}

const generatedPasswordLabel = "Admin password:"

func (l *log) printf(format string, args ...any) {
	fmt.Fprintf(&l.buf, "%s ", time.Now().UTC().Format("15:04:05"))
	l.buf.WriteString(l.redact(fmt.Sprintf(format, args...)))
	l.buf.WriteByte('\n')
}

func (l *log) String() string { return l.buf.String() }

// run runs a command, logging it (secrets redacted) and its output.
func (a *Agent) run(ctx context.Context, l *log, env []string, name string, args ...string) (string, error) {
	l.printf("$ %s %s", name, strings.Join(args, " "))
	out, err := a.runner.Run(ctx, env, name, args...)
	if out = strings.TrimSpace(out); out != "" {
		l.buf.WriteString(l.redact(out))
		l.buf.WriteByte('\n')
	}
	if err != nil {
		return out, errors.New(l.redact(err.Error()))
	}
	return out, nil
}

// runInput is run with data on the command's standard input, which is
// never logged.
func (a *Agent) runInput(ctx context.Context, l *log, stdin, name string, args ...string) (string, error) {
	r, ok := a.runner.(InputRunner)
	if !ok {
		return "", fmt.Errorf("%s : entrée standard non prise en charge", name)
	}
	l.printf("$ %s %s < (secret)", name, strings.Join(args, " "))
	out, err := r.RunInput(ctx, nil, stdin, name, args...)
	if out = strings.TrimSpace(out); out != "" {
		l.buf.WriteString(l.redact(out))
		l.buf.WriteByte('\n')
	}
	if err != nil {
		return out, errors.New(l.redact(err.Error()))
	}
	return out, nil
}

// writeFile writes atomically with the given mode.
func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := mkdirPublic(filepath.Dir(path)); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil { //nolint:gosec // paths come from Paths, not input.
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

// mkdirPublic creates the missing directories of dir with mode 0755 despite
// the service's UMask=0077: they are system directories read by other
// daemons (/etc/systemd/resolved.conf.d is read by systemd-resolved, which
// does not run as root).
func mkdirPublic(dir string) error {
	if fi, err := os.Stat(dir); err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("create %s: not a directory", dir)
		}
		return nil
	}
	if parent := filepath.Dir(dir); parent != dir {
		if err := mkdirPublic(parent); err != nil {
			return err
		}
	}
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) { //nolint:gosec // G301, see above.
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302, see above.
		return fmt.Errorf("chmod %s: %w", dir, err)
	}
	return nil
}

// backup copies path to path.libreds-YYYYmmddHHMMSS if it exists.
func backup(l *log, path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	dst := path + ".libreds-" + time.Now().Format("20060102150405")
	if err := os.WriteFile(dst, data, 0o600); err != nil { //nolint:gosec // paths come from Paths, not input.
		return fmt.Errorf("back up %s: %w", path, err)
	}
	l.printf("copie de sauvegarde : %s", dst)
	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
