// Package pkgupdate installs a new version of the LibreDS packages with
// APT. It runs as root, in a unit of its own: libreds-update.service on
// the console's host (asked through a request file the console writes),
// and a transient unit started by libreds-dc on a controller. Only the
// LibreDS packages already installed are upgraded, to the exact version
// asked; their status is written to a file the asker reads.
package pkgupdate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/updates"
)

// Packages are the LibreDS packages an update upgrades, those installed.
var Packages = []string{"libreds", "libreds-hydra", "libreds-dc", "libreds-cli", "libreds-agent"}

// States of an update.
const (
	StateRunning = "running"
	StateOK      = "ok"
	StateFailed  = "failed"
)

// Request asks for an update.
type Request struct {
	// ID is the console's run number.
	ID string `json:"id"`
	// Version is the Debian version to install (0.18.0, 0.18.0~rc1).
	Version string `json:"version"`
}

// Status is where an update stands.
type Status struct {
	ID         string     `json:"id"`
	Version    string     `json:"version"`
	State      string     `json:"state"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	// Error says in French why it failed.
	Error string `json:"error,omitempty"`
	// Packages are the LibreDS packages installed at the end, with their
	// version.
	Packages map[string]string `json:"packages,omitempty"`
	// Output is the end of what APT printed.
	Output string `json:"output,omitempty"`
}

// Finished tells whether the update ended.
func (s Status) Finished() bool { return s.State == StateOK || s.State == StateFailed }

var (
	idRe      = regexp.MustCompile(`^[0-9]{1,18}$`)
	versionRe = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(~[0-9A-Za-z.]{1,20})?$`)
)

// Check validates a request: it ends up on APT's command line.
func (r Request) Check() error {
	if !idRe.MatchString(r.ID) {
		return errors.New("invalid update id")
	}
	if !versionRe.MatchString(r.Version) {
		return fmt.Errorf("invalid version %q", r.Version)
	}
	return nil
}

// ValidID tells whether id can name an update.
func ValidID(id string) bool { return idRe.MatchString(id) }

// Fail records an update that could not start.
func (u *Updater) Fail(req Request, reason string) Status {
	st := Status{ID: req.ID, Version: req.Version, State: StateRunning, StartedAt: u.now()}
	return u.finish(st, nil, errors.New(reason))
}

// DebVersion turns a release version (0.18.0, v0.18.0-rc1) into the
// packages' Debian version (0.18.0, 0.18.0~rc1).
func DebVersion(v string) string {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	return strings.Replace(v, "-", "~", 1)
}

// Runner runs a command and returns its output (stdout and stderr).
type Runner func(ctx context.Context, env []string, name string, args ...string) (string, error)

// ExecRunner runs commands with os/exec.
func ExecRunner(ctx context.Context, env []string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // running APT is the purpose.
	cmd.Env = append(os.Environ(), env...)
	cmd.Env = append(cmd.Env, "LC_ALL=C")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s: %w", name, err)
	}
	return out.String(), nil
}

// aptEnv keeps APT from asking anything, and needrestart from restarting
// other services than the LibreDS ones (which their packages restart).
var aptEnv = []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "APT_LISTCHANGES_FRONTEND=none"}

// Updater installs the packages.
type Updater struct {
	Run Runner
	// StatusPath is the status file, in a directory only root writes.
	StatusPath string
	Log        *slog.Logger
	Now        func() time.Time
	// Packages limits the update to these LibreDS packages (nil: all of
	// Packages): libreds-agent updates only itself and libreds-cli.
	Packages []string
}

func (u *Updater) packages() []string {
	if u.Packages != nil {
		return u.Packages
	}
	return Packages
}

func (u *Updater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

// maxOutput bounds the APT output kept in the status.
const maxOutput = 16 << 10

// Install upgrades the LibreDS packages installed to req.Version, writing
// the status before and after.
func (u *Updater) Install(ctx context.Context, req Request) Status {
	st := Status{ID: req.ID, Version: req.Version, State: StateRunning, StartedAt: u.now()}
	if err := req.Check(); err != nil {
		return u.finish(st, nil, err)
	}
	if err := WriteStatus(u.StatusPath, st); err != nil {
		u.Log.Error("update status not written", "err", err)
	}
	u.Log.Info("LibreDS update started", "id", req.ID, "version", req.Version)
	var out strings.Builder
	after, err := u.upgrade(ctx, req.Version, &out)
	st.Packages = after
	return u.finish(st, &out, err)
}

// Upgrade installs version of the LibreDS packages installed (those of
// u.Packages), without writing a status: it returns the packages
// installed at the end and what APT printed.
func (u *Updater) Upgrade(ctx context.Context, version string) (map[string]string, string, error) {
	if !versionRe.MatchString(version) {
		return nil, "", fmt.Errorf("invalid version %q", version)
	}
	var out strings.Builder
	after, err := u.upgrade(ctx, version, &out)
	return after, tail(out.String(), maxOutput), err
}

func (u *Updater) upgrade(ctx context.Context, version string, out *strings.Builder) (map[string]string, error) {
	req := Request{Version: version}
	run := func(args ...string) (string, error) {
		o, err := u.Run(ctx, aptEnv, args[0], args[1:]...)
		fmt.Fprintf(out, "$ %s\n%s", strings.Join(args, " "), o)
		return o, err
	}
	installed, err := u.installed(ctx)
	if err != nil {
		return nil, err
	}
	if len(installed) == 0 {
		return nil, errors.New("aucun paquet LibreDS n'est installé sur ce serveur")
	}
	var targets []string
	for _, p := range u.packages() {
		if v, ok := installed[p]; ok && v != req.Version && !olderThan(req.Version, v) {
			targets = append(targets, p)
		}
	}
	if len(targets) > 0 {
		if _, err := run("apt-get", "update", "-q", "-o", "Acquire::Retries=3"); err != nil {
			return nil, fmt.Errorf("apt-get update a échoué : %w", err)
		}
		for _, p := range targets {
			if _, err := run("apt-cache", "show", p+"="+req.Version); err != nil {
				return nil, fmt.Errorf("la version %s de %s n'est pas proposée par les sources APT de ce serveur", req.Version, p)
			}
		}
		args := []string{"apt-get", "install", "-y", "-q", "--only-upgrade", "--no-install-recommends",
			"-o", "DPkg::Lock::Timeout=600",
			"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
		for _, p := range targets {
			args = append(args, p+"="+req.Version)
		}
		if _, err := run(args...); err != nil {
			return nil, fmt.Errorf("apt-get install a échoué : %w", err)
		}
	}
	after, err := u.installed(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range targets {
		if after[p] != req.Version {
			return after, fmt.Errorf("%s est en version %q après l'installation, %s attendue", p, after[p], req.Version)
		}
	}
	return after, nil
}

func (u *Updater) finish(st Status, out *strings.Builder, err error) Status {
	now := u.now()
	st.FinishedAt = &now
	st.State = StateOK
	if err != nil {
		st.State, st.Error = StateFailed, err.Error()
	}
	if out != nil {
		st.Output = tail(out.String(), maxOutput)
	}
	if werr := WriteStatus(u.StatusPath, st); werr != nil {
		u.Log.Error("update status not written", "err", werr)
	}
	if err != nil {
		u.Log.Error("LibreDS update failed", "id", st.ID, "version", st.Version, "err", err)
	} else {
		u.Log.Info("LibreDS update done", "id", st.ID, "version", st.Version, "packages", st.Packages)
	}
	return st
}

// installed returns the LibreDS packages installed, with their version.
func (u *Updater) installed(ctx context.Context) (map[string]string, error) {
	args := append([]string{"-W", "-f", "${Package}\t${Version}\t${db:Status-Status}\n"}, u.packages()...)
	o, err := u.Run(ctx, nil, "dpkg-query", args...)
	// dpkg-query fails when one of the packages is unknown: the others
	// are listed all the same.
	out := map[string]string{}
	for line := range strings.SplitSeq(o, "\n") {
		f := strings.Split(line, "\t")
		if len(f) == 3 && f[2] == "installed" && slices.Contains(u.packages(), f[0]) {
			out[f[0]] = f[1]
		}
	}
	if err != nil && len(out) == 0 && !strings.Contains(o, "no packages found") {
		return nil, fmt.Errorf("liste des paquets installés : %w", err)
	}
	return out, nil
}

// olderThan tells whether Debian version a is older than b (an installed
// package already newer is not downgraded).
func olderThan(a, b string) bool { return updates.Newer(b, a) }

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:]
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return "…\n" + s
}

// WriteStatus replaces the status file (0644: the console reads it).
func WriteStatus(path string, st Status) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode update status: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // read by the console (user libreds).
		return fmt.Errorf("update status directory: %w", err)
	}
	f, err := os.CreateTemp(dir, ".status-*")
	if err != nil {
		return fmt.Errorf("write update status: %w", err)
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return fmt.Errorf("write update status: %w", err)
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		return fmt.Errorf("write update status: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write update status: %w", err)
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return fmt.Errorf("write update status: %w", err)
	}
	return nil
}

// ErrNoStatus means no update ran yet.
var ErrNoStatus = errors.New("no update status")

// ReadStatus reads the status file.
func ReadStatus(path string) (Status, error) {
	var st Status
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, ErrNoStatus
	}
	if err != nil {
		return st, fmt.Errorf("read update status: %w", err)
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, fmt.Errorf("read update status: %w", err)
	}
	return st, nil
}

// ErrNoRequest means no update is asked for.
var ErrNoRequest = errors.New("no update request")

// maxRequest bounds the request file.
const maxRequest = 4 << 10

// TakeRequest reads and removes the request file. The file lies in the
// console's directory: root reads it without following a link, only if it
// is a small regular file.
func TakeRequest(path string) (Request, error) {
	var req Request
	f, err := os.OpenFile(path, os.O_RDONLY|openNoFollow, 0)
	if errors.Is(err, os.ErrNotExist) {
		return req, ErrNoRequest
	}
	// Removed in every case: a refused request is not tried again.
	defer os.Remove(path)
	if err != nil {
		return req, fmt.Errorf("open update request: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return req, fmt.Errorf("read update request: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxRequest {
		return req, errors.New("update request: not a small regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRequest))
	if err != nil {
		return req, fmt.Errorf("read update request: %w", err)
	}
	if err := json.Unmarshal(data, &req); err != nil {
		return req, fmt.Errorf("read update request: %w", err)
	}
	return req, req.Check()
}

// WriteRequest writes the request file (the console, as libreds).
func WriteRequest(path string, req Request) error {
	if err := req.Check(); err != nil {
		return err
	}
	data, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("encode update request: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("update request directory: %w", err)
	}
	f, err := os.CreateTemp(dir, ".request-*")
	if err != nil {
		return fmt.Errorf("write update request: %w", err)
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write update request: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write update request: %w", err)
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return fmt.Errorf("write update request: %w", err)
	}
	return nil
}

// Locations of the files.
const (
	// RequestFile is the request, relative to the console's data
	// directory: the console (libreds) writes it, libreds-update.path
	// starts libreds-update.service, which takes it.
	RequestFile = "update/request.json"
	// ConsoleStatusPath is the status of the console host's updates
	// (StateDirectory of libreds-update.service, read by the console).
	ConsoleStatusPath = "/var/lib/libreds-update/status.json"
	// CompanionStatusPath is the status of a controller's updates.
	CompanionStatusPath = "/var/lib/libreds-dc/update.json"
)
