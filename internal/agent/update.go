package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/pkgupdate"
	"github.com/dpnac/libreds/internal/updates"
)

// Self-update (0.23.0). The console asks for the update in its sync
// answer (agentproto.AgentUpdate); the agent checks it, downloads the
// Windows installer and verifies its checksum, writes the request in its
// state directory, then starts "libreds-agent update-run" apart from its
// service, since the installer restarts the service. update-run writes
// the status, which the agent reports until the console acknowledges it.

// UpdateSystem is a System on which the agent updates itself.
type UpdateSystem interface {
	// SelfUpdates tells whether the agent can update itself here (it was
	// installed from its package, the tools are present).
	SelfUpdates() bool
	// UsesInstaller tells whether the update installs the file the
	// console serves (Windows) rather than a package from the system's
	// sources (Linux).
	UsesInstaller() bool
	// StartUpdate starts "libreds-agent update-run" apart from the
	// agent's service; dir is the update directory.
	StartUpdate(ctx context.Context, dir string) error
}

// UpdateRequest is the request file update-run reads.
type UpdateRequest struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	// File is the installer and SHA256 its checksum (Windows).
	File   string `json:"file,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// Files of the update directory.
const (
	updateRequestFile = "request.json"
	updateStatusFile  = "status.json"
	// InstallerFile is the Windows installer downloaded.
	InstallerFile = "libreds-agent.msi"
	// maxInstaller bounds its size.
	maxInstaller = 512 << 20
	// staleUpdate: a status still "running" after this no longer blocks
	// a new update (the computer restarted during it).
	staleUpdate = 2 * time.Hour
)

var (
	updateIDRe      = regexp.MustCompile(`^[0-9a-f]{8,64}$`)
	updateVersionRe = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[0-9A-Za-z.]{1,20})?$`)
	sha256Re        = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// UpdateDir is the update directory of a state directory.
func UpdateDir(stateDir string) string { return filepath.Join(stateDir, "update") }

// UpdateStatusPath is the status file of a state directory.
func UpdateStatusPath(stateDir string) string {
	return filepath.Join(UpdateDir(stateDir), updateStatusFile)
}

func (a *Agent) updateSystem() (UpdateSystem, bool) {
	u, ok := a.System.(UpdateSystem)
	if !ok || !u.SelfUpdates() {
		return nil, false
	}
	return u, true
}

// updateReport is the status to report, nil when there is none or the
// console has it already.
func (a *Agent) updateReport() *agentproto.UpdateReport {
	st, err := pkgupdate.ReadStatus(UpdateStatusPath(a.StateDir))
	if err != nil || st.ID == "" || st.ID == a.state.UpdateAcked {
		return nil
	}
	return &agentproto.UpdateReport{ID: st.ID, Version: st.Version, State: st.State, Error: st.Error, Output: st.Output}
}

// ackUpdate forgets a finished report the console stored.
func (a *Agent) ackUpdate(id string) {
	if id == "" || id == a.state.UpdateAcked {
		return
	}
	st, err := pkgupdate.ReadStatus(UpdateStatusPath(a.StateDir))
	if err != nil || st.ID != id || !st.Finished() {
		return
	}
	a.state.UpdateAcked = id
	if err := a.saveState(); err != nil {
		a.Log.Warn("état non enregistré", "err", err)
	}
}

// startUpdate carries out the console's request, once per ID.
func (a *Agent) startUpdate(ctx context.Context, u *agentproto.AgentUpdate) {
	if u == nil {
		return
	}
	sys, ok := a.updateSystem()
	if !ok || !updateIDRe.MatchString(u.ID) || !updateVersionRe.MatchString(u.Version) || !updates.Newer(u.Version, a.Version) {
		return
	}
	dir := UpdateDir(a.StateDir)
	statusPath := filepath.Join(dir, updateStatusFile)
	if st, err := pkgupdate.ReadStatus(statusPath); err == nil {
		if st.ID == u.ID {
			return
		}
		if !st.Finished() && time.Since(st.StartedAt) < staleUpdate {
			return
		}
	}
	st := pkgupdate.Status{ID: u.ID, Version: u.Version, State: pkgupdate.StateRunning, StartedAt: time.Now().UTC()}
	fail := func(err error) {
		now := time.Now().UTC()
		st.State, st.Error, st.FinishedAt = pkgupdate.StateFailed, err.Error(), &now
		if werr := writeUpdateStatus(dir, st); werr != nil {
			a.Log.Error("statut de la mise à jour non enregistré", "err", werr)
		}
		a.Log.Error("mise à jour de l'agent impossible", "version", u.Version, "err", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fail(fmt.Errorf("dossier de mise à jour : %w", err))
		return
	}
	req := UpdateRequest{ID: u.ID, Version: u.Version}
	if sys.UsesInstaller() {
		if !sha256Re.MatchString(u.SHA256) || u.Size <= 0 || u.Size > maxInstaller {
			fail(errors.New("la console n'a pas donné l'empreinte de l'installateur"))
			return
		}
		req.File, req.SHA256 = filepath.Join(dir, InstallerFile), u.SHA256
		if err := a.download(ctx, req.File, u.SHA256, u.Size); err != nil {
			fail(err)
			return
		}
	}
	data, err := json.Marshal(req)
	if err != nil {
		fail(fmt.Errorf("encode update request: %w", err))
		return
	}
	if err := WriteAtomic(filepath.Join(dir, updateRequestFile), data, 0o600); err != nil {
		fail(err)
		return
	}
	if err := writeUpdateStatus(dir, st); err != nil {
		fail(err)
		return
	}
	a.Log.Info("mise à jour de l'agent lancée", "version", u.Version, "depuis", a.Version)
	if err := sys.StartUpdate(ctx, dir); err != nil {
		_ = os.Remove(filepath.Join(dir, updateRequestFile))
		fail(fmt.Errorf("lancement de la mise à jour : %w", err))
	}
}

func writeUpdateStatus(dir string, st pkgupdate.Status) error {
	return pkgupdate.WriteStatus(filepath.Join(dir, updateStatusFile), st) //nolint:wrapcheck // explicit.
}

// download fetches the Windows installer from the console (pinned TLS)
// and checks its size and SHA-256 before keeping it.
func (a *Agent) download(ctx context.Context, path, sum string, size int64) error {
	u := strings.TrimSuffix(a.state.URL, "/") + "/api/v1/agent/windows.msi"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", "libreds-agent/"+a.Version)
	client := *a.client
	client.Timeout = 30 * time.Minute
	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("téléchargement de l'installateur : %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("téléchargement de l'installateur : réponse %d de la console", res.StatusCode)
	}
	tmp := path + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("téléchargement de l'installateur : %w", err)
	}
	defer os.Remove(tmp)
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(res.Body, size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("téléchargement de l'installateur : %w", err)
	}
	if n != size {
		return fmt.Errorf("installateur de %d octets, %d attendus", n, size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		return errors.New("l'empreinte SHA-256 de l'installateur ne correspond pas à celle donnée par la console : fichier refusé")
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("téléchargement de l'installateur : %w", err)
	}
	return nil
}

// Installer installs an update: the platform's part of update-run. It
// returns the end of the installer's output.
type Installer func(ctx context.Context, req UpdateRequest) (output string, err error)

// RunUpdate is "libreds-agent update-run": it takes the request file of
// the state directory, checks the installer again, installs, and writes
// the status.
func RunUpdate(ctx context.Context, stateDir string, install Installer) (pkgupdate.Status, error) {
	dir := UpdateDir(stateDir)
	path := filepath.Join(dir, updateRequestFile)
	data, err := readSmallFile(path, 4<<10)
	if err != nil {
		return pkgupdate.Status{}, err
	}
	// Taken once: a request that fails is not tried again by itself.
	_ = os.Remove(path)
	var req UpdateRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return pkgupdate.Status{}, fmt.Errorf("read update request: %w", err)
	}
	if !updateIDRe.MatchString(req.ID) || !updateVersionRe.MatchString(req.Version) {
		return pkgupdate.Status{}, errors.New("invalid update request")
	}
	st := pkgupdate.Status{ID: req.ID, Version: req.Version, State: pkgupdate.StateRunning, StartedAt: time.Now().UTC()}
	if old, err := pkgupdate.ReadStatus(filepath.Join(dir, updateStatusFile)); err == nil && old.ID == req.ID {
		st.StartedAt = old.StartedAt
	}
	_ = writeUpdateStatus(dir, st)
	out, err := checkInstaller(req, dir)
	if err == nil {
		out, err = install(ctx, req)
	}
	now := time.Now().UTC()
	st.FinishedAt, st.State, st.Output = &now, pkgupdate.StateOK, out
	if err != nil {
		st.State, st.Error = pkgupdate.StateFailed, err.Error()
	}
	if req.File != "" {
		_ = os.Remove(req.File)
	}
	if werr := writeUpdateStatus(dir, st); werr != nil {
		return st, werr
	}
	return st, nil
}

// checkInstaller verifies the installer again before it runs: it must lie
// in the update directory and match its checksum.
func checkInstaller(req UpdateRequest, dir string) (string, error) {
	if req.File == "" {
		return "", nil
	}
	if filepath.Dir(req.File) != dir || !sha256Re.MatchString(req.SHA256) {
		return "", errors.New("demande de mise à jour invalide")
	}
	f, err := os.Open(req.File)
	if err != nil {
		return "", fmt.Errorf("installateur : %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("installateur : %w", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != req.SHA256 {
		return "", errors.New("l'installateur a changé depuis son téléchargement : refusé")
	}
	return "", nil
}

func readSmallFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read update request: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read update request: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, errors.New("update request: not a small regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, fmt.Errorf("read update request: %w", err)
	}
	return data, nil
}
