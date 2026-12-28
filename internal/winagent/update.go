package winagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/dpnac/libreds/internal/agent"
)

// updaterExe is the copy of libreds-agent.exe that runs update-run: the
// installer replaces the installed file, which must not be in use.
const updaterExe = "libreds-agent-update.exe"

// SelfUpdates implements agent.UpdateSystem: the agent runs from the
// folder its MSI installs (Program Files\LibreDS).
func (w *Windows) SelfUpdates() bool {
	exe, err := w.executable()
	if err != nil {
		return false
	}
	return strings.EqualFold(filepath.Base(filepath.Dir(exe)), "LibreDS")
}

func (w *Windows) executable() (string, error) {
	if w.Executable != nil {
		return w.Executable()
	}
	return os.Executable() //nolint:wrapcheck // explicit.
}

// UsesInstaller implements agent.UpdateSystem: the MSI the console serves.
func (w *Windows) UsesInstaller() bool { return true }

// StartUpdate implements agent.UpdateSystem: a copy of the agent, in the
// protected update folder, runs update-run in a process of its own that
// outlives the service (the installer stops it).
func (w *Windows) StartUpdate(_ context.Context, dir string) error {
	exe, err := w.executable()
	if err != nil {
		return fmt.Errorf("chemin de libreds-agent : %w", err)
	}
	dst := filepath.Join(dir, updaterExe)
	if err := copyFile(exe, dst); err != nil {
		return err
	}
	start := w.StartProcess
	if start == nil {
		start = startDetached
	}
	return start(dst, "update-run")
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("copie de l'agent : %w", err)
	}
	defer in.Close()
	tmp := dst + ".part"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700) //nolint:gosec // An executable, in the agent's own directory.
	if err != nil {
		return fmt.Errorf("copie de l'agent : %w", err)
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("copie de l'agent : %w", err)
	}
	return nil
}

// Exit codes of msiexec that mean success.
const (
	msiSuccess        = 0
	msiRebootRequired = 3010
	msiRebootStarted  = 1641
)

// InstallUpdate is the Windows part of update-run: msiexec installs the
// MSI silently (major upgrade: the service stops, its file is replaced,
// the service starts again; Windows Installer rolls back on failure).
func (w *Windows) InstallUpdate(ctx context.Context, req agent.UpdateRequest) (string, error) {
	logPath := filepath.Join(filepath.Dir(req.File), "install.log")
	_ = os.Remove(logPath)
	msiexec := "msiexec.exe"
	if root := os.Getenv("SystemRoot"); root != "" {
		msiexec = filepath.Join(root, "System32", "msiexec.exe")
	}
	run := w.Run
	if run == nil {
		run = ExecRunner
	}
	_, err := run(ctx, msiexec, "/i", req.File, "/qn", "/norestart", "/l*v", logPath)
	out := msiLogTail(logPath, 8<<10)
	code := 0
	if err != nil {
		// *exec.ExitError.
		var ee interface{ ExitCode() int }
		if !errors.As(err, &ee) {
			return out, fmt.Errorf("msiexec : %w", err)
		}
		code = ee.ExitCode()
	}
	switch code {
	case msiSuccess:
		return out, nil
	case msiRebootRequired, msiRebootStarted:
		return "redémarrage de l'ordinateur demandé par Windows Installer (code " + strconv.Itoa(code) + ")\n" + out, nil //nolint:misspell // French.
	}
	return out, fmt.Errorf("msiexec a échoué (code %d) : l'ancienne version reste installée", code)
}

// msiLogTail returns the end of the installer's log, which Windows
// Installer writes in UTF-16 or in the system code page.
func msiLogTail(path string, n int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	text := decodeLog(data)
	if len(text) > n {
		text = text[len(text)-n:]
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			text = text[i+1:]
		}
		text = "…\n" + text
	}
	return strings.ToValidUTF8(strings.ReplaceAll(text, "\r\n", "\n"), "?")
}

func decodeLog(data []byte) string {
	if bytes.HasPrefix(data, []byte{0xFF, 0xFE}) {
		data = data[2:]
		u := make([]uint16, len(data)/2)
		for i := range u {
			u[i] = uint16(data[2*i]) | uint16(data[2*i+1])<<8
		}
		return string(utf16.Decode(u))
	}
	return string(data)
}
