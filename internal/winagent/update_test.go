package winagent

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/dpnac/libreds/internal/agent"
)

func TestSelfUpdateWindows(t *testing.T) {
	w, _, _ := newTest(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, "LibreDS", "libreds-agent.exe")
	if err := os.MkdirAll(filepath.Dir(exe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	w.Executable = func() (string, error) { return filepath.Join(dir, "ailleurs", "libreds-agent.exe"), nil }
	if w.SelfUpdates() {
		t.Fatal("self-update outside the MSI's folder")
	}
	w.Executable = func() (string, error) { return exe, nil }
	if !w.SelfUpdates() || !w.UsesInstaller() {
		t.Fatal("self-update not announced")
	}
	// A copy of the agent runs update-run.
	var started []string
	w.StartProcess = func(exe string, args ...string) error {
		started = append([]string{exe}, args...)
		return nil
	}
	udir := filepath.Join(dir, "update")
	if err := os.MkdirAll(udir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := w.StartUpdate(context.Background(), udir); err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(udir, updaterExe)
	if strings.Join(started, " ") != copyPath+" update-run" {
		t.Fatalf("started = %v", started)
	}
	if data, err := os.ReadFile(copyPath); err != nil || string(data) != "agent" {
		t.Fatalf("copy = %q %v", data, err)
	}
}

// exitRunner runs a shell that exits with code.
func exitRunner(code int, calls *[]string) Runner {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		*calls = append(*calls, name+" "+strings.Join(args, " "))
		// The log, as Windows Installer writes it: UTF-16 with a BOM.
		log := args[len(args)-1]
		u := utf16.Encode([]rune("=== Journal ===\r\nProduit : LibreDS Agent -- Installation réussie.\r\n"))
		b := []byte{0xFF, 0xFE}
		for _, c := range u {
			b = binary.LittleEndian.AppendUint16(b, c)
		}
		if err := os.WriteFile(log, b, 0o600); err != nil {
			return nil, err
		}
		if code == 0 {
			return nil, nil
		}
		return nil, fmt.Errorf("msiexec: %w", exitError(code))
	}
}

// exitError is an exit code, as *exec.ExitError gives it.
type exitError int

func (e exitError) Error() string { return "exit status " + strconv.Itoa(int(e)) }
func (e exitError) ExitCode() int { return int(e) }

func TestInstallUpdateWindows(t *testing.T) {
	w, _, _ := newTest(t)
	dir := t.TempDir()
	req := agent.UpdateRequest{ID: "00000000000000aa", Version: "0.23.0", File: filepath.Join(dir, "libreds-agent.msi")}
	for _, tt := range []struct {
		code int
		ok   bool
		note string
	}{
		{0, true, ""},
		{3010, true, "redémarrage"}, //nolint:misspell // French.
		{1603, false, "code 1603"},
	} {
		var calls []string
		w.Run = exitRunner(tt.code, &calls)
		out, err := w.InstallUpdate(context.Background(), req)
		if (err == nil) != tt.ok {
			t.Fatalf("code %d: %v", tt.code, err)
		}
		if tt.note != "" && !strings.Contains(out+errString(err), tt.note) {
			t.Fatalf("code %d: %q %v", tt.code, out, err)
		}
		if !strings.Contains(out, "Installation réussie.") || strings.Contains(out, "\r") {
			t.Fatalf("log = %q", out)
		}
		if len(calls) != 1 || !strings.Contains(calls[0], " /i "+req.File+" /qn /norestart /l*v ") {
			t.Fatalf("msiexec = %v", calls)
		}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
