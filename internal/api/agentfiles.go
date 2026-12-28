package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// defaultAgentDir holds the agent installers and libreds-cli for Windows
// in the libreds package.
const defaultAgentDir = "/usr/share/libreds/agent"

// agentFile is an installer the console serves, with its SHA-256 (put in
// the install command, so the download needs no trusted certificate).
type agentFile struct {
	path string

	mu      sync.Mutex
	modTime time.Time
	size    int64
	hash    string
}

func newAgentFile(dir, name string) *agentFile {
	if dir == "" {
		dir = defaultAgentDir
	}
	return &agentFile{path: filepath.Join(dir, name)}
}

// sum returns the file's SHA-256, computed again when the file changes
// (a package upgrade).
func (f *agentFile) sum() (string, os.FileInfo, error) {
	st, err := os.Stat(f.path)
	if err != nil {
		return "", nil, err //nolint:wrapcheck // os.ErrNotExist is checked.
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hash != "" && st.ModTime().Equal(f.modTime) && st.Size() == f.size {
		return f.hash, st, nil
	}
	in, err := os.Open(f.path)
	if err != nil {
		return "", nil, fmt.Errorf("open %s: %w", f.path, err)
	}
	defer in.Close()
	h := sha256.New()
	if _, err := io.Copy(h, in); err != nil {
		return "", nil, fmt.Errorf("read %s: %w", f.path, err)
	}
	f.hash, f.modTime, f.size = hex.EncodeToString(h.Sum(nil)), st.ModTime(), st.Size()
	return f.hash, st, nil
}

// info returns the file's SHA-256 and size (devices.InstallerInfo).
func (f *agentFile) info() (string, int64, error) {
	sum, st, err := f.sum()
	if err != nil {
		return "", 0, err
	}
	return sum, st.Size(), nil
}

// agentWindowsMSI serves the Windows agent installer.
func (s *Server) agentWindowsMSI(w http.ResponseWriter, r *http.Request) error {
	return serveAgentFile(w, r, s.agentMSI, "application/x-msi", "libreds-agent.msi")
}

// accountSSHCLIWindows serves libreds-cli for Windows to the users (Mon
// espace): the same version as the console, without GitHub.
func (s *Server) accountSSHCLIWindows(w http.ResponseWriter, r *http.Request) error {
	return serveAgentFile(w, r, s.cliWindows, "application/vnd.microsoft.portable-executable", "libreds-cli.exe")
}

func serveAgentFile(w http.ResponseWriter, r *http.Request, f *agentFile, contentType, name string) error {
	sum, st, err := f.sum()
	if errors.Is(err, os.ErrNotExist) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	in, err := os.Open(f.path)
	if err != nil {
		return fmt.Errorf("open %s: %w", name, err)
	}
	defer in.Close()
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Checksum-Sha256", sum)
	http.ServeContent(w, r, name, st.ModTime(), in)
	return nil
}
