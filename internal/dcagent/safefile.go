package dcagent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// FreeRADIUS' directories belong to its user (freerad on Debian). The
// companion runs as root there, so it never follows a link it finds: a
// planted link would turn its chown and chmod into ones on any file.

// writeNoFollow replaces path with data through a fresh temporary file in
// the same directory: owner (root, gid when ≥ 0) and mode are set on the
// open file before it takes path's place, which a link there cannot
// redirect.
func writeNoFollow(path string, data []byte, mode os.FileMode, gid int) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := setOwnerMode(f, mode, gid); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

// ownNoFollow sets owner and mode on path itself, refusing a link.
func ownNoFollow(path string, mode os.FileMode, gid int) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // paths from Paths.
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("%s est un lien symbolique : refusé", path)
		}
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	return setOwnerMode(f, mode, gid)
}

func setOwnerMode(f *os.File, mode os.FileMode, gid int) error {
	if gid >= 0 {
		if err := f.Chown(0, gid); err != nil {
			return fmt.Errorf("chown %s: %w", f.Name(), err)
		}
	}
	if err := f.Chmod(mode); err != nil {
		return fmt.Errorf("chmod %s: %w", f.Name(), err)
	}
	return nil
}

// readNoFollow reads path itself; fs.ErrNotExist when it is missing.
func readNoFollow(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // paths from Paths.
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s est un lien symbolique : refusé", path)
		}
		return nil, err //nolint:wrapcheck // fs.ErrNotExist is tested by callers.
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s n'est pas un fichier ordinaire", path)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}
