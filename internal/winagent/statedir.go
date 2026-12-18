package winagent

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"
)

// Security descriptors of the agent's folders (SDDL). ProgramData lets
// every user create a folder, and the creator owns it: the agent's folders
// are created with their final descriptor, owned by the Administrators.
const (
	// LibreDS: SYSTEM and Administrators, users may list.
	sddlParent = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
	// LibreDS\agent: SYSTEM and Administrators only (device secret,
	// pending LAPS password).
	sddlState = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
)

// dirOps are the file system calls PrepareStateDir needs (Windows; a fake
// in tests).
type dirOps interface {
	// inspect tells whether path exists, and whether it is a real folder
	// owned by SYSTEM, the Administrators or TrustedInstaller (not a
	// file, a link or a junction).
	inspect(path string) (exists, trusted bool, err error)
	// quarantine renames path aside.
	quarantine(path, to string) error
	// create makes a folder with a security descriptor; it fails if the
	// name exists (another process was quicker).
	create(path, sddl string) error
	// secure sets the owner and the protected access list of an existing
	// folder, inherited by what it holds.
	secure(path, sddl string) error
}

// errExists is returned by dirOps.create when the name exists.
var errExists = errors.New("exists")

// prepareStateDir creates or secures the folders of dir (its parent, then
// itself). A folder that exists but was not made by an administrator (a
// user could have created it before the agent was installed, to read its
// secrets or plant a state) is renamed aside, then made again. It returns
// the names folders were moved to.
func prepareStateDir(ops dirOps, dir string, now time.Time) ([]string, error) {
	var moved []string
	for _, step := range []struct{ path, sddl string }{{filepath.Dir(dir), sddlParent}, {dir, sddlState}} {
		done := false
		for range 3 {
			exists, trusted, err := ops.inspect(step.path)
			if err != nil {
				return moved, err
			}
			if exists && !trusted {
				to := fmt.Sprintf("%s.untrusted-%s", step.path, now.UTC().Format("20060102-150405"))
				if err := ops.quarantine(step.path, to); err != nil {
					return moved, fmt.Errorf("move aside %s, not created by an administrator: %w", step.path, err)
				}
				moved = append(moved, to)
				exists = false
			}
			if exists {
				if err := ops.secure(step.path, step.sddl); err != nil {
					return moved, err
				}
				done = true
				break
			}
			err = ops.create(step.path, step.sddl)
			if errors.Is(err, errExists) {
				continue // created meanwhile: look again
			}
			if err != nil {
				return moved, err
			}
			done = true
			break
		}
		if !done {
			return moved, fmt.Errorf("%s keeps being created by another process", step.path)
		}
	}
	return moved, nil
}

// PrepareStateDir creates or secures the agent's folder (see
// prepareStateDir) and returns the names untrusted folders were moved to.
func PrepareStateDir(dir string) ([]string, error) {
	return prepareStateDir(osDirOps{}, dir, time.Now())
}
