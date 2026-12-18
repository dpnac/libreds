//go:build unix

package secretbox

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// checkOwner refuses a key that belongs to another user: whoever owns it
// can change its mode or replace it.
func checkOwner(path string, st fs.FileInfo) error {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if uid := os.Geteuid(); int(sys.Uid) != uid {
		return fmt.Errorf("master key %s belongs to user %d, not to the service's user %d: run \"chown libreds: %s\"", path, sys.Uid, uid, path)
	}
	return nil
}
