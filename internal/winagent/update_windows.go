//go:build windows

package winagent

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// startDetached starts a process that outlives the agent's service: no
// console, its own process group, out of the service's job if there is
// one (asked first, then without if the job forbids it).
func startDetached(exe string, args ...string) error {
	flags := uint32(windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP)
	try := func(f uint32) error {
		// Never cancelled: the process must outlive the service.
		cmd := exec.CommandContext(context.Background(), exe, args...) //nolint:gosec // G204: the agent's own copy.
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: f, HideWindow: true}
		if err := cmd.Start(); err != nil {
			return err //nolint:wrapcheck // wrapped below.
		}
		return cmd.Process.Release() //nolint:wrapcheck // wrapped below.
	}
	err := try(flags | windows.CREATE_BREAKAWAY_FROM_JOB)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		err = try(flags)
	}
	if err != nil {
		return fmt.Errorf("start %s: %w", exe, err)
	}
	return nil
}
