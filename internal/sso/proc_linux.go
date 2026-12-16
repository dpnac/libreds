package sso

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// childAttr makes the kernel stop Hydra if libreds dies.
func childAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}

func terminate(p *os.Process) error {
	return p.Signal(syscall.SIGTERM) //nolint:wrapcheck // used as exec.Cmd.Cancel.
}

// killedBySeccomp tells whether a child was killed by a system call filter
// (SIGSYS: systemd's SystemCallFilter kills by default).
func killedBySeccomp(err error) bool {
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return false
	}
	ws, ok := ee.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled() && ws.Signal() == syscall.SIGSYS
}
