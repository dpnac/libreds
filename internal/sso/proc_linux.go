package sso

import (
	"os"
	"syscall"
)

// childAttr makes the kernel stop Hydra if libreds dies.
func childAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}

func terminate(p *os.Process) error {
	return p.Signal(syscall.SIGTERM) //nolint:wrapcheck // used as exec.Cmd.Cancel.
}
