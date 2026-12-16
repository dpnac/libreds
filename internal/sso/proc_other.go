//go:build !linux

package sso

import (
	"os"
	"syscall"
)

func childAttr() *syscall.SysProcAttr { return nil }

func terminate(p *os.Process) error { return p.Kill() }

func killedBySeccomp(error) bool { return false }
