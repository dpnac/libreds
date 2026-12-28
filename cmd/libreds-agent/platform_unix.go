//go:build !windows

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/linuxagent"
)

func consoleLog() *slog.Logger { return slog.New(slog.NewTextHandler(os.Stderr, nil)) }

func newAgent(log *slog.Logger) *agent.Agent {
	return &agent.Agent{StateDir: linuxagent.StateDir, Version: version, Log: log, System: linuxagent.New(log)}
}

func checkAdmin(cmd string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("libreds-agent %s doit être lancé en root (sudo)", cmd)
	}
	return nil
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func afterJoin(ctx context.Context) {
	if _, err := linuxagent.ExecRunner(ctx, "systemctl", "enable", "--now", "libreds-agent"); err != nil {
		fmt.Fprintln(os.Stderr, "Service libreds-agent non démarré :", err)
	}
}

// runService runs under systemd (journald keeps stderr).
func runService() error {
	ctx, stop := signalContext()
	defer stop()
	runLoop(ctx, newAgent(consoleLog()))
	return nil
}

// sshPrincipals answers sshd's AuthorizedPrincipalsCommand.
func sshPrincipals(user string) error { return linuxagent.SSHPrincipals(os.Stdout, user) } //nolint:wrapcheck // explicit.

// updateRun installs the update asked by the console with APT, in the
// transient unit the agent started.
func updateRun() error {
	l := linuxagent.New(consoleLog())
	return reportUpdate(agent.RunUpdate(context.Background(), linuxagent.StateDir, l.InstallUpdate))
}
