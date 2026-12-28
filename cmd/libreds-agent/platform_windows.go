//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/winagent"
)

const serviceName = "libreds-agent"

func consoleLog() *slog.Logger { return slog.New(slog.NewTextHandler(os.Stderr, nil)) }

func newAgent(log *slog.Logger) *agent.Agent {
	return &agent.Agent{StateDir: winagent.StateDir(), Version: version, Log: log, System: winagent.New(log)}
}

func checkAdmin(cmd string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return fmt.Errorf("libreds-agent %s doit être lancé en administrateur (PowerShell « Exécuter en tant qu'administrateur »)", cmd)
	}
	return nil
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}

// afterJoin makes sure the service exists (the MSI installs it) and
// restarts it, so that it picks the new state at once.
func afterJoin(context.Context) {
	if err := restartService(); err != nil {
		fmt.Fprintln(os.Stderr, "Service libreds-agent non démarré :", err)
	}
	fmt.Println("Redémarrez l'ordinateur pour terminer la jonction (Restart-Computer) ; les règles s'appliquent ensuite.")
}

func restartService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager: %w", err)
	}
	defer m.Disconnect() //nolint:errcheck // best effort.
	s, err := m.OpenService(serviceName)
	if err != nil {
		exe, perr := os.Executable()
		if perr != nil {
			return fmt.Errorf("executable: %w", perr)
		}
		s, err = m.CreateService(serviceName, exe, mgr.Config{
			DisplayName: "LibreDS Agent", Description: "Applique les règles LibreDS (administrateurs, ouverture de session).",
			StartType: mgr.StartAutomatic,
		}, "run")
		if err != nil {
			return fmt.Errorf("create service: %w", err)
		}
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err == nil {
			for i := 0; i < 30; i++ {
				if st, err := s.Query(); err != nil || st.State == svc.Stopped {
					break
				}
				time.Sleep(time.Second)
			}
		}
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("start service: %w", err)
	}
	return nil
}

// runService runs under the service manager (logs in the state
// directory), or in the console when started by hand.
func runService() error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("service detection: %w", err)
	}
	if !isService {
		ctx, stop := signalContext()
		defer stop()
		runLoop(ctx, newAgent(consoleLog()))
		return nil
	}
	// The folder is created protected, or secured, before anything is
	// written there; one another user made first is moved aside.
	dir := winagent.StateDir()
	moved, err := winagent.PrepareStateDir(dir)
	if err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	w := &logFile{path: filepath.Join(dir, "agent.log"), max: 5 << 20}
	defer w.Close()
	log := slog.New(slog.NewTextHandler(w, nil))
	for _, m := range moved {
		log.Warn("dossier non créé par un administrateur mis à l'écart : à examiner, puis supprimer", "dossier", m)
	}
	if err := svc.Run(serviceName, &handler{a: newAgent(log)}); err != nil {
		return fmt.Errorf("service: %w", err)
	}
	return nil
}

type handler struct{ a *agent.Agent }

// Execute implements svc.Handler.
func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runLoop(ctx, h.a)
		close(done)
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			status <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending}
			cancel()
			select {
			case <-done:
			case <-time.After(20 * time.Second):
			}
			return false, 0
		}
	}
	cancel()
	return false, 0
}

// logFile appends to a file and keeps one previous file when it grows
// past max bytes.
type logFile struct {
	path string
	max  int64
	mu   sync.Mutex
	f    *os.File
	size int64
}

func (l *logFile) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil || l.size+int64(len(p)) > l.max {
		if l.f != nil {
			_ = l.f.Close()
			_ = os.Rename(l.path, l.path+".1")
		}
		f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return 0, fmt.Errorf("open log: %w", err)
		}
		st, _ := f.Stat()
		l.f, l.size = f, 0
		if st != nil {
			l.size = st.Size()
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return n, err //nolint:wrapcheck // io.Writer.
}

func (l *logFile) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	return l.f.Close() //nolint:wrapcheck // io.Closer.
}

var _ io.WriteCloser = (*logFile)(nil)

// sshPrincipals: Windows servers do not use the SSH authority.
func sshPrincipals(string) error { return errors.New("ssh-principals : Linux uniquement") }

// updateRun installs the MSI the agent downloaded, from a copy of the
// agent in the update folder, then makes sure the service runs again
// (the installer restarts it; after a failure it rolls back).
func updateRun() error {
	dir := agent.UpdateDir(winagent.StateDir())
	w := &logFile{path: filepath.Join(dir, "update.log"), max: 1 << 20}
	defer w.Close()
	log := slog.New(slog.NewTextHandler(w, nil))
	sys := winagent.New(log)
	st, err := agent.RunUpdate(context.Background(), winagent.StateDir(), sys.InstallUpdate)
	if err != nil {
		log.Error("mise à jour impossible", "err", err)
	} else {
		log.Info("mise à jour terminée", "version", st.Version, "état", st.State, "erreur", st.Error)
	}
	if serr := ensureService(); serr != nil {
		log.Error("service libreds-agent non redémarré", "err", serr)
	}
	return reportUpdate(st, err)
}

// ensureService starts the agent's service if it is stopped.
func ensureService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager: %w", err)
	}
	defer m.Disconnect() //nolint:errcheck // best effort.
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("open service: %w", err)
	}
	defer s.Close()
	for i := 0; i < 30; i++ {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("query service: %w", err)
		}
		switch st.State {
		case svc.Running:
			return nil
		case svc.Stopped:
			if err := s.Start(); err != nil {
				return fmt.Errorf("start service: %w", err)
			}
			return nil
		}
		time.Sleep(time.Second)
	}
	return nil
}
