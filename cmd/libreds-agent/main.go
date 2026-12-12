// Command libreds-agent runs on managed Linux workstations: enrollment,
// inventory, compliance and policies. Phase 1 ships the binary and its
// service only; enrollment arrives with the devices phase.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

// version is set at build time (-X main.version=...).
var version = "dev"

func main() {
	cmd := "run"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "version", "-version", "--version":
		fmt.Println(version)
	case "run":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		log := slog.New(slog.NewTextHandler(os.Stderr, nil))
		log.Info("libreds-agent started; device enrollment is not available in this version", "version", version)
		<-ctx.Done()
		log.Info("libreds-agent stopped")
	default:
		fmt.Fprintf(os.Stderr, "usage: libreds-agent [run|version]\n")
		os.Exit(2)
	}
}
