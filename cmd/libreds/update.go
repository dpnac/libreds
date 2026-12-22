package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/dpnac/libreds/internal/pkgupdate"
)

// runUpdate is libreds-update.service: it takes the request the console
// left and upgrades the LibreDS packages of this host. Only root runs it;
// the console, which runs as libreds, can only ask.
func runUpdate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("update-run", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "/var/lib/libreds", "the console's data directory (where it leaves the request)")
	status := fs.String("status", pkgupdate.ConsoleStatusPath, "status file, read by the console")
	if err := fs.Parse(args); err != nil {
		return err //nolint:wrapcheck // flag already printed it.
	}
	if os.Geteuid() != 0 {
		return errors.New("must run as root (libreds-update.service)")
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	req, err := pkgupdate.TakeRequest(filepath.Join(*dataDir, pkgupdate.RequestFile))
	if errors.Is(err, pkgupdate.ErrNoRequest) {
		return nil
	}
	u := &pkgupdate.Updater{Run: pkgupdate.ExecRunner, StatusPath: *status, Log: log}
	if err != nil {
		log.Error("update request refused", "err", err)
		if pkgupdate.ValidID(req.ID) {
			u.Fail(req, "demande de mise à jour refusée : "+err.Error())
		}
		return nil
	}
	u.Install(ctx, req)
	return nil
}
