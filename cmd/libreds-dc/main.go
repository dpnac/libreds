// Command libreds-dc is the LibreDS companion of a Samba AD domain
// controller. It enrolls with the console once, then pulls and runs the
// jobs the console queues (create the domain, join it, SYSVOL) and reports
// the controller's health. Only outbound HTTPS to the console is needed.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/dpnac/libreds/internal/dcagent"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/pkgupdate"
)

// version is set at build time (-X main.version=...).
var version = "dev"

const usage = `usage: libreds-dc <command>

  enroll --url URL --token TOKEN [--ca-file FILE | --ca-sha256 HEX]
            enroll this controller (token from the console, valid 24 h)
  run       pull and run jobs, report health (systemd: libreds-dc.service)
  health    print this controller's health as JSON
  radius-helper ...
            run by FreeRADIUS: asks the companion to check a password or
            authorize a user (RADIUS / 802.1X)
  sysvol-connect HOST
            run by rsync on a replica: SYSVOL through TLS to the primary
  update-run --id N --version V
            upgrade the LibreDS packages of this host (started by the
            companion in a unit of its own, asked from the console)
  version   print the version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if os.Args[1] == "radius-helper" {
		// FreeRADIUS (user freerad) runs it for every request: no logs,
		// no state, the answer on standard output.
		os.Exit(dcagent.RADIUSHelper(os.Args[2:], os.Getenv, os.Stdout))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if os.Args[1] == "sysvol-connect" {
		// Standard input and output are rsync's connection: no logs there.
		code := dcagent.SysvolConnectMain(ctx, os.Args[2:], os.Stdin, os.Stdout, os.Stderr)
		stop()
		os.Exit(code)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	a := dcagent.New(dcagent.DefaultPaths(), version, log)

	var err error
	switch os.Args[1] {
	case "version", "-version", "--version":
		fmt.Println(version)
		return
	case "enroll":
		err = enroll(ctx, a, os.Args[2:])
	case "run":
		if err = requireRoot(); err == nil {
			err = a.LoadState()
			if errors.Is(err, dcagent.ErrNotEnrolled) {
				// The console on this machine declared it as a controller.
				if err = a.EnrollLocal(ctx, localEnrollmentPath()); err == nil {
					err = a.LoadState()
				}
			}
			if err == nil {
				err = a.Run(ctx)
			}
		}
	case "update-run":
		if err = requireRoot(); err == nil {
			err = updateRun(ctx, log, os.Args[2:])
		}
	case "health":
		if err = requireRoot(); err == nil {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			err = enc.Encode(a.Health(ctx))
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "libreds-dc:", err)
		os.Exit(1)
	}
}

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("must run as root (sudo)")
	}
	return nil
}

// localEnrollmentPath is the file the console on this machine leaves for
// the companion (LIBREDS_DATA_DIR overrides /var/lib/libreds).
func localEnrollmentPath() string {
	dir := os.Getenv("LIBREDS_DATA_DIR")
	if dir == "" {
		dir = "/var/lib/libreds"
	}
	return filepath.Join(dir, dcproto.LocalEnrollmentFile)
}

func enroll(ctx context.Context, a *dcagent.Agent, args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	url := fs.String("url", "", "console URL, e.g. https://libreds.entreprise.lan")
	token := fs.String("token", "", "enrollment token shown in the console")
	ca := fs.String("ca-file", "", "PEM CA certificate of the console, if not publicly trusted")
	caSum := fs.String("ca-sha256", "", "SHA-256 of the console's internal CA, shown in the console (automatic TLS)")
	if err := fs.Parse(args); err != nil {
		return err //nolint:wrapcheck // flag already printed it.
	}
	if *url == "" || *token == "" {
		return errors.New("--url and --token are required")
	}
	if err := requireRoot(); err != nil {
		return err
	}
	resp, err := a.Enroll(ctx, *url, *token, *ca, *caSum)
	if err != nil {
		return err //nolint:wrapcheck // messages are user-facing already.
	}
	role := "contrôleur principal"
	if resp.Role == "replica" {
		role = "réplica"
	}
	fmt.Printf("Contrôleur enrôlé (%s). Démarrez le service :\n  sudo systemctl enable --now libreds-dc\n"+
		"puis lancez l'installation depuis la console.\n", role)
	return nil
}

func updateRun(ctx context.Context, log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("update-run", flag.ContinueOnError)
	id := fs.String("id", "", "number of the update in the console")
	ver := fs.String("version", "", "Debian version to install")
	status := fs.String("status", pkgupdate.CompanionStatusPath, "status file")
	if err := fs.Parse(args); err != nil {
		return err //nolint:wrapcheck // flag already printed it.
	}
	u := &pkgupdate.Updater{Run: pkgupdate.ExecRunner, StatusPath: *status, Log: log}
	if st := u.Install(ctx, pkgupdate.Request{ID: *id, Version: *ver}); st.State != pkgupdate.StateOK {
		return errors.New(st.Error)
	}
	return nil
}
