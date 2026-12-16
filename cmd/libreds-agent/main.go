// Command libreds-agent joins a Linux server to the LibreDS domain with a
// token from the console, then keeps applying the rules defined there:
// who may log in, who may use sudo (with or without a password), how
// accounts are named.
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
	"syscall"

	"github.com/dpnac/libreds/internal/linuxagent"
)

// version is set at build time (-X main.version=...).
var version = "dev"

const usage = `usage:
  libreds-agent join --url URL --token JETON [--ca-sha256 EMPREINTE | --ca-file FICHIER] [--no-dns] [--no-ntp]
  libreds-agent run        synchronise avec la console (service libreds-agent)
  libreds-agent status     état de l'inscription
  libreds-agent version
`

func main() {
	cmd := "run"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a := linuxagent.New(version, log)
	var err error
	switch cmd {
	case "version", "-version", "--version":
		fmt.Println(version)
	case "join":
		err = join(ctx, a, os.Args[2:])
	case "run":
		if os.Geteuid() != 0 {
			err = errors.New("libreds-agent run doit être lancé en root")
			break
		}
		log.Info("libreds-agent started", "version", version)
		a.RunLoop(ctx)
		log.Info("libreds-agent stopped")
	case "status":
		err = status(a)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "libreds-agent:", err)
		os.Exit(1)
	}
}

func join(ctx context.Context, a *linuxagent.Agent, args []string) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	var o linuxagent.JoinOptions
	fs.StringVar(&o.URL, "url", "", "adresse de la console LibreDS (https://…)")
	fs.StringVar(&o.Token, "token", "", "jeton d'enrôlement créé dans la console (Appareils)")
	fs.StringVar(&o.CASHA256, "ca-sha256", "", "empreinte SHA-256 de la CA interne de la console")
	fs.StringVar(&o.CAFile, "ca-file", "", "certificat de la CA de la console (PEM)")
	fs.BoolVar(&o.NoDNS, "no-dns", false, "ne pas configurer la résolution DNS vers les contrôleurs")
	fs.BoolVar(&o.NoNTP, "no-ntp", false, "ne pas synchroniser l'horloge sur les contrôleurs")
	if err := fs.Parse(args); err != nil {
		return err //nolint:wrapcheck // flag errors are explicit.
	}
	if os.Geteuid() != 0 {
		return errors.New("libreds-agent join doit être lancé en root (sudo)")
	}
	if o.Token == "" {
		o.Token = os.Getenv("LIBREDS_AGENT_TOKEN")
	}
	if err := a.Join(ctx, o); err != nil {
		return err //nolint:wrapcheck // messages are for the operator.
	}
	st := a.State()
	fmt.Printf("Serveur joint au domaine %s (ordinateur %s).\n", st.Policy.Domain.Name, st.Computer)
	if _, err := a.Run(ctx, "systemctl", "enable", "--now", "libreds-agent"); err != nil {
		fmt.Fprintln(os.Stderr, "Service libreds-agent non démarré :", err)
	}
	return nil
}

func status(a *linuxagent.Agent) error {
	if err := a.LoadState(); err != nil {
		return err //nolint:wrapcheck // explicit.
	}
	out, err := json.MarshalIndent(a.State(), "", "  ") //nolint:gosec // G117: State() clears the secrets.
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	fmt.Println(string(out))
	return nil
}
