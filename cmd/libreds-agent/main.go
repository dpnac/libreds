// Command libreds-agent joins a Linux server or a Windows computer to the
// LibreDS domain with a token from the console, then keeps applying the
// rules defined there: who may log in, who is administrator (sudo on
// Linux, the Administrators group on Windows), how accounts are named.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/pkgupdate"
)

// version is set at build time (-X main.version=...).
var version = "dev"

const usage = `usage:
  libreds-agent join --url URL --token JETON [--ca-sha256 EMPREINTE | --ca-file FICHIER] [--dns ADRESSE] [--no-dns] [--no-ntp]
  libreds-agent run        synchronise avec la console (service libreds-agent)
  libreds-agent status     état de l'inscription
  libreds-agent update-run  installe la mise à jour demandée par la console (lancé par l'agent)
  libreds-agent ssh-principals COMPTE   principaux SSH acceptés pour un compte (lancé par sshd)
  libreds-agent version
`

func main() {
	cmd := "run"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "version", "-version", "--version":
		fmt.Println(version)
	case "join":
		err = join(os.Args[2:])
	case "run":
		err = run()
	case "status":
		err = status()
	case "update-run":
		if err = checkAdmin("update-run"); err == nil {
			err = updateRun()
		}
	case "ssh-principals":
		if len(os.Args) != 3 {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		err = sshPrincipals(os.Args[2])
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

func join(args []string) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	var o agent.JoinOptions
	fs.StringVar(&o.URL, "url", "", "adresse de la console LibreDS (https://…)")
	fs.StringVar(&o.Token, "token", "", "jeton d'enrôlement créé dans la console (Appareils)")
	fs.StringVar(&o.CASHA256, "ca-sha256", "", "empreinte SHA-256 de la CA interne de la console")
	fs.StringVar(&o.CAFile, "ca-file", "", "certificat de la CA de la console (PEM)")
	fs.BoolVar(&o.NoDNS, "no-dns", false, "ne pas confier la résolution du domaine à ses contrôleurs")
	fs.BoolVar(&o.NoNTP, "no-ntp", false, "ne pas synchroniser l'horloge sur les contrôleurs")
	fs.StringVar(&o.DNS, "dns", "", "adresse d'un contrôleur pour résoudre le nom de la console, si le DNS du système ne le connaît pas")
	if err := fs.Parse(args); err != nil {
		return err //nolint:wrapcheck // flag errors are explicit.
	}
	if err := checkAdmin("join"); err != nil {
		return err
	}
	if o.Token == "" {
		o.Token = os.Getenv("LIBREDS_AGENT_TOKEN")
	}
	ctx, stop := signalContext()
	defer stop()
	a := newAgent(consoleLog())
	if err := a.Join(ctx, o); err != nil {
		return err //nolint:wrapcheck // messages are for the operator.
	}
	st := a.State()
	fmt.Printf("Ordinateur joint au domaine %s (compte %s).\n", st.Policy.Domain.Name, st.Computer)
	afterJoin(ctx)
	return nil
}

func run() error {
	if err := checkAdmin("run"); err != nil {
		return err
	}
	return runService()
}

func status() error {
	a := newAgent(consoleLog())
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

// reportUpdate prints how update-run ended.
func reportUpdate(st pkgupdate.Status, err error) error {
	if err != nil {
		return err //nolint:wrapcheck // explicit.
	}
	if st.State != pkgupdate.StateOK {
		return fmt.Errorf("mise à jour %s : %s", st.Version, st.Error)
	}
	fmt.Printf("Agent mis à jour en version %s.\n", st.Version)
	return nil
}

// runLoop syncs until ctx ends.
func runLoop(ctx context.Context, a *agent.Agent) {
	a.Log.Info("libreds-agent started", "version", version)
	a.RunLoop(ctx)
	a.Log.Info("libreds-agent stopped")
}
