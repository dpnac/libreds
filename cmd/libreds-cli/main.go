// Command libreds-cli is the LibreDS command for users: libreds-cli ssh
// login gets a short SSH certificate approved in Mon espace; libreds-cli
// smartcard enroll prepares a PIV card or a token for Windows and Linux
// logon, or writes a certificate file (.p12) for secondary uses;
// libreds-cli smartcard unblock sets a new PIN on a blocked PIV card.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh/agent"

	"github.com/dpnac/libreds/internal/sshcli"
)

var version = "dev"

const usage = `usage:
  libreds-cli ssh login [--url URL] [--ca-file FICHIER] [--files] [--key FICHIER] [--if-needed] [--no-browser]
      demande un certificat SSH (validé dans Mon espace, ouvert dans le navigateur) et l'ajoute
      à ssh-agent, ou l'écrit à côté d'une nouvelle clé (--files, ou sans ssh-agent) ;
      --if-needed : rien à faire s'il en reste un valable plus d'une heure
  libreds-cli ssh autostart [--remove]
      lance « ssh login --if-needed » à chaque ouverture de session
  libreds-cli ssh known-hosts [--url URL] [--ca-file FICHIER] [--file FICHIER]
      fait confiance aux certificats d'hôte des serveurs du domaine (~/.ssh/known_hosts)
  libreds-cli smartcard enroll [--url URL] [--ca-file FICHIER] [--code CODE] [--reader LECTEUR]
                              [--token] [--module BIBLIOTHÈQUE]
      enrôle (ou renouvelle) une carte à puce, une clé PIV ou un token avec un code d'enrôlement
      donné dans Mon espace ou par un administrateur : clé générée sur la carte, code PIN saisi
      ici. Une carte sans application PIV passe par son pilote (Windows) ou PKCS#11 (--module)
  libreds-cli smartcard enroll --file FICHIER.p12 [--legacy] [--force] [--url URL] [--ca-file FICHIER] [--code CODE]
      écrit un fichier de certificat .p12 protégé par mot de passe (clé USB de stockage), si la
      console l'autorise : clé générée ici ; connexion SSO, Wi-Fi / VPN, S/MIME, pas d'ouverture
      de session ; --legacy : chiffrement 3DES pour les anciens systèmes
  libreds-cli smartcard unblock [--url URL] [--ca-file FICHIER] [--code CODE] [--reader LECTEUR]
      code PIN oublié ou bloqué d'une carte PIV : nouveau code PIN saisi ici, carte débloquée
      avec le PUK conservé par LibreDS (jamais affiché), puis PUK remplacé ; code de déblocage
      donné dans Mon espace ou par un administrateur
  libreds-cli smartcard status [--reader LECTEUR] [--token] [--module BIBLIOTHÈQUE]
      affiche la carte insérée et son certificat d'ouverture de session
  libreds-cli version

L'adresse de la console (--url) est retenue dans le fichier de configuration
(` + "`libreds/cli.json`" + ` du dossier de configuration de l'utilisateur).
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "version", "-version", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	case "smartcard":
		err = smartcardCmd(os.Args[2:])
	case "ssh":
		if len(os.Args) < 3 {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		switch os.Args[2] {
		case "login":
			err = login(os.Args[3:])
		case "known-hosts":
			err = knownHosts(os.Args[3:])
		case "autostart":
			err = autostart(os.Args[3:])
		default:
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "libreds-cli:", err)
		os.Exit(1)
	}
}

// config is kept between runs.
type config struct {
	URL    string `json:"url"`
	CAFile string `json:"ca_file,omitempty"`
}

func configPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "libreds", "cli.json")
}

// connect returns the client for the flags, or for the saved console.
func connect(urlFlag, caFlag string) (*sshcli.Client, func(), error) {
	var cfg config
	p := configPath()
	if p != "" {
		if data, err := os.ReadFile(p); err == nil { //nolint:gosec // G304: the user's configuration.
			_ = json.Unmarshal(data, &cfg)
		}
	}
	saved := cfg
	if urlFlag != "" {
		cfg.URL, cfg.CAFile = urlFlag, caFlag
	} else if caFlag != "" {
		cfg.CAFile = caFlag
	}
	if cfg.URL == "" {
		cfg.URL = os.Getenv("LIBREDS_URL")
	}
	if cfg.URL == "" {
		return nil, nil, errors.New("adresse de la console inconnue : ajoutez --url https://…")
	}
	if cfg.CAFile != "" {
		if abs, err := filepath.Abs(cfg.CAFile); err == nil {
			cfg.CAFile = abs
		}
	}
	c, err := sshcli.New(cfg.URL, cfg.CAFile)
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // explicit.
	}
	save := func() {
		if p == "" || cfg == saved {
			return
		}
		data, _ := json.MarshalIndent(cfg, "", "  ")
		if os.MkdirAll(filepath.Dir(p), 0o700) == nil {
			_ = os.WriteFile(p, append(data, '\n'), 0o600)
		}
	}
	return c, save, nil
}

func sshDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("dossier personnel : %w", err)
	}
	return filepath.Join(home, ".ssh"), nil
}

// renewBefore: with --if-needed, a certificate valid for longer is kept.
const renewBefore = time.Hour

// dialAgent connects to ssh-agent (SSH_AUTH_SOCK), nil when there is none.
func dialAgent(ctx context.Context) (agent.ExtendedAgent, func()) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, func() {}
	}
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", sock) //nolint:gosec // G704: the user's own ssh-agent.
	if err != nil {
		return nil, func() {}
	}
	return agent.NewClient(conn), func() { _ = conn.Close() }
}

func defaultKey() (string, error) {
	dir, err := sshDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "libreds_ed25519"), nil
}

func login(args []string) error {
	fs := flag.NewFlagSet("ssh login", flag.ContinueOnError)
	urlFlag := fs.String("url", "", "adresse de la console LibreDS (https://…)")
	caFlag := fs.String("ca-file", "", "certificat de la CA de la console (PEM), si elle n'est pas reconnue par le système")
	files := fs.Bool("files", false, "écrire la clé et le certificat dans des fichiers plutôt que dans ssh-agent")
	keyFlag := fs.String("key", "", "fichier de la clé (défaut ~/.ssh/libreds_ed25519)")
	ifNeeded := fs.Bool("if-needed", false, "ne rien demander si un certificat est encore valable plus d'une heure")
	noBrowser := fs.Bool("no-browser", false, "ne pas ouvrir le navigateur")
	if err := fs.Parse(args); err != nil {
		return err //nolint:wrapcheck // flag errors are explicit.
	}
	if err := checkUser(); err != nil {
		return err
	}
	c, save, err := connect(*urlFlag, *caFlag)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	key := *keyFlag
	if key == "" {
		if key, err = defaultKey(); err != nil {
			return err
		}
	}
	ag, closeAgent := dialAgent(ctx)
	defer closeAgent()
	useAgent := ag != nil && !*files && *keyFlag == ""
	if *ifNeeded {
		until := sshcli.FileCertUntil(key)
		if useAgent {
			if t := sshcli.AgentCertUntil(ag); t.After(until) {
				until = t
			}
		}
		if time.Until(until) > renewBefore {
			fmt.Printf("Certificat SSH encore valable jusqu'au %s.\n", until.Local().Format("02/01/2006 15:04"))
			return nil
		}
	}
	host, _ := os.Hostname()
	cred, err := c.Login(ctx, host, func(code, page string) {
		fmt.Printf("Validez cette demande dans Mon espace :\n\n  %s\n\nCode à vérifier : %s\nEn attente de la validation…\n", page, code)
		if !*noBrowser {
			if err := openBrowser(page); err != nil {
				fmt.Fprintln(os.Stderr, "(navigateur non ouvert : ouvrez l'adresse ci-dessus)")
			}
		}
	})
	if err != nil {
		return err //nolint:wrapcheck // explicit.
	}
	save()
	until := cred.ValidBefore.Local().Format("02/01/2006 15:04")
	if useAgent {
		err := sshcli.AddToAgent(ag, cred)
		if err == nil {
			fmt.Printf("Certificat ajouté à ssh-agent jusqu'au %s (comptes : %s).\n", until, strings.Join(cred.Principals, ", "))
			return nil
		}
		fmt.Fprintln(os.Stderr, "ssh-agent indisponible, écriture dans des fichiers :", err)
	}
	if err := sshcli.WriteFiles(key, cred); err != nil {
		return err //nolint:wrapcheck // explicit.
	}
	fmt.Printf("Clé et certificat écrits (%s, %s-cert.pub), valables jusqu'au %s (comptes : %s).\n", key, key, until, strings.Join(cred.Principals, ", "))
	fmt.Printf("Connexion : ssh -i %s %s@serveur\n", key, firstOr(cred.Principals, "compte"))
	return nil
}

func autostart(args []string) error {
	fs := flag.NewFlagSet("ssh autostart", flag.ContinueOnError)
	remove := fs.Bool("remove", false, "retirer le lancement à l'ouverture de session")
	if err := fs.Parse(args); err != nil {
		return err //nolint:wrapcheck // flag errors are explicit.
	}
	if err := checkUser(); err != nil {
		return err
	}
	if *remove {
		path, err := removeAutostart()
		if err != nil {
			return err
		}
		if path == "" {
			fmt.Println("Aucun lancement automatique à retirer.")
		} else {
			fmt.Printf("Lancement automatique retiré (%s).\n", path)
		}
		return nil
	}
	// The console's address must be known: the login at the start of the
	// session runs without options.
	if _, _, err := connect("", ""); err != nil {
		return errors.New("lancez d'abord « libreds-cli ssh login --url https://… » une fois")
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("chemin de libreds-cli : %w", err)
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	path, err := installAutostart(exe)
	if err != nil {
		return err
	}
	fmt.Printf("À chaque ouverture de session, libreds-cli demandera un certificat s'il n'en reste pas un valable\n"+
		"(la page de validation s'ouvre dans le navigateur : cliquez Autoriser).\nFichier : %s\n", path)
	return nil
}

func firstOr(s []string, def string) string {
	if len(s) > 0 {
		return s[0]
	}
	return def
}

func knownHosts(args []string) error {
	fs := flag.NewFlagSet("ssh known-hosts", flag.ContinueOnError)
	urlFlag := fs.String("url", "", "adresse de la console LibreDS (https://…)")
	caFlag := fs.String("ca-file", "", "certificat de la CA de la console (PEM)")
	file := fs.String("file", "", "fichier known_hosts (défaut ~/.ssh/known_hosts)")
	if err := fs.Parse(args); err != nil {
		return err //nolint:wrapcheck // flag errors are explicit.
	}
	c, save, err := connect(*urlFlag, *caFlag)
	if err != nil {
		return err
	}
	ca, err := c.CA(context.Background())
	if err != nil {
		return err //nolint:wrapcheck // explicit.
	}
	if ca.KnownHosts == "" {
		return errors.New("la console n'a pas encore de domaine")
	}
	save()
	path := *file
	if path == "" {
		dir, err := sshDir()
		if err != nil {
			return err
		}
		path = filepath.Join(dir, "known_hosts")
	}
	changed, err := sshcli.UpdateKnownHosts(path, ca.KnownHosts)
	if err != nil {
		return err //nolint:wrapcheck // explicit.
	}
	if changed {
		fmt.Printf("Serveurs de *.%s reconnus par leur certificat (%s).\n", ca.Domain, path)
	} else {
		fmt.Printf("%s est déjà à jour.\n", path)
	}
	return nil
}
