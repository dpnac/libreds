package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"golang.org/x/term"

	"github.com/dpnac/libreds/internal/piv"
	"github.com/dpnac/libreds/internal/scenroll"
)

// termPrompter asks on the terminal; PINs are not echoed.
type termPrompter struct {
	in *bufio.Reader
}

func readSecret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd()) //nolint:gosec // G115: file descriptors fit in an int.
	if !term.IsTerminal(fd) {
		return "", errors.New("saisie du code PIN impossible : lancez la commande dans un terminal")
	}
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("saisie : %w", err)
	}
	return string(b), nil
}

func (termPrompter) NewPIN() (string, error) {
	fmt.Fprintln(os.Stderr, "Choisissez le code PIN de la carte (6 à 8 caractères, demandé à chaque ouverture de session) ;")
	fmt.Fprintln(os.Stderr, "il ne quitte pas cet ordinateur.")
	for range 3 {
		pin, err := readSecret("Nouveau code PIN : ")
		if err != nil {
			return "", err
		}
		again, err := readSecret("Confirmez le code PIN : ")
		if err != nil {
			return "", err
		}
		if pin == again {
			return pin, nil
		}
		fmt.Fprintln(os.Stderr, "Les deux saisies diffèrent.")
	}
	return "", errors.New("code PIN non confirmé")
}

func (termPrompter) CurrentPIN(retries int) (string, error) {
	return readSecret(fmt.Sprintf("Code PIN actuel de la carte (%d essais restants) : ", retries))
}

func (termPrompter) Step(msg string) { fmt.Fprintln(os.Stderr, msg) }

func (p termPrompter) code() (string, error) {
	fmt.Fprint(os.Stderr, "Code d'enrôlement (Mon espace ou administrateur) : ")
	line, err := p.in.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("saisie : %w", err)
	}
	return strings.TrimSpace(line), nil
}

func smartcardCmd(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch args[0] {
	case "enroll":
		return smartcardEnroll(args[1:])
	case "status":
		return smartcardStatus(args[1:])
	}
	fmt.Fprint(os.Stderr, usage)
	os.Exit(2)
	return nil
}

func smartcardEnroll(args []string) error {
	fs := flag.NewFlagSet("smartcard enroll", flag.ContinueOnError)
	urlFlag := fs.String("url", "", "adresse de la console LibreDS (https://…)")
	caFlag := fs.String("ca-file", "", "certificat de la CA de la console (PEM), si elle n'est pas reconnue par le système")
	codeFlag := fs.String("code", "", "code d'enrôlement (demandé sinon)")
	reader := fs.String("reader", "", "lecteur à utiliser (partie de son nom), si plusieurs")
	if err := fs.Parse(args); err != nil {
		return err //nolint:wrapcheck // flag errors are explicit.
	}
	c, save, err := connect(*urlFlag, *caFlag)
	if err != nil {
		return err
	}
	p := termPrompter{in: bufio.NewReader(os.Stdin)}
	code := *codeFlag
	if code == "" {
		if code, err = p.code(); err != nil {
			return err
		}
	}
	if code == "" {
		return errors.New("code d'enrôlement requis")
	}
	card, err := piv.Open(*reader)
	if err != nil {
		return err //nolint:wrapcheck // messages for the user.
	}
	defer card.Close() //nolint:errcheck // reset on close; nothing to do on failure.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	res, err := scenroll.Enroll(ctx, c, card, code, p)
	if err != nil {
		return err //nolint:wrapcheck // messages for the user.
	}
	save()
	what := "enrôlée"
	if res.Renewal {
		what = "renouvelée"
	}
	fmt.Printf("Carte %s pour %s : certificat valable jusqu'au %s.\n", what, res.Login, res.Certificate.NotAfter.Local().Format("02/01/2006"))
	fmt.Println("Elle sert à l'ouverture de session dès que les contrôleurs et le poste ont reçu la politique (quelques minutes).")
	return nil
}

func smartcardStatus(args []string) error {
	fs := flag.NewFlagSet("smartcard status", flag.ContinueOnError)
	reader := fs.String("reader", "", "lecteur à utiliser (partie de son nom), si plusieurs")
	if err := fs.Parse(args); err != nil {
		return err //nolint:wrapcheck // flag errors are explicit.
	}
	card, err := piv.Open(*reader)
	if err != nil {
		return err //nolint:wrapcheck // messages for the user.
	}
	defer card.Close() //nolint:errcheck // nothing to do on failure.
	id, err := card.Identifier()
	if err != nil {
		return err //nolint:wrapcheck // messages for the user.
	}
	fmt.Printf("Lecteur : %s\nCarte : %s %s\nNuméro : %s\n", card.Reader, card.Model(), card.Version, id)
	if n, err := card.PINRetries(); err == nil {
		fmt.Printf("Essais de code PIN restants : %d\n", n)
	}
	cert, err := card.Certificate()
	if err != nil {
		return err //nolint:wrapcheck // messages for the user.
	}
	if cert == nil {
		fmt.Println("Certificat d'ouverture de session : aucun")
		return nil
	}
	fmt.Printf("Certificat d'ouverture de session : %s, émis par %s, valable jusqu'au %s\n",
		cert.Subject.CommonName, cert.Issuer.CommonName, cert.NotAfter.Local().Format("02/01/2006"))
	return nil
}
