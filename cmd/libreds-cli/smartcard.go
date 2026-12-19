package main

import (
	"bufio"
	"context"
	"crypto/x509"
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

func (termPrompter) NewPIN(minLen, maxLen int) (string, error) {
	fmt.Fprintf(os.Stderr, "Choisissez le code PIN de la carte (%d à %d caractères, demandé à chaque ouverture de session) ;\n", minLen, maxLen)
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

func (termPrompter) FilePassword(minLen int) (string, error) {
	fmt.Fprintf(os.Stderr, "Choisissez le mot de passe du fichier (%d caractères au moins, demandé à son importation) ;\n", minLen)
	fmt.Fprintln(os.Stderr, "le fichier peut être copié : seul ce mot de passe le protège.")
	for range 3 {
		pw, err := readSecret("Mot de passe du fichier : ")
		if err != nil {
			return "", err
		}
		if err := scenroll.CheckFilePassword(pw); err != nil {
			fmt.Fprintln(os.Stderr, err)
			continue
		}
		again, err := readSecret("Confirmez le mot de passe : ")
		if err != nil {
			return "", err
		}
		if pw == again {
			return pw, nil
		}
		fmt.Fprintln(os.Stderr, "Les deux saisies diffèrent.")
	}
	return "", errors.New("mot de passe non confirmé")
}

func (termPrompter) CurrentPIN(retries int) (string, error) {
	if retries < 0 {
		return readSecret("Code PIN actuel du token : ")
	}
	return readSecret(fmt.Sprintf("Code PIN actuel de la carte (%d essais restants) : ", retries))
}

func (termPrompter) Step(msg string) { fmt.Fprintln(os.Stderr, msg) }

func (p termPrompter) code() (string, error) {
	return p.ask("Code d'enrôlement (Mon espace ou administrateur) : ")
}

func (p termPrompter) ask(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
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
	case "unblock":
		return smartcardUnblock(args[1:])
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
	reader := fs.String("reader", "", "lecteur ou token à utiliser (partie de son nom), si plusieurs")
	tokenFlag := fs.Bool("token", false, "passer par le pilote du token (Windows) ou PKCS#11, même si la carte est PIV")
	module := fs.String("module", "", "bibliothèque PKCS#11 du token (Linux, macOS ; p11-kit puis OpenSC par défaut)")
	file := fs.String("file", "", "écrire un fichier de certificat .p12 (clé USB de stockage) au lieu d'une carte")
	legacy := fs.Bool("legacy", false, "avec --file : chiffrement 3DES pour les anciens systèmes (Windows avant 10 1709, ancien macOS)")
	force := fs.Bool("force", false, "avec --file : remplacer le fichier s'il existe")
	if err := fs.Parse(args); err != nil {
		return err //nolint:wrapcheck // flag errors are explicit.
	}
	if *file == "" && (*legacy || *force) {
		return errors.New("--legacy et --force vont avec --file")
	}
	if *file != "" && (*reader != "" || *tokenFlag || *module != "") {
		return errors.New("--file ne va pas avec --reader, --token ni --module")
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	if *file != "" {
		res, err := scenroll.EnrollFile(ctx, c, code, scenroll.FileOptions{Path: *file, Legacy: *legacy, Force: *force}, p)
		if err != nil {
			return err //nolint:wrapcheck // messages for the user.
		}
		save()
		what := "écrit"
		if res.Renewal {
			what = "renouvelé"
		}
		fmt.Printf("Fichier de certificat %s pour %s : %s, valable jusqu'au %s.\n", what, res.Login, *file, res.Certificate.NotAfter.Local().Format("02/01/2006"))
		fmt.Println("Il sert à la connexion SSO, au Wi-Fi / VPN (EAP-TLS) et à la signature des e-mails, pas à l'ouverture de session.")
		fmt.Println("Importez-le dans le navigateur ou le système avec son mot de passe ; gardez la clé USB en lieu sûr.")
		return nil
	}

	var res *scenroll.Result
	card, err := openPIV(*reader, *tokenFlag)
	switch {
	case card != nil:
		res, err = scenroll.Enroll(ctx, c, card, code, p)
		_ = card.Close()
		if errors.Is(err, scenroll.ErrResetCard) {
			err = fmt.Errorf("%w.\nSi ce token est géré par le logiciel de son fabricant, relancez avec --token", err)
		}
	case err == nil:
		tok, closeTok, terr := openToken(*reader, *module)
		if terr != nil {
			return terr
		}
		res, err = scenroll.EnrollToken(ctx, c, tok, code, p)
		closeTok()
	}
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

// smartcardUnblock sets a new PIN on a PIV card whose PIN is forgotten or
// blocked, with a code from Mon espace or an administrator.
func smartcardUnblock(args []string) error {
	fs := flag.NewFlagSet("smartcard unblock", flag.ContinueOnError)
	urlFlag := fs.String("url", "", "adresse de la console LibreDS (https://…)")
	caFlag := fs.String("ca-file", "", "certificat de la CA de la console (PEM), si elle n'est pas reconnue par le système")
	codeFlag := fs.String("code", "", "code de déblocage (demandé sinon)")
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
		if code, err = p.ask("Code de déblocage (Mon espace ou administrateur) : "); err != nil {
			return err
		}
	}
	if code == "" {
		return errors.New("code de déblocage requis")
	}
	card, err := piv.Open(*reader)
	if errors.Is(err, piv.ErrNoPIV) {
		return errors.New("pas d'application PIV sur la carte : un token se débloque avec l'outil de son fabricant")
	}
	if err != nil {
		return err //nolint:wrapcheck // messages for the user.
	}
	defer card.Close() //nolint:errcheck // nothing to do on failure.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	res, err := scenroll.Unblock(ctx, c, card, code, p)
	if err != nil {
		return err //nolint:wrapcheck // messages for the user.
	}
	save()
	fmt.Printf("Code PIN de la carte de %s changé : la carte sert de nouveau à l'ouverture de session.\n", res.Login)
	if !res.Confirmed {
		fmt.Fprintf(os.Stderr, "Avertissement : la console n'a pas enregistré le changement de PUK (%v).\n", res.ConfirmError)
		fmt.Fprintln(os.Stderr, "La carte fonctionne ; le prochain déblocage en tiendra compte.")
	}
	return nil
}

// openPIV opens the PIV card; nil, nil means a token to drive through
// its middleware (no PIV application, or --token).
func openPIV(reader string, token bool) (*piv.Card, error) {
	if token {
		return nil, nil
	}
	card, err := piv.Open(reader)
	if err == nil {
		return card, nil
	}
	if errors.Is(err, piv.ErrNoPIV) {
		fmt.Fprintln(os.Stderr, "Pas d'application PIV sur la carte : passage par le pilote du token.")
		return nil, nil
	}
	return nil, fmt.Errorf("%w\n(pour un token géré par le logiciel de son fabricant : --token)", err)
}

func smartcardStatus(args []string) error {
	fs := flag.NewFlagSet("smartcard status", flag.ContinueOnError)
	reader := fs.String("reader", "", "lecteur ou token à utiliser (partie de son nom), si plusieurs")
	tokenFlag := fs.Bool("token", false, "passer par le pilote du token (Windows) ou PKCS#11, même si la carte est PIV")
	module := fs.String("module", "", "bibliothèque PKCS#11 du token (Linux, macOS)")
	if err := fs.Parse(args); err != nil {
		return err //nolint:wrapcheck // flag errors are explicit.
	}
	card, err := openPIV(*reader, *tokenFlag)
	if err != nil {
		return err
	}
	var cert *x509.Certificate
	if card != nil {
		defer card.Close() //nolint:errcheck // nothing to do on failure.
		id, err := card.Identifier()
		if err != nil {
			return err //nolint:wrapcheck // messages for the user.
		}
		fmt.Printf("Lecteur : %s\nCarte PIV : %s %s\nNuméro : %s\n", card.Reader, card.Model(), card.Version, id)
		if n, err := card.PINRetries(); err == nil {
			fmt.Printf("Essais de code PIN restants : %d\n", n)
		}
		if cert, err = card.Certificate(); err != nil {
			return err //nolint:wrapcheck // messages for the user.
		}
	} else {
		tok, closeTok, err := openToken(*reader, *module)
		if err != nil {
			return err
		}
		defer closeTok()
		serial, model, version := tok.Describe()
		fmt.Printf("Token : %s %s\nNuméro : %s\n", model, version, serial)
		if locked, final, _, err := tok.PINState(); err == nil && (locked || final) {
			fmt.Println("Code PIN : bloqué ou au dernier essai")
		}
		if cert, err = tok.Certificate(); err != nil {
			return err //nolint:wrapcheck // messages for the user.
		}
	}
	if cert == nil {
		fmt.Println("Certificat d'ouverture de session LibreDS : aucun")
		return nil
	}
	fmt.Printf("Certificat d'ouverture de session : %s, émis par %s, valable jusqu'au %s\n",
		cert.Subject.CommonName, cert.Issuer.CommonName, cert.NotAfter.Local().Format("02/01/2006"))
	return nil
}
