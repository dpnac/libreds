// Package scenroll enrolls a smart card with a LibreDS console: the key
// pair is made on the card and the PIN never leaves the computer. A PIV
// card is driven here: its PIN is chosen here, its PUK and management key
// come from the console (sealed there, never shown). A token is driven
// through its middleware (token.go): LibreDS keeps no secret of it.
package scenroll

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/dpnac/libreds/internal/piv"
	"github.com/dpnac/libreds/internal/sshcli"
)

// Console is the part of the console client enrollment needs.
type Console interface {
	SmartcardBegin(ctx context.Context, code string, info sshcli.SmartcardInfo) (sshcli.SmartcardBegun, error)
	SmartcardIssue(ctx context.Context, secret, csrPEM string) (sshcli.SmartcardIssued, error)
}

// Prompter asks the user.
type Prompter interface {
	// NewPIN asks for the PIN to set, of min to max characters (typed
	// twice by the user).
	NewPIN(minLen, maxLen int) (string, error)
	// CurrentPIN asks for the card's PIN; retries is the tries left
	// (negative: unknown).
	CurrentPIN(retries int) (string, error)
	// Step tells what is being done.
	Step(msg string)
}

// Result is the enrolled card.
type Result struct {
	Login       string
	Certificate *x509.Certificate
	Renewal     bool
}

// ErrResetCard is returned when the card has secrets this console does not know.
var ErrResetCard = errors.New("la carte a déjà une clé de gestion ou un PUK inconnus de LibreDS : " +
	"réinitialisez son application PIV (« ykman piv reset » pour une YubiKey), puis recommencez avec un nouveau code")

// PIV PIN lengths.
const (
	pivPINMin = 6
	pivPINMax = 8
)

// CheckPIN refuses PIV PINs that are too easy to guess.
func CheckPIN(pin string) error { return checkPIN(pin, pivPINMin, pivPINMax) }

// checkPIN refuses PINs out of minLen..maxLen or too easy to guess.
func checkPIN(pin string, minLen, maxLen int) error {
	if len(pin) < minLen || len(pin) > maxLen {
		return fmt.Errorf("le code PIN doit avoir de %d à %d caractères", minLen, maxLen)
	}
	for i := range len(pin) {
		if pin[i] < 0x20 || pin[i] > 0x7e {
			return errors.New("le code PIN ne doit contenir que des chiffres, des lettres sans accent ou des signes simples")
		}
	}
	if strings.Count(pin, pin[:1]) == len(pin) {
		return errors.New("code PIN trop simple : un seul caractère répété")
	}
	up, down := true, true
	for i := 1; i < len(pin); i++ {
		up = up && pin[i] == pin[i-1]+1
		down = down && pin[i] == pin[i-1]-1
	}
	if up || down {
		return errors.New("code PIN trop simple : suite de caractères")
	}
	if pin == piv.DefaultPUK || pin == piv.DefaultPIN || pin == "1234567890" {
		return errors.New("code PIN d'usine refusé")
	}
	return nil
}

// Enroll writes a logon certificate on the card with an enrollment code
// (a new card, or the renewal of an enrolled one).
func Enroll(ctx context.Context, console Console, card *piv.Card, code string, p Prompter) (*Result, error) {
	serial, err := card.Identifier()
	if err != nil {
		return nil, fmt.Errorf("lire l'identifiant de la carte : %w", err)
	}
	if serial == "" {
		// No serial number: a CHUID with a random GUID tells the card
		// apart (Windows needs one too). Only on a factory card.
		if err := card.Authenticate(piv.DefaultManagementKey); err != nil {
			if errors.Is(err, piv.ErrWrongManagementKey) {
				return nil, ErrResetCard
			}
			return nil, err
		}
		p.Step("Identifiant écrit sur la carte (CHUID).")
		if serial, err = card.WriteCHUID(); err != nil {
			return nil, err
		}
	}
	p.Step(fmt.Sprintf("Carte %s n° %s.", card.Model(), serial))
	b, err := console.SmartcardBegin(ctx, code, sshcli.SmartcardInfo{Serial: serial, Model: card.Model(), Version: card.Version})
	if err != nil {
		return nil, err //nolint:wrapcheck // messages for the user.
	}
	mk, err := hex.DecodeString(b.ManagementKey)
	if err != nil || len(mk) != 24 {
		return nil, errors.New("clé de gestion reçue de la console invalide")
	}
	if b.Renewal {
		p.Step(fmt.Sprintf("Renouvellement de la carte de %s.", b.Login))
	} else {
		p.Step(fmt.Sprintf("Enrôlement de la carte de %s (%s).", b.Login, b.UPN))
	}

	fresh := false
	if err := card.Authenticate(mk); err != nil {
		if !errors.Is(err, piv.ErrWrongManagementKey) {
			return nil, err
		}
		if b.Renewal {
			return nil, errors.New("la carte refuse la clé de gestion enregistrée : ce n'est pas la carte à renouveler")
		}
		if err := card.Authenticate(piv.DefaultManagementKey); err != nil {
			if errors.Is(err, piv.ErrWrongManagementKey) {
				return nil, ErrResetCard
			}
			return nil, err
		}
		fresh = true
	}

	var pin string
	if b.Renewal {
		if pin, err = currentPIN(card, p); err != nil {
			return nil, err
		}
	} else {
		if fresh {
			// Management key first: a card that cannot change it is left
			// untouched.
			if err := card.SetManagementKey(mk); err != nil {
				return nil, err
			}
			if err := card.Authenticate(mk); err != nil {
				return nil, fmt.Errorf("nouvelle clé de gestion : %w", err)
			}
			if err := card.ChangePUK(piv.DefaultPUK, b.PUK); err != nil {
				if _, refused := piv.Retries(err); refused {
					return nil, ErrResetCard
				}
				return nil, fmt.Errorf("changer le PUK : %w", err)
			}
			p.Step("Clé de gestion et PUK de la carte remplacés (conservés scellés par LibreDS).")
		}
		if guid, err := card.GUID(); err != nil {
			return nil, err
		} else if guid == "" {
			if _, err := card.WriteCHUID(); err != nil {
				return nil, err
			}
		}
		if pin, err = newPIN(p, pivPINMin, pivPINMax); err != nil {
			return nil, err
		}
		if err := card.ResetPIN(b.PUK, pin); err != nil {
			if _, refused := piv.Retries(err); refused {
				return nil, ErrResetCard
			}
			return nil, fmt.Errorf("définir le code PIN : %w", err)
		}
		p.Step("Code PIN défini.")
	}

	p.Step("Génération de la clé sur la carte (quelques secondes)…")
	pub, err := card.GenerateRSA(piv.SlotAuthenticate)
	if err != nil {
		return nil, err
	}
	if err := card.VerifyPIN(pin); err != nil {
		return nil, fmt.Errorf("code PIN : %w", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: b.Login}},
		card.Signer(piv.SlotAuthenticate, pub))
	if err != nil {
		return nil, fmt.Errorf("demande de certificat : %w", err)
	}
	issued, err := console.SmartcardIssue(ctx, b.Secret, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})))
	if err != nil {
		return nil, err //nolint:wrapcheck // messages for the user.
	}
	block, _ := pem.Decode([]byte(issued.Certificate))
	if block == nil {
		return nil, errors.New("certificat reçu illisible")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("certificat reçu illisible : %w", err)
	}
	if k, ok := cert.PublicKey.(*rsa.PublicKey); !ok || !k.Equal(pub) {
		return nil, errors.New("le certificat reçu ne correspond pas à la clé de la carte")
	}
	if err := card.WriteCertificate(cert); err != nil {
		return nil, err
	}
	return &Result{Login: b.Login, Certificate: cert, Renewal: b.Renewal}, nil
}

// newPIN asks for a PIN until it is acceptable.
func newPIN(p Prompter, minLen, maxLen int) (string, error) {
	for range 5 {
		pin, err := p.NewPIN(minLen, maxLen)
		if err != nil {
			return "", err
		}
		if err := checkPIN(pin, minLen, maxLen); err != nil {
			p.Step(err.Error())
			continue
		}
		return pin, nil
	}
	return "", errors.New("aucun code PIN acceptable")
}

// currentPIN asks for the PIN until the card takes it; it stops while a
// try is left, so that the card is not blocked.
func currentPIN(card *piv.Card, p Prompter) (string, error) {
	for {
		n, err := card.PINRetries()
		if err != nil {
			return "", fmt.Errorf("état du code PIN : %w", err)
		}
		if n <= 1 {
			return "", errors.New("il ne reste qu'un essai de code PIN (ou la carte est bloquée) : abandon pour ne pas bloquer la carte")
		}
		pin, err := p.CurrentPIN(n)
		if err != nil {
			return "", err
		}
		err = card.VerifyPIN(pin)
		if err == nil {
			return pin, nil
		}
		if _, refused := piv.Retries(err); !refused {
			return "", fmt.Errorf("code PIN : %w", err)
		}
		p.Step("Code PIN refusé.")
	}
}
