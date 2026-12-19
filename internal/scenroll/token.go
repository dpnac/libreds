package scenroll

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/dpnac/libreds/internal/sshcli"
)

// Token is a card driven through its middleware: the Windows smart card
// key storage provider, or a PKCS#11 module. LibreDS keeps none of its
// secrets: its administration code stays with whoever issued it.
type Token interface {
	// Describe names the token: its identifier for this middleware, its
	// model and version.
	Describe() (serial, model, version string)
	// PINLength is the length of PIN the token accepts (0: unknown).
	PINLength() (minLen, maxLen int)
	// PINState tells whether the PIN is blocked or at its last try;
	// known is false when the middleware does not say.
	PINState() (locked, finalTry, known bool, err error)
	// CanChangePIN tells whether ChangePIN works with this middleware.
	CanChangePIN() bool
	// Login opens the token with its PIN: ErrWrongPIN when refused. A
	// middleware that cannot check it alone (Windows) checks it at
	// GenerateKey.
	Login(pin string) error
	// ChangePIN replaces the PIN (after Login).
	ChangePIN(oldPIN, newPIN string) error
	// Certificate is the LibreDS certificate on the token, or nil.
	Certificate() (*x509.Certificate, error)
	// GenerateKey makes an RSA 2048 key pair on the token.
	GenerateKey() (crypto.Signer, error)
	// Store writes the certificate of the key GenerateKey made, then
	// removes the LibreDS keys and certificates that were there before.
	Store(cert *x509.Certificate) error
	// Discard removes the key GenerateKey made (enrollment stopped).
	Discard() error
}

// Errors of a token's middleware.
var (
	// ErrWrongPIN is returned when the token refuses the PIN.
	ErrWrongPIN = errors.New("code PIN refusé")
	// ErrPINLocked is returned when the token's PIN is blocked.
	ErrPINLocked = errors.New("le code PIN du token est bloqué : faites-le débloquer avec l'outil du fabricant " +
		"(ou par le service qui a fourni le token), puis recommencez avec un nouveau code")
)

// unknownTries is how many wrong PINs are allowed when the middleware
// does not tell the tries left (tokens allow at least 3).
const unknownTries = 2

// tokenPINMax bounds the PIN length when the token does not say.
const tokenPINMax = 16

// EnrollToken writes a logon certificate on a token with an enrollment
// code (a new token, or the renewal of an enrolled one). The PIN is the
// token's: it is replaced only when too easy to guess (and the
// middleware can change it).
func EnrollToken(ctx context.Context, console Console, t Token, code string, p Prompter) (*Result, error) {
	serial, model, version := t.Describe()
	if serial == "" {
		return nil, errors.New("le token ne donne pas d'identifiant")
	}
	p.Step(fmt.Sprintf("Token %s n° %s.", model, serial))
	if err := pinUsable(t); err != nil {
		return nil, err
	}
	info := sshcli.SmartcardInfo{Kind: "token", Serial: serial, Model: model, Version: version}
	old, err := t.Certificate()
	if err != nil {
		return nil, fmt.Errorf("lire le token : %w", err)
	}
	if old != nil {
		info.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: old.Raw}))
	}
	b, err := console.SmartcardBegin(ctx, code, info)
	if err != nil {
		return nil, err //nolint:wrapcheck // messages for the user.
	}
	if b.Renewal {
		p.Step(fmt.Sprintf("Renouvellement du token de %s.", b.Login))
	} else {
		p.Step(fmt.Sprintf("Enrôlement du token de %s (%s).", b.Login, b.UPN))
	}

	signer, err := tokenKey(t, p, !b.Renewal)
	if err != nil {
		return nil, err
	}
	cert, err := tokenCertificate(ctx, console, b, signer)
	if err != nil {
		if derr := t.Discard(); derr != nil {
			err = errors.Join(err, fmt.Errorf("retirer la clé générée : %w", derr))
		}
		return nil, err
	}
	if err := t.Store(cert); err != nil {
		return nil, fmt.Errorf("écrire le certificat sur le token : %w", err)
	}
	return &Result{Login: b.Login, Certificate: cert, Renewal: b.Renewal}, nil
}

// pinUsable refuses a token whose PIN is blocked or at its last try.
func pinUsable(t Token) error {
	locked, final, _, err := t.PINState()
	if err != nil {
		return fmt.Errorf("état du code PIN : %w", err)
	}
	if locked {
		return ErrPINLocked
	}
	if final {
		return errors.New("il ne reste qu'un essai de code PIN : abandon pour ne pas bloquer le token")
	}
	return nil
}

// tokenKey asks for the PIN until the token takes it, replaces a PIN too
// easy to guess on a new enrollment, and makes the key pair.
func tokenKey(t Token, p Prompter, checkStrength bool) (crypto.Signer, error) {
	minLen, maxLen := pinBounds(t)
	wrong := 0
	for {
		_, _, known, err := t.PINState()
		if err != nil {
			return nil, fmt.Errorf("état du code PIN : %w", err)
		}
		if !known && wrong >= unknownTries {
			return nil, errors.New("code PIN refusé deux fois : abandon pour ne pas bloquer le token")
		}
		if err := pinUsable(t); err != nil {
			return nil, err
		}
		pin, err := p.CurrentPIN(-1)
		if err != nil {
			return nil, err
		}
		if err := t.Login(pin); err != nil {
			if errors.Is(err, ErrWrongPIN) {
				p.Step("Code PIN refusé.")
				wrong++
				continue
			}
			return nil, err
		}
		if checkStrength {
			if weak := checkPIN(pin, minLen, maxLen); weak != nil {
				if !t.CanChangePIN() {
					return nil, fmt.Errorf("%w. Changez d'abord le code PIN du token (Ctrl+Alt+Suppr, « Modifier un mot de passe », "+
						"puis la carte à puce, ou l'outil du fabricant), puis recommencez avec un nouveau code", weak)
				}
				p.Step("Code PIN actuel trop faible (" + weak.Error() + ") : choisissez-en un nouveau.")
				np, err := newPIN(p, minLen, maxLen)
				if err != nil {
					return nil, err
				}
				if err := t.ChangePIN(pin, np); err != nil {
					return nil, fmt.Errorf("changer le code PIN : %w", err)
				}
				p.Step("Code PIN changé.")
				checkStrength = false
			}
		}
		p.Step("Génération de la clé sur le token (quelques secondes)…")
		signer, err := t.GenerateKey()
		if errors.Is(err, ErrWrongPIN) {
			p.Step("Code PIN refusé.")
			wrong++
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("générer la clé sur le token : %w", err)
		}
		if k, ok := signer.Public().(*rsa.PublicKey); !ok || k.N.BitLen() != 2048 {
			_ = t.Discard()
			return nil, errors.New("le token n'a pas généré une clé RSA 2048")
		}
		return signer, nil
	}
}

// pinBounds is the PIN length to ask for: at least 6, at most what the
// token takes.
func pinBounds(t Token) (minLen, maxLen int) {
	minLen, maxLen = t.PINLength()
	minLen = max(minLen, pivPINMin)
	if maxLen <= 0 || maxLen > tokenPINMax {
		maxLen = tokenPINMax
	}
	return minLen, max(maxLen, minLen)
}

// tokenCertificate has the key's request signed by the console.
func tokenCertificate(ctx context.Context, console Console, b sshcli.SmartcardBegun, signer crypto.Signer) (*x509.Certificate, error) {
	cert, _, err := issueCertificate(ctx, console, b, signer, "du token")
	return cert, err
}

// issueCertificate has the key's request signed by the console; it
// returns the certificate and the authority's (nil if not sent). whose
// names the key in messages.
func issueCertificate(ctx context.Context, console Console, b sshcli.SmartcardBegun, signer crypto.Signer, whose string) (cert, ca *x509.Certificate, err error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: b.Login}}, signer)
	if err != nil {
		return nil, nil, fmt.Errorf("demande de certificat : %w", err)
	}
	issued, err := console.SmartcardIssue(ctx, b.Secret, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})))
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // messages for the user.
	}
	block, _ := pem.Decode([]byte(issued.Certificate))
	if block == nil {
		return nil, nil, errors.New("certificat reçu illisible")
	}
	if cert, err = x509.ParseCertificate(block.Bytes); err != nil {
		return nil, nil, fmt.Errorf("certificat reçu illisible : %w", err)
	}
	if k, ok := cert.PublicKey.(*rsa.PublicKey); !ok || !k.Equal(signer.Public()) {
		return nil, nil, errors.New("le certificat reçu ne correspond pas à la clé " + whose)
	}
	if block, _ = pem.Decode([]byte(issued.CA)); block != nil {
		if ca, err = x509.ParseCertificate(block.Bytes); err != nil {
			return nil, nil, fmt.Errorf("certificat de l'autorité illisible : %w", err)
		}
		if err := cert.CheckSignatureFrom(ca); err != nil {
			return nil, nil, fmt.Errorf("le certificat reçu n'est pas signé par l'autorité : %w", err)
		}
	}
	return cert, ca, nil
}
