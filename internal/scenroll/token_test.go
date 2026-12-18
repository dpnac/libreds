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
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/sshcli"
)

// fakeConsole signs any request.
type fakeConsole struct {
	begun, issueFails bool
}

func (c *fakeConsole) SmartcardBegin(context.Context, string, sshcli.SmartcardInfo) (sshcli.SmartcardBegun, error) {
	c.begun = true
	return sshcli.SmartcardBegun{Secret: "s", Login: "emma.moreau", UPN: "emma.moreau@entreprise.fr"}, nil
}

func (c *fakeConsole) SmartcardIssue(_ context.Context, _, csrPEM string) (sshcli.SmartcardIssued, error) {
	if c.issueFails {
		return sshcli.SmartcardIssued{}, errors.New("réseau coupé")
	}
	b, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return sshcli.SmartcardIssued{}, err
	}
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Emma Moreau"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, k)
	if err != nil {
		return sshcli.SmartcardIssued{}, err
	}
	return sshcli.SmartcardIssued{Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}, nil
}

// winToken behaves like Windows' provider: the PIN is checked when the
// key is made, it cannot be changed, the tries left are unknown.
type winToken struct {
	pin, given string
	locked     bool
	keygens    int
	key        *rsa.PrivateKey
	stored     *x509.Certificate
	discarded  bool
}

func (w *winToken) Describe() (string, string, string)      { return "0011AABB", "Token USB", "" }
func (w *winToken) PINLength() (int, int)                   { return 0, 0 }
func (w *winToken) PINState() (bool, bool, bool, error)     { return w.locked, false, false, nil }
func (w *winToken) CanChangePIN() bool                      { return false }
func (w *winToken) Login(pin string) error                  { w.given = pin; return nil }
func (w *winToken) ChangePIN(string, string) error          { return errors.New("non") }
func (w *winToken) Certificate() (*x509.Certificate, error) { return nil, nil }
func (w *winToken) Store(c *x509.Certificate) error         { w.stored = c; return nil }
func (w *winToken) Discard() error                          { w.discarded = true; return nil }
func (w *winToken) GenerateKey() (crypto.Signer, error) {
	w.keygens++
	if w.given != w.pin {
		return nil, ErrWrongPIN
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	w.key = k
	return k, err
}

type answers struct {
	currents []string
	steps    []string
}

func (a *answers) NewPIN(int, int) (string, error) { return "", errors.New("pas de nouveau PIN ici") }
func (a *answers) CurrentPIN(retries int) (string, error) {
	if retries >= 0 {
		return "", errors.New("tries should be unknown")
	}
	if len(a.currents) == 0 {
		return "", errors.New("plus de PIN")
	}
	p := a.currents[0]
	a.currents = a.currents[1:]
	return p, nil
}
func (a *answers) Step(m string) { a.steps = append(a.steps, m) }

func TestEnrollTokenWindows(t *testing.T) {
	ctx := context.Background()

	// A wrong PIN, then the right one: the key is made at the second try.
	tok := &winToken{pin: "Zx81-Qw7"}
	res, err := EnrollToken(ctx, &fakeConsole{}, tok, "CODE", &answers{currents: []string{"Zx81-Qw0", "Zx81-Qw7"}})
	if err != nil || tok.keygens != 2 || tok.stored == nil || !tok.stored.Equal(res.Certificate) {
		t.Fatalf("enroll = %v, keygens %d", err, tok.keygens)
	}

	// Tries left unknown: two wrong PINs and it stops.
	tok = &winToken{pin: "Zx81-Qw7"}
	if _, err := EnrollToken(ctx, &fakeConsole{}, tok, "CODE", &answers{currents: []string{"a1b2c3d4", "a1b2c3d5", "Zx81-Qw7"}}); err == nil || tok.keygens != 2 {
		t.Fatalf("third try made: %v, keygens %d", err, tok.keygens)
	}

	// A weak PIN cannot be changed here: the user is told how.
	tok = &winToken{pin: "123456"}
	if _, err := EnrollToken(ctx, &fakeConsole{}, tok, "CODE", &answers{currents: []string{"123456"}}); err == nil ||
		!strings.Contains(err.Error(), "Ctrl+Alt+Suppr") || tok.keygens != 0 {
		t.Fatalf("weak PIN: %v, keygens %d", err, tok.keygens)
	}

	// A blocked PIN: nothing asked of the console.
	c := &fakeConsole{}
	if _, err := EnrollToken(ctx, c, &winToken{locked: true}, "CODE", &answers{}); !errors.Is(err, ErrPINLocked) || c.begun {
		t.Fatalf("locked: %v, begun %v", err, c.begun)
	}

	// The console fails after the key was made: the key is removed.
	tok = &winToken{pin: "Zx81-Qw7"}
	if _, err := EnrollToken(ctx, &fakeConsole{issueFails: true}, tok, "CODE", &answers{currents: []string{"Zx81-Qw7"}}); err == nil || !tok.discarded {
		t.Fatalf("issue failure: %v, discarded %v", err, tok.discarded)
	}
}
