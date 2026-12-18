package api

import (
	"context"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/piv"
	"github.com/dpnac/libreds/internal/piv/pivsim"
	"github.com/dpnac/libreds/internal/scenroll"
	"github.com/dpnac/libreds/internal/smartcard"
	"github.com/dpnac/libreds/internal/sshcli"
)

// prompter answers libreds-cli's questions.
type prompter struct {
	newPINs  []string
	current  string
	asked    int
	messages []string
}

func (p *prompter) NewPIN(int, int) (string, error) {
	if len(p.newPINs) == 0 {
		return "", errors.New("no more PINs")
	}
	pin := p.newPINs[0]
	p.newPINs = p.newPINs[1:]
	return pin, nil
}

func (p *prompter) CurrentPIN(int) (string, error) { p.asked++; return p.current, nil }
func (p *prompter) Step(msg string)                { p.messages = append(p.messages, msg) }

// failingIssue stops the enrollment after the card got its secrets.
type failingIssue struct{ scenroll.Console }

func (failingIssue) SmartcardIssue(context.Context, string, string) (sshcli.SmartcardIssued, error) {
	return sshcli.SmartcardIssued{}, errors.New("network down")
}

// TestSmartcardCLIEnroll runs libreds-cli's enrollment against the API
// with a simulated card: a card without serial number, its renewal, an
// enrollment cut short then started again, a card with unknown secrets.
func TestSmartcardCLIEnroll(t *testing.T) {
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	admin.must(200, "PUT", "/smartcards/settings", map[string]any{"enabled": true})
	ctx := context.Background()

	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Inès", "family_name": "Roche"})
	user := cu["user"].(map[string]any)
	uid, login := user["id"].(string), user["login"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })

	console, err := sshcli.New(env.srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	console.HTTP = env.srv.Client()
	code := func(renew string) string {
		body := map[string]any{}
		if renew != "" {
			body["renew_card"] = renew
		}
		return admin.must(201, "POST", "/users/"+uid+"/smartcards/enrollments", body)["code"].(string)
	}

	// A factory card without serial number: CHUID written, secrets
	// replaced, PIN chosen (a too simple one refused first).
	sim := pivsim.New(false, pivsim.TDES)
	card, err := piv.New(sim)
	if err != nil {
		t.Fatal(err)
	}
	card.Reader = "Lecteur PIV 00 00"
	p := &prompter{newPINs: []string{"111111", "48151623"}}
	res, err := scenroll.Enroll(ctx, console, card, code(""), p)
	if err != nil {
		t.Fatalf("enroll: %v (%v)", err, p.messages)
	}
	if res.Login != login || res.Renewal || smartcard.CertUPN(res.Certificate) == "" {
		t.Fatalf("result = %+v", res)
	}
	if sim.PIN != "48151623" || sim.PUK == piv.DefaultPUK || sim.ManagementKeyIsDefault() {
		t.Fatalf("card secrets: PIN %q, PUK default %v, management key default %v", sim.PIN, sim.PUK == piv.DefaultPUK, sim.ManagementKeyIsDefault())
	}
	got, err := card.Certificate()
	if err != nil || got == nil || !got.Equal(res.Certificate) {
		t.Fatalf("certificate on the card: %v", err)
	}
	if !res.Certificate.PublicKey.(*rsa.PublicKey).Equal(&sim.Keys[piv.SlotAuthenticate].PublicKey) {
		t.Fatal("certificate of another key")
	}
	guid, _ := card.GUID()
	cards := admin.must(200, "GET", "/users/"+uid+"/smartcards", nil)["cards"].([]any)
	first := cards[0].(map[string]any)
	if len(cards) != 1 || first["card_serial"] != guid || first["card_model"] != "Lecteur PIV" || first["status"] != "active" {
		t.Fatalf("cards = %v (guid %s)", cards, guid)
	}
	for _, m := range p.messages {
		if strings.Contains(m, sim.PUK) {
			t.Fatal("PUK shown to the user")
		}
	}
	_ = card.Close()

	// Renewal: the current PIN, a new key, the former certificate
	// superseded; the PIN and PUK are kept.
	card, _ = piv.New(sim)
	oldKey := sim.Keys[piv.SlotAuthenticate]
	puk := sim.PUK
	p = &prompter{current: "48151623"}
	res2, err := scenroll.Enroll(ctx, console, card, code(first["id"].(string)), p)
	if err != nil {
		t.Fatalf("renewal: %v (%v)", err, p.messages)
	}
	if !res2.Renewal || p.asked != 1 || sim.PIN != "48151623" || sim.PUK != puk || sim.Keys[piv.SlotAuthenticate] == oldKey ||
		res2.Certificate.SerialNumber.Cmp(res.Certificate.SerialNumber) == 0 {
		t.Fatalf("renewal result = %+v (asked %d)", res2, p.asked)
	}
	_ = card.Close()

	// A wrong PIN on renewal: stops while a try is left.
	card, _ = piv.New(sim)
	p = &prompter{current: "99999999"}
	if _, err := scenroll.Enroll(ctx, console, card, code(first["id"].(string)), p); err == nil || !strings.Contains(err.Error(), "un essai") {
		t.Fatalf("wrong PIN: %v", err)
	}
	if sim.PINTries != 1 {
		t.Fatalf("PIN tries left = %d", sim.PINTries)
	}
	sim.PINTries = 3
	_ = card.Close()

	// A YubiKey (AES-192) whose enrollment stops after the secrets were
	// set: the next code gets the same secrets and finishes.
	yk := pivsim.New(true, pivsim.AES192)
	yk.Serial = 31415926
	card, _ = piv.New(yk)
	p = &prompter{newPINs: []string{"27182818"}}
	if _, err := scenroll.Enroll(ctx, failingIssue{console}, card, code(""), p); err == nil {
		t.Fatal("enrollment without a certificate")
	}
	if yk.ManagementKeyIsDefault() || yk.PUK == piv.DefaultPUK {
		t.Fatal("secrets not set before the request")
	}
	_ = card.Close()
	card, _ = piv.New(yk)
	p = &prompter{newPINs: []string{"16180339"}}
	if _, err := scenroll.Enroll(ctx, console, card, code(""), p); err != nil {
		t.Fatalf("enrollment again: %v (%v)", err, p.messages)
	}
	if yk.PIN != "16180339" || yk.PUKTries != 3 {
		t.Fatalf("card after the second enrollment: PIN %q, PUK tries %d", yk.PIN, yk.PUKTries)
	}
	_ = card.Close()

	// A card with secrets LibreDS does not know: reset asked, nothing
	// spent on the console but the code.
	foreign := pivsim.New(true, pivsim.TDES)
	foreign.Serial = 27182818
	foreign.MgmtKey = []byte(strings.Repeat("x", 24))
	card, _ = piv.New(foreign)
	if _, err := scenroll.Enroll(ctx, console, card, code(""), &prompter{}); !errors.Is(err, scenroll.ErrResetCard) {
		t.Fatalf("foreign card: %v", err)
	}
	if foreign.PUKTries != 3 {
		t.Fatal("PUK tries spent")
	}

	// A card that cannot change its management key is left untouched.
	fixed := pivsim.New(false, pivsim.TDES)
	fixed.NoSetManagementKey = true
	card, _ = piv.New(fixed)
	if _, err := scenroll.Enroll(ctx, console, card, code(""), &prompter{newPINs: []string{"27182818"}}); err == nil || !strings.Contains(err.Error(), "ne permet pas") {
		t.Fatalf("card without management key change: %v", err)
	}
	if fixed.PUK != piv.DefaultPUK || fixed.PIN != piv.DefaultPIN || !fixed.ManagementKeyIsDefault() {
		t.Fatal("card changed")
	}

	// The same card twice: refused by the console.
	card, _ = piv.New(yk)
	if _, err := scenroll.Enroll(ctx, console, card, code(""), &prompter{}); err == nil || !strings.Contains(err.Error(), "déjà enregistrée") {
		t.Fatalf("card enrolled twice: %v", err)
	}
	// Listed: the two enrolled cards (the unfinished enrollment of the
	// second one dropped), the two refused ones while their codes live.
	all := admin.must(200, "GET", "/users/"+uid+"/smartcards", nil)["cards"].([]any)
	status := map[string]int{}
	for _, c := range all {
		status[c.(map[string]any)["status"].(string)]++
	}
	if status["active"] != 2 || status["pending"] != 2 || len(all) != 4 {
		t.Fatalf("cards = %v", status)
	}
}

func TestCheckPIN(t *testing.T) {
	for pin, ok := range map[string]bool{"48151623": true, "a1b2c3": true, "123456": false, "12345678": false, "111111": false,
		"654321": false, "abcdef": false, "12345": false, "123456789": false, "48151é": false} {
		if err := scenroll.CheckPIN(pin); (err == nil) != ok {
			t.Errorf("CheckPIN(%q) = %v", pin, err)
		}
	}
}
