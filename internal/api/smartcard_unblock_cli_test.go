package api

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/piv"
	"github.com/dpnac/libreds/internal/piv/pivsim"
	"github.com/dpnac/libreds/internal/scenroll"
	"github.com/dpnac/libreds/internal/sshcli"
)

// failingFinish loses the confirmation after the card got its new PUK.
type failingFinish struct{ *sshcli.Client }

func (failingFinish) SmartcardUnblockFinish(context.Context, string) error {
	return errors.New("network down")
}

// TestSmartcardCLIUnblock runs libreds-cli's PIN unblock against the API
// with a simulated card: a blocked PIN, a confirmation lost after the new
// PUK was set, another card, a blocked PUK.
func TestSmartcardCLIUnblock(t *testing.T) {
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	admin.must(200, "PUT", "/smartcards/settings", map[string]any{"enabled": true})
	ctx := context.Background()

	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Noé", "family_name": "Faure"})
	user := cu["user"].(map[string]any)
	uid, login := user["id"].(string), user["login"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })

	console, err := sshcli.New(env.srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	console.HTTP = env.srv.Client()

	sim := pivsim.New(true, pivsim.AES192)
	sim.Serial = 31415926
	card, _ := piv.New(sim)
	enrollCode := admin.must(201, "POST", "/users/"+uid+"/smartcards/enrollments", nil)["code"].(string)
	if _, err := scenroll.Enroll(ctx, console, card, enrollCode, &prompter{newPINs: []string{"48151623"}}); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	_ = card.Close()
	cardID := admin.must(200, "GET", "/users/"+uid+"/smartcards", nil)["cards"].([]any)[0].(map[string]any)["id"].(string)
	code := func() string {
		return admin.must(201, "POST", "/smartcards/"+cardID+"/unblock", nil)["code"].(string)
	}
	pukNext := func() bool {
		var next bool
		if err := env.pool.QueryRow(ctx, `SELECT puk_next IS NOT NULL FROM smartcards WHERE id = $1`, cardID).Scan(&next); err != nil {
			t.Fatal(err)
		}
		return next
	}

	// The PIN is blocked: a new one (a too simple one refused first), the
	// PUK replaced, the console told.
	sim.PINTries = 0
	firstPUK := sim.PUK
	card, _ = piv.New(sim)
	p := &prompter{newPINs: []string{"111111", "24681357"}}
	res, err := scenroll.Unblock(ctx, console, card, code(), p)
	if err != nil || !res.Confirmed || res.Login != login {
		t.Fatalf("unblock: %+v, %v (%v)", res, err, p.messages)
	}
	if sim.PIN != "24681357" || sim.PINTries != 3 || sim.PUK == firstPUK || len(sim.PUK) != 8 || sim.PUKTries != 3 || pukNext() {
		t.Fatalf("card after unblock: PIN %q tries %d, PUK changed %v, PUK tries %d", sim.PIN, sim.PINTries, sim.PUK != firstPUK, sim.PUKTries)
	}
	for _, m := range p.messages {
		if strings.Contains(m, sim.PUK) || strings.Contains(m, firstPUK) {
			t.Fatal("PUK shown to the user")
		}
	}
	if err := card.VerifyPIN("24681357"); err != nil {
		t.Fatalf("new PIN: %v", err)
	}
	_ = card.Close()

	// The confirmation is lost after the new PUK was set: the card works,
	// and the next unblock finds which PUK the card holds.
	secondPUK := sim.PUK
	card, _ = piv.New(sim)
	res, err = scenroll.Unblock(ctx, failingFinish{console}, card, code(), &prompter{newPINs: []string{"13572468"}})
	if err != nil || res.Confirmed || res.ConfirmError == nil {
		t.Fatalf("unblock without confirmation: %+v, %v", res, err)
	}
	if sim.PIN != "13572468" || sim.PUK == secondPUK || !pukNext() {
		t.Fatal("card not unblocked")
	}
	thirdPUK := sim.PUK
	_ = card.Close()
	card, _ = piv.New(sim)
	res, err = scenroll.Unblock(ctx, console, card, code(), &prompter{newPINs: []string{"97531864"}})
	if err != nil || !res.Confirmed {
		t.Fatalf("unblock after a lost confirmation: %+v, %v", res, err)
	}
	if sim.PIN != "97531864" || sim.PUK != thirdPUK || sim.PUKTries != 3 || pukNext() {
		t.Fatalf("card: PIN %q, PUK kept %v, PUK tries %d", sim.PIN, sim.PUK == thirdPUK, sim.PUKTries)
	}
	_ = card.Close()

	// Another card: refused before any PUK is tried.
	other := pivsim.New(true, pivsim.TDES)
	other.Serial = 27182818
	card, _ = piv.New(other)
	if _, err := scenroll.Unblock(ctx, console, card, code(), &prompter{newPINs: []string{"24681357"}}); err == nil ||
		!strings.Contains(err.Error(), "pas la carte") || other.PUKTries != 3 {
		t.Fatalf("other card: %v", err)
	}
	_ = card.Close()

	// A blocked PUK: reset and new enrollment needed.
	sim.PUKTries = 0
	card, _ = piv.New(sim)
	if _, err := scenroll.Unblock(ctx, console, card, code(), &prompter{newPINs: []string{"24681357"}}); !errors.Is(err, scenroll.ErrPUKBlocked) {
		t.Fatalf("blocked PUK: %v", err)
	}
	_ = card.Close()

	// The console knows the card's PUK.
	sim.PUKTries = 3
	b := env.client().must(200, "POST", "/smartcards/unblock/begin", map[string]any{"code": code(), "serial": "31415926"})
	if b["puk"] != sim.PUK {
		t.Fatal("console and card disagree on the PUK")
	}
}
