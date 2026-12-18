//go:build linux && (amd64 || arm64)

package api

import (
	"context"
	"errors"
	"testing"

	"github.com/dpnac/libreds/internal/p11"
	"github.com/dpnac/libreds/internal/p11/p11test"
	"github.com/dpnac/libreds/internal/scenroll"
	"github.com/dpnac/libreds/internal/sshcli"
)

// tokenPrompter gives the PINs typed in turn.
type tokenPrompter struct {
	prompter
	currents []string
}

func (p *tokenPrompter) CurrentPIN(int) (string, error) {
	p.asked++
	if len(p.currents) == 0 {
		return "", errors.New("no more PINs")
	}
	pin := p.currents[0]
	p.currents = p.currents[1:]
	return pin, nil
}

// renamed is a token another middleware names differently.
type renamed struct{ scenroll.Token }

func (r renamed) Describe() (string, string, string) { return "{autre-nom}", "Token USB", "" }

// TestSmartcardTokenEnroll runs libreds-cli's enrollment of a token
// (SoftHSM through PKCS#11) against the API: factory PIN replaced, key
// made on the token, renewal under another name.
func TestSmartcardTokenEnroll(t *testing.T) {
	p11test.Token(t, "Token de test", "1234567890")
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	admin.must(200, "PUT", "/smartcards/settings", map[string]any{"enabled": true})
	ctx := context.Background()

	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Léa", "family_name": "Garnier"})
	uid := cu["user"].(map[string]any)["id"].(string)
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
	open := func() (*p11.Module, *p11.Token) {
		t.Helper()
		m, err := p11.Load(p11test.Module)
		if err != nil {
			t.Fatal(err)
		}
		s, err := m.Find("")
		if err != nil {
			t.Fatal(err)
		}
		tok, err := m.Open(s)
		if err != nil {
			t.Fatal(err)
		}
		return m, tok
	}

	// New token: a wrong PIN, then the factory one, replaced (a too
	// simple new one refused first).
	m, tok := open()
	p := &tokenPrompter{currents: []string{"0000000000", "1234567890"}, prompter: prompter{newPINs: []string{"111111", "48151623"}}}
	res, err := scenroll.EnrollToken(ctx, console, tok, code(""), p)
	if err != nil {
		t.Fatalf("enroll: %v (%v)", err, p.messages)
	}
	if got, err := tok.Certificate(); err != nil || got == nil || !got.Equal(res.Certificate) {
		t.Fatalf("certificate on the token: %v", err)
	}
	if err := tok.Login("48151623"); err != nil {
		t.Fatalf("new PIN: %v", err)
	}
	serial, _, _ := tok.Describe()
	_ = tok.Close()
	_ = m.Close()
	cards := admin.must(200, "GET", "/users/"+uid+"/smartcards", nil)["cards"].([]any)
	first := cards[0].(map[string]any)
	if len(cards) != 1 || first["card_kind"] != "token" || first["card_serial"] != serial || first["status"] != "active" {
		t.Fatalf("cards = %v", cards)
	}

	// Renewal through a middleware that names the token differently: it
	// is recognized by its certificate; the PIN is kept.
	m, tok = open()
	p = &tokenPrompter{currents: []string{"48151623"}}
	res2, err := scenroll.EnrollToken(ctx, console, renamed{tok}, code(first["id"].(string)), p)
	if err != nil || !res2.Renewal || res2.Certificate.SerialNumber.Cmp(res.Certificate.SerialNumber) == 0 {
		t.Fatalf("renewal: %v (%v)", err, p.messages)
	}
	if got, err := tok.Certificate(); err != nil || !got.Equal(res2.Certificate) {
		t.Fatalf("certificate after renewal: %v", err)
	}
	if err := tok.Login("48151623"); err != nil {
		t.Fatalf("PIN after renewal: %v", err)
	}
	_ = tok.Close()
	_ = m.Close()

	// Enrolled twice: refused, the token untouched.
	m, tok = open()
	defer m.Close()   //nolint:errcheck // test.
	defer tok.Close() //nolint:errcheck // test.
	p = &tokenPrompter{currents: []string{"48151623"}}
	if _, err := scenroll.EnrollToken(ctx, console, tok, code(""), p); err == nil {
		t.Fatal("token enrolled twice")
	}
	if p.asked != 0 {
		t.Fatal("PIN asked for a refused enrollment")
	}
}
