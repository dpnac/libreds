package dirsvc

import (
	"context"
	"regexp"
	"testing"

	"github.com/dpnac/libreds/internal/org"
)

func TestTemporaryPassword(t *testing.T) {
	re := regexp.MustCompile(`^[A-Za-z2-9]{4}-[A-Za-z2-9]{4}-[A-Za-z2-9]{4}$`)
	seen := map[string]bool{}
	for range 200 {
		p := TemporaryPassword()
		if !re.MatchString(p) || regexp.MustCompile(`[0O1lI]`).MatchString(p) {
			t.Fatalf("password %q", p)
		}
		if seen[p] {
			t.Fatalf("repeated password %q", p)
		}
		seen[p] = true
	}
}

func TestMailLocal(t *testing.T) {
	for in, want := range map[string]string{
		"Équipe Paris":        "equipe-paris",
		"Direction / Achats":  "direction-achats",
		"  Comptabilité  ":    "comptabilite",
		"Support_N2":          "support_n2",
		"--":                  "",
		"Groupe 2026 (Lyon)!": "groupe-2026-lyon",
	} {
		if got := mailLocal(in); got != want {
			t.Errorf("mailLocal(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseImport(t *testing.T) {
	us, lines, err := ParseImport("\uFEFFprénom;nom;ou\nJean;Dupont;Comptabilité\n\nMarie;Martin\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(us) != 2 || us[0].GivenName != "Jean" || us[0].OU != "Comptabilité" || us[1].FamilyName != "Martin" || us[1].OU != "" {
		t.Fatalf("users = %+v", us)
	}
	if lines[0] != 2 || lines[1] != 4 {
		t.Fatalf("lines = %v", lines)
	}
	if us, _, err := ParseImport("Jean,Dupont,Ventes\n"); err != nil || us[0].OU != "Ventes" {
		t.Fatalf("comma CSV = %+v, %v", us, err)
	}
	if _, _, err := ParseImport(" \n"); err == nil {
		t.Fatal("empty CSV accepted")
	}
}

// fakeDir answers LoginTaken / AddressTaken from fixed sets.
type fakeDir struct {
	Connector
	logins, addrs map[string]bool
}

func (f fakeDir) LoginTaken(_ context.Context, l string) (bool, error)   { return f.logins[l], nil }
func (f fakeDir) AddressTaken(_ context.Context, a string) (bool, error) { return f.addrs[a], nil }

func TestPropose(t *testing.T) {
	o := org.Organization{LoginFormat: "p.nom", MailDomain: "entreprise.fr"}
	d := fakeDir{
		logins: map[string]bool{"j.dupont": true},
		addrs:  map[string]bool{"marie.martin@entreprise.fr": true},
	}
	ctx := context.Background()
	cases := []struct{ given, family, login, wantLogin, wantMail string }{
		{"Jean", "Dupont", "", "j.dupont2", "jean.dupont2@entreprise.fr"},
		{"Marie", "Martin", "", "m.martin2", "marie.martin2@entreprise.fr"},
		{"Élise", "Moreau", "", "e.moreau", "elise.moreau@entreprise.fr"},
		{"Jean", "Delacroix-Montgolfier", "", "j.delacroixmontgolfi", "jean.delacroixmontgolfier@entreprise.fr"},
		{"Jean", "Dupont", "jdupont", "jdupont", "jean.dupont@entreprise.fr"},
	}
	for _, c := range cases {
		id, err := propose(ctx, d, o, c.given, c.family, c.login)
		if err != nil || id.Login != c.wantLogin || id.Mail != c.wantMail || id.UPN != c.wantLogin+"@entreprise.fr" {
			t.Errorf("propose(%s %s) = %+v, %v", c.given, c.family, id, err)
		}
	}
	// An explicit login is never changed.
	if _, err := propose(ctx, d, o, "Jean", "Dupont", "j.dupont"); err == nil {
		t.Fatal("taken explicit login accepted")
	}
}
