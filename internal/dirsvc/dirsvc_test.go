package dirsvc

import (
	"context"
	"regexp"
	"slices"
	"testing"

	"github.com/dpnac/libreds/internal/directory"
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

func TestTemporaryPasswordLength(t *testing.T) {
	for minLength, want := range map[int]int{0: 14, 14: 14, 15: 19, 16: 19, 20: 24, 24: 24, 64: 64} {
		if p := temporaryPassword(minLength); len(p) != want {
			t.Errorf("temporaryPassword(%d) = %q, length %d, want %d", minLength, p, len(p), want)
		}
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

func TestNormalizeDNS(t *testing.T) {
	zone := "entreprise.lan"
	cases := []struct {
		in   DNSInput
		want directory.DNSRecord
	}{
		{DNSInput{Name: "SRV-Web-01", Type: "a", Value: " 10.0.1.30 "}, directory.DNSRecord{Name: "srv-web-01", Type: "A", Value: "10.0.1.30"}},
		{DNSInput{Name: "intranet.entreprise.lan.", Type: "CNAME", Value: "srv-web-01"}, directory.DNSRecord{Name: "intranet", Type: "CNAME", Value: "srv-web-01.entreprise.lan"}},
		{DNSInput{Name: "@", Type: "MX", Value: "10 mail.entreprise.fr."}, directory.DNSRecord{Name: "@", Type: "MX", Value: "10 mail.entreprise.fr"}},
		{DNSInput{Name: "_https._tcp", Type: "SRV", Value: "0 5 443 srv-web-01", TTL: 300}, directory.DNSRecord{Name: "_https._tcp", Type: "SRV", Value: "0 5 443 srv-web-01.entreprise.lan", TTL: 300}},
		{DNSInput{Name: "*.apps", Type: "A", Value: "10.0.1.31"}, directory.DNSRecord{Name: "*.apps", Type: "A", Value: "10.0.1.31"}},
	}
	for _, c := range cases {
		got, err := normalize(c.in, zone)
		if err != nil || got != c.want {
			t.Errorf("normalize(%+v) = %+v, %v", c.in, got, err)
		}
	}
	for _, bad := range []DNSInput{
		{Name: "srv web", Type: "A", Value: "10.0.0.1"},
		{Name: "a.*", Type: "A", Value: "10.0.0.1"},
		{Name: "@", Type: "CNAME", Value: "srv"},
		{Name: "srv", Type: "SOA", Value: "x"},
		{Name: "srv", Type: "A", Value: ""},
		{Name: "srv", Type: "A", Value: "10.0.0.1", TTL: 10_000_000},
	} {
		if _, err := normalize(bad, zone); err == nil {
			t.Errorf("normalize(%+v) accepted", bad)
		}
	}
}

func TestClassifyDNS(t *testing.T) {
	rs := classify([]directory.DNSRecord{
		{Name: "@", Type: "SOA", Value: "dc1.entreprise.lan hostmaster.entreprise.lan 1 900 600 86400 3600"},
		{Name: "_ldap._tcp", Type: "SRV", Value: "0 100 389 dc1.entreprise.lan"},
		{Name: "dc1", Type: "A", Value: "10.0.0.10"},
		{Name: "gc._msdcs", Type: "A", Value: "10.0.0.10"},
		{Name: "pc-042", Type: "A", Value: "10.0.0.42", Dynamic: true},
		{Name: "srv-web-01", Type: "A", Value: "10.0.1.30"},
	}, "entreprise.lan")
	want := []string{OriginSamba, OriginSamba, OriginSamba, OriginSamba, OriginDynamic, OriginManual}
	for i, r := range rs {
		if r.Origin != want[i] || r.ID == "" {
			t.Errorf("%s: origin %s, want %s", r.Name, r.Origin, want[i])
		}
	}
}

func TestCleanAliases(t *testing.T) {
	for a, want := range map[string]bool{
		"compta@entreprise.fr": true, "a.b-c+d@sous.entreprise.fr": true,
		"compta": false, "compta@entreprise": false, "a..b@entreprise.fr": false, ".a@entreprise.fr": false,
		"a b@entreprise.fr": false, "a@-entreprise.fr": false, "Jean <j@entreprise.fr>": false, "a@b@entreprise.fr": false,
	} {
		if validAddress(a) != want {
			t.Errorf("validAddress(%q) = %v", a, !want)
		}
	}
	fe := FieldErrors{}
	out, pos := cleanAliases([]string{" B@Entreprise.fr", "", "a@entreprise.fr", "b@entreprise.fr", "faux", "c@entreprise.fr"}, "a@entreprise.fr", fe)
	if !slices.Equal(out, []string{"b@entreprise.fr", "c@entreprise.fr"}) || !slices.Equal(pos, []int{0, 5}) || fe["aliases.4"] != "invalid" || len(fe) != 1 {
		t.Fatalf("cleanAliases = %v %v %v", out, pos, fe)
	}
}
