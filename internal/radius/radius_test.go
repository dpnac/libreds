package radius

import (
	"slices"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/directory"
)

func TestCheckAddress(t *testing.T) {
	for _, tc := range []struct{ in, want, err string }{
		{"192.0.2.10", "192.0.2.10", ""},
		{" 192.0.2.10 ", "192.0.2.10", ""},
		{"::ffff:192.0.2.10", "192.0.2.10", ""},
		{"198.51.100.7/24", "198.51.100.0/24", ""},
		{"203.0.113.5/32", "203.0.113.5", ""},
		{"2001:db8::1", "", "ipv4_only"},
		{"2001:db8::1/64", "", "ipv4_only"},
		{"", "", "required"},
		{"0.0.0.0/0", "", "invalid"},
		{"fe80::1%eth0", "", "ipv4_only"},
		{"borne.entreprise.lan", "", "invalid"},
	} {
		fe := FieldErrors{}
		got := checkAddress(fe, tc.in)
		if fe["address"] != tc.err || (tc.err == "" && got != tc.want) {
			t.Errorf("checkAddress(%q) = %q, %q; want %q, %q", tc.in, got, fe["address"], tc.want, tc.err)
		}
	}
}

func TestValidSecret(t *testing.T) {
	for s, want := range map[string]bool{
		"Secret-Fictif-01":        true,
		"abcdefgh":                true,
		"abcdefg":                 false,
		strings.Repeat("a", 128):  true,
		strings.Repeat("a", 129):  false,
		"avec espace":             false,
		`guillemet"dedans`:        false,
		`barre\oblique`:           false,
		"accentué-secret":         false,
		"tab\tulation":            false,
		"!#%&'()*+,-./:;<=>?@[]^": true,
		"secret-${confdir}":       false,
		"dollar$dedans":           false,
	} {
		if got := validSecret(s); got != want {
			t.Errorf("validSecret(%q) = %v", s, got)
		}
	}
	for range 20 {
		s := newSecret()
		if len(s) != secretLen || !validSecret(s) || strings.ContainsAny(s, "0O1lI") {
			t.Fatalf("newSecret() = %q", s)
		}
	}
	if hint("Secret-Fictif-01") != "f-01" || hint("abc") != "" {
		t.Error("hint")
	}
}

func TestValidVLAN(t *testing.T) {
	for s, want := range map[string]bool{
		"": true, "1": true, "20": true, "4094": true, "4095": false, "0": false, "020": false,
		"invites": true, "VLAN_Wifi.2-b": true, "a b": false, "vlan/20": false, strings.Repeat("v", 33): false, "accès": false,
	} {
		if got := validVLAN(s); got != want {
			t.Errorf("validVLAN(%q) = %v", s, got)
		}
	}
}

func TestMemberIndex(t *testing.T) {
	dn := func(cn string) string { return "CN=" + cn + ",OU=Personnes,DC=entreprise,DC=lan" }
	user := func(login string, enabled bool) directory.User {
		return directory.User{Login: login, DN: dn(login), Enabled: enabled}
	}
	admin := user("Administrator", true)
	admin.Builtin = true
	users := []directory.User{user("Claire.Bernard", true), user("louis.petit", true), user("emma.moreau", false), user("hugo.roux", true), admin}
	groups := []directory.Group{
		{Name: "Wifi", DN: dn("Wifi"), Members: []string{strings.ToUpper(dn("Claire.Bernard")), dn("emma.moreau"), dn("Compta")}},
		{Name: "Compta", DN: dn("Compta"), Members: []string{dn("louis.petit"), dn("Wifi"), dn("Administrator")}},
		{Name: "Domain Users", DN: dn("Domain Users")},
		{Name: "Vide", DN: dn("Vide")},
	}
	members := memberIndex(users, groups)
	for _, tc := range []struct {
		groups []string
		want   []string
	}{
		{[]string{"wifi"}, []string{"claire.bernard", "louis.petit"}},
		{[]string{"Compta"}, []string{"claire.bernard", "louis.petit"}},
		{[]string{"Domain Users"}, []string{"claire.bernard", "hugo.roux", "louis.petit"}},
		{[]string{"Vide", "Inconnu"}, []string{}},
	} {
		if got := members(tc.groups); !slices.Equal(got, tc.want) {
			t.Errorf("members(%v) = %v, want %v", tc.groups, got, tc.want)
		}
	}
}

func TestServerNames(t *testing.T) {
	for _, tc := range []struct {
		host, domain string
		want         []string
	}{
		{"dc1", "Entreprise.LAN.", []string{"radius.entreprise.lan", "dc1.entreprise.lan"}},
		{"DC2.entreprise.lan", "entreprise.lan", []string{"radius.entreprise.lan", "dc2.entreprise.lan"}},
		{"", "entreprise.lan", []string{"radius.entreprise.lan"}},
		{"radius.entreprise.lan", "entreprise.lan", []string{"radius.entreprise.lan"}},
	} {
		if got := ServerNames(tc.host, tc.domain); !slices.Equal(got, tc.want) {
			t.Errorf("ServerNames(%q, %q) = %v", tc.host, tc.domain, got)
		}
	}
}

func TestClip(t *testing.T) {
	if clip("élève", 2) != "é" || clip("élève", 3) != "él" || clip("abc", 5) != "abc" {
		t.Error("clip")
	}
}
