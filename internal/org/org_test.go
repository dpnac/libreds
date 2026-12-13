package org

import "testing"

func TestFormatLogin(t *testing.T) {
	// Fictitious names only.
	want := map[string]string{
		"p.nom": "j.dupont", "pnom": "jdupont", "prenom.nom": "jean.dupont", "prenom_nom": "jean_dupont",
		"prenom-nom": "jean-dupont", "prenom": "jean", "nom.prenom": "dupont.jean", "nom.p": "dupont.j", "nomp": "dupontj",
	}
	if len(want) != len(LoginFormats) {
		t.Fatalf("test covers %d formats, %d defined", len(want), len(LoginFormats))
	}
	for _, f := range LoginFormats {
		if got := FormatLogin(f, "Jean", "Dupont"); got != want[f] {
			t.Errorf("FormatLogin(%q) = %q, want %q", f, got, want[f])
		}
	}
	if got := FormatLogin("p.nom", "Élodie", "Le Gall-Müller"); got != "e.legallmuller" {
		t.Errorf("accents and separators: %q", got)
	}
	if got := FormatLogin("p.nom", "", ""); got != "" {
		t.Errorf("empty names: %q", got)
	}
}

func TestDerivedNames(t *testing.T) {
	if got := NetBIOSName("entreprise.lan"); got != "ENTREPRISE" {
		t.Errorf("NetBIOSName = %q", got)
	}
	if got := NetBIOSName("un-nom-beaucoup-trop-long.lan"); got != "UN-NOM-BEAUCOUP" {
		t.Errorf("NetBIOSName (long) = %q", got)
	}
	if got := Realm("entreprise.lan"); got != "ENTREPRISE.LAN" {
		t.Errorf("Realm = %q", got)
	}
	if got := MailAddress("Jean", "Dupont", "entreprise.fr"); got != "jean.dupont@entreprise.fr" {
		t.Errorf("MailAddress = %q", got)
	}
}

func TestValidate(t *testing.T) {
	o := Organization{Name: " Entreprise ", ADDomain: "Entreprise.LAN", MailDomain: "entreprise.fr"}
	o.Normalize()
	if o.ADDomain != "entreprise.lan" || o.LoginFormat != DefaultLoginFormat || o.NetBIOSName != "ENTREPRISE" {
		t.Fatalf("normalised = %+v", o)
	}
	dcs := NormalizeControllers([]DomainController{
		{Role: "primary", Hostname: "DC1", Address: "10.0.0.10"},
		{Role: "replica", Hostname: "dc2", Address: "fd00::11"},
	})
	if err := Validate(o, dcs); err != nil {
		t.Fatalf("valid input rejected: %v", err)
	}
	tests := []struct {
		name  string
		dcs   []DomainController
		field string
	}{
		{"no primary", []DomainController{{Role: "replica", Hostname: "dc2", Address: "10.0.0.11"}}, "controllers"},
		{"loopback", []DomainController{{Role: "primary", Hostname: "dc1", Address: "127.0.0.1"}}, "controllers[0].address"},
		{"bad ip", []DomainController{{Role: "primary", Hostname: "dc1", Address: "10.0.0.300"}}, "controllers[0].address"},
		{"same host", []DomainController{
			{Role: "primary", Hostname: "dc1", Address: "10.0.0.10"}, {Role: "replica", Hostname: "dc1", Address: "10.0.0.11"},
		}, "controllers[1].hostname"},
		{"two replicas", []DomainController{
			{Role: "primary", Hostname: "dc1", Address: "10.0.0.10"}, {Role: "replica", Hostname: "dc2", Address: "10.0.0.11"},
			{Role: "replica", Hostname: "dc3", Address: "10.0.0.12"},
		}, "controllers"},
	}
	for _, tt := range tests {
		err := Validate(o, NormalizeControllers(tt.dcs))
		fe, ok := err.(FieldErrors) //nolint:errorlint // Validate returns FieldErrors itself.
		if !ok || fe[tt.field] == "" {
			t.Errorf("%s: err = %v, want field %s", tt.name, err, tt.field)
		}
	}
}
