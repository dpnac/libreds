package samba

import (
	"slices"
	"testing"
)

func TestProxyAddresses(t *testing.T) {
	cases := []struct {
		name    string
		current []string
		mail    string
		aliases []string
		want    []string
	}{
		{"aliases", nil, "a@entreprise.fr", []string{"b@entreprise.fr"}, []string{"SMTP:a@entreprise.fr", "smtp:b@entreprise.fr"}},
		{"none", nil, "a@entreprise.fr", nil, []string{}},
		{"other systems kept", []string{"X500:/o=Test", "SMTP:old@entreprise.fr", "smtp:b@entreprise.fr"}, "a@entreprise.fr", nil,
			[]string{"X500:/o=Test", "SMTP:a@entreprise.fr"}},
		{"no primary address", []string{"smtp:b@entreprise.fr", "SIP:a@entreprise.fr"}, "", []string{"b@entreprise.fr"}, []string{"SIP:a@entreprise.fr"}},
	}
	for _, c := range cases {
		if got := proxyAddresses(c.current, c.mail, c.aliases); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
