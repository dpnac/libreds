package dirsvc

import (
	"testing"

	"github.com/dpnac/libreds/internal/directory"
)

func TestMailboxLogin(t *testing.T) {
	for in, want := range map[string]string{
		"contact@entreprise.fr":                     "contact",
		"Service.Client@entreprise.fr":              "service.client",
		"compta+factures@entreprise.fr":             "compta.factures",
		"-accueil-@entreprise.fr":                   "accueil",
		"une.adresse.vraiment.longue@entreprise.fr": "une.adresse.vraiment",
		"une-adresse-longue.....x@entreprise.fr":    "une-adresse-longue",
		"@entreprise.fr":                            "boite",
		"___@entreprise.fr":                         "boite",
	} {
		if got := mailboxLogin(in); got != want {
			t.Errorf("mailboxLogin(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsShared(t *testing.T) {
	ou := "OU=Boîtes partagées,DC=entreprise,DC=lan"
	box := directory.User{OU: "ou=boîtes partagées,dc=entreprise,dc=lan"}
	if !isShared(box, ou) {
		t.Fatal("disabled account in the OU not shared")
	}
	if isShared(box, "") {
		t.Fatal("shared without an OU")
	}
	enabled := box
	enabled.Enabled = true
	if isShared(enabled, ou) {
		t.Fatal("enabled account taken for a shared mailbox")
	}
	below := directory.User{OU: "OU=Archives," + ou}
	if isShared(below, ou) {
		t.Fatal("account in a child OU taken for a shared mailbox")
	}
}
