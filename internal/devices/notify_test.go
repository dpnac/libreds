package devices

import (
	"testing"

	"github.com/dpnac/libreds/internal/agentproto"
)

func TestNotifyState(t *testing.T) {
	for _, c := range []struct{ cur, rev, err, want string }{
		{"", "", "", ""},
		{"", "r1", "", notifyDone},
		{"", "", agentproto.RestartRequired, ""},
		{"", "", "join: " + agentproto.RestartRequired, ""},
		{"", "", "boom", notifyError},
		{"", "r1", "boom", notifyError},
		{notifyError, "", "boom", notifyError},
		{notifyError, "r1", "", notifyDone},
		{notifyDone, "", "boom", notifyDone},
	} {
		if got := notifyState(c.cur, c.rev, c.err); got != c.want {
			t.Errorf("notifyState(%q, %q, %q) = %q, want %q", c.cur, c.rev, c.err, got, c.want)
		}
	}
}

func TestParentDN(t *testing.T) {
	for dn, want := range map[string]string{
		`CN=pc1,OU=Postes,DC=entreprise,DC=lan`:     `OU=Postes,DC=entreprise,DC=lan`,
		`CN=a\,b,CN=Computers,DC=entreprise,DC=lan`: `CN=Computers,DC=entreprise,DC=lan`,
		`DC=lan`: ``,
	} {
		if got := parentDN(dn); got != want {
			t.Errorf("parentDN(%q) = %q", dn, got)
		}
	}
}

func TestCleanNotifyEmail(t *testing.T) {
	for in, ok := range map[string]bool{"": true, " it@entreprise.fr ": true, "x": false, "A <a@entreprise.fr>": false, "a@entreprise.fr,b@entreprise.fr": false} {
		fe := FieldErrors{}
		cleanNotifyEmail(in, fe)
		if (len(fe) == 0) != ok {
			t.Errorf("%q: %v", in, fe)
		}
	}
}
