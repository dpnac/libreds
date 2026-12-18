package linuxagent

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/agent"
)

// debianHosts is /etc/hosts of a machine cloned from a template: the
// template's name is still on 127.0.1.1.
const debianHosts = `127.0.0.1	localhost
127.0.1.1	SRV-MODELE.example.local	SRV-MODELE

# The following lines are desirable for IPv6 capable hosts
::1     localhost ip6-localhost ip6-loopback
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
`

func TestHostsFile(t *testing.T) {
	const ours = "127.0.1.1\tsrv-web1.example.test srv-web1\t# libreds-agent"
	for _, tc := range []struct {
		name, cur, want string
	}{
		{"cloned template", debianHosts, strings.Replace(debianHosts, "127.0.1.1\tSRV-MODELE.example.local\tSRV-MODELE", ours, 1)},
		{"short name only", "127.0.0.1 localhost\n127.0.1.1 srv-web1\n", "127.0.0.1 localhost\n" + ours + "\n"},
		{"already there", "127.0.0.1 localhost\n127.0.1.1 SRV-WEB1.example.test srv-web1\n", "127.0.0.1 localhost\n127.0.1.1 SRV-WEB1.example.test srv-web1\n"},
		{"on its address", "127.0.0.1 localhost\n192.0.2.30 srv-web1.example.test srv-web1\n", "127.0.0.1 localhost\n192.0.2.30 srv-web1.example.test srv-web1\n"},
		{"no 127.0.1.1 (Red Hat)", "127.0.0.1 localhost localhost.localdomain\n::1 localhost6\n", "127.0.0.1 localhost localhost.localdomain\n" + ours + "\n::1 localhost6\n"},
		{"no trailing newline", "127.0.0.1 localhost", "127.0.0.1 localhost\n" + ours + "\n"},
		{"empty", "", "127.0.0.1\tlocalhost\n" + ours + "\n"},
		{"only a comment names it", "127.0.0.1 localhost # srv-web1.example.test\n", "127.0.0.1 localhost # srv-web1.example.test\n" + ours + "\n"},
		{"two 127.0.1.1 lines", "127.0.1.1 a.example.local a\n127.0.0.1 localhost\n127.0.1.1 b\n", ours + "\n127.0.0.1 localhost\n"},
		{"user entries kept", "127.0.0.1 localhost\n203.0.113.7 vpn.example.test\n", "127.0.0.1 localhost\n" + ours + "\n203.0.113.7 vpn.example.test\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := HostsFile(tc.cur, "srv-web1.example.test", "srv-web1")
			if got != tc.want {
				t.Errorf("got\n%s\nwant\n%s", got, tc.want)
			}
			if again := HostsFile(got, "srv-web1.example.test", "srv-web1"); again != got {
				t.Errorf("not stable:\n%s", again)
			}
		})
	}
}

func TestApplyHosts(t *testing.T) {
	r := &fakeRunner{}
	a := newTestAgent(t, r)
	if err := os.MkdirAll(a.path("/etc/sssd"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.path(hostsFile), []byte(debianHosts), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(context.Background(), &agent.State{}, testPolicy, true); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(a.path(hostsFile))
	if !strings.Contains(string(got), "127.0.1.1\tsrv-web1.example.test srv-web1\t# libreds-agent\n") || strings.Contains(string(got), "SRV-MODELE") {
		t.Errorf("hosts:\n%s", got)
	}
	if orig, _ := os.ReadFile(a.path(hostsFile + origSuffix)); string(orig) != debianHosts {
		t.Errorf("orig:\n%s", orig)
	}
	if st, _ := os.Stat(a.path(hostsFile)); st.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", st.Mode())
	}
	// A user's line added later is kept, and nothing is rewritten.
	withVPN := string(got) + "203.0.113.7 vpn.example.test\n"
	if err := os.WriteFile(a.path(hostsFile), []byte(withVPN), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.applyHosts(testPolicy.Domain.Name); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(a.path(hostsFile)); string(got) != withVPN {
		t.Errorf("hosts rewritten:\n%s", got)
	}
}
