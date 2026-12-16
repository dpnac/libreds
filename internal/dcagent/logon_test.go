package dcagent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/dcproto"
)

// usePam points the PAM paths at the test root, with Debian's files.
func usePam(t *testing.T, a *Agent, winbindConf string) {
	t.Helper()
	root := filepath.Dir(filepath.Dir(a.Paths.ResolvConf))
	a.Paths.PamWinbindConf = filepath.Join(root, "etc/security/pam_winbind.conf")
	a.Paths.PamConfigs = filepath.Join(root, "usr/share/pam-configs")
	a.Paths.PamSession = filepath.Join(root, "etc/pam.d/common-session")
	must(t, os.MkdirAll(a.Paths.PamConfigs, 0o755))
	must(t, os.WriteFile(filepath.Join(a.Paths.PamConfigs, "mkhomedir"), []byte("Name: Create home directory on login\n"), 0o644))
	must(t, os.MkdirAll(filepath.Dir(a.Paths.PamSession), 0o755))
	must(t, os.WriteFile(a.Paths.PamSession, []byte("session\toptional\tpam_winbind.so\n"), 0o644))
	if winbindConf != "" {
		must(t, os.MkdirAll(filepath.Dir(a.Paths.PamWinbindConf), 0o755))
		must(t, os.WriteFile(a.Paths.PamWinbindConf, []byte(winbindConf), 0o644))
	}
}

func boundController(t *testing.T, a *Agent, f *fakeRunner, smbConf string) []byte {
	t.Helper()
	must(t, os.MkdirAll(a.Paths.SambaPriv+"/tls", 0o755))
	must(t, os.WriteFile(a.Paths.SambaPriv+"/sam.ldb", nil, 0o600))
	must(t, os.WriteFile(a.Paths.SambaPriv+"/tls/ca.pem", f.caPEM, 0o644))
	must(t, os.WriteFile(a.Paths.SambaConf, []byte(smbConf), 0o644))
	payload, _ := json.Marshal(dcproto.BindPayload{Address: "127.0.0.1", Hostname: "dc1", DNSDomain: "entreprise.lan"})
	return payload
}

// TestAdminLogon: a controller keeps the sessions of domain accounts to
// Domain Admins, with a shell and a home directory.
func TestAdminLogon(t *testing.T) {
	a, f := testAgent(t, "dc1", "ENTREPRISE.LAN")
	// Debian's file: everything commented out.
	usePam(t, a, "#\n# pam_winbind configuration file\n[global]\n\n;debug = no\n;require_membership_of =\n")
	payload := boundController(t, a, f, "[global]\n\tworkgroup = ENTREPRISE\n\tinterfaces = lo 127.0.0.1/8\n\tbind interfaces only = yes\n\tdns forwarder = 192.0.2.1\n")
	res := a.runJob(context.Background(), dcproto.Job{ID: 1, Kind: dcproto.JobBindAddress, Payload: payload})
	if !res.OK {
		t.Fatalf("bind = %+v", res)
	}
	if got := read(t, a.Paths.PamWinbindConf); !strings.Contains(got, "[global]\n# libreds-dc: only the members of Domain Admins open a session on the controllers.\nrequire_membership_of = ENTREPRISE\\Domain Admins\n\n;debug = no\n;require_membership_of =\n") {
		t.Errorf("pam_winbind.conf =\n%s", got)
	}
	if conf := read(t, a.Paths.SambaConf); !strings.Contains(conf, "[global]\n\ttemplate shell = /bin/bash\n\tworkgroup = ENTREPRISE") {
		t.Errorf("smb.conf =\n%s", conf)
	}
	for _, want := range []string{"pam-auth-update --enable mkhomedir", "systemctl restart samba-ad-dc"} {
		if !f.has(want) {
			t.Errorf("missing %q in %v", want, f.calls)
		}
	}

	// Again, once pam-auth-update has done its work: nothing changes.
	must(t, os.WriteFile(a.Paths.PamSession, []byte("session\toptional\tpam_mkhomedir.so\n"), 0o644))
	f.calls = nil
	if res := a.runJob(context.Background(), dcproto.Job{ID: 2, Kind: dcproto.JobBindAddress, Payload: payload}); !res.OK || f.has("systemctl restart") || f.has("pam-auth-update") {
		t.Fatalf("second bind = %+v, calls %v", res, f.calls)
	}
	if n := strings.Count(read(t, a.Paths.PamWinbindConf), "\nrequire_membership_of"); n != 1 {
		t.Errorf("pam_winbind.conf: %d require_membership_of lines", n)
	}
}

// TestAdminLogonKeepsChoices: the administrator's own settings stay, and
// a missing pam_winbind.conf is created.
func TestAdminLogonKeepsChoices(t *testing.T) {
	a, f := testAgent(t, "dc1", "ENTREPRISE.LAN")
	usePam(t, a, "[global]\nrequire_membership_of = ENTREPRISE\\Linux Admins\n")
	payload := boundController(t, a, f, "[global]\n\tworkgroup = ENTREPRISE\n\ttemplate shell = /bin/zsh\n\tinterfaces = lo 127.0.0.1/8\n\tbind interfaces only = yes\n\tdns forwarder = 192.0.2.1\n")
	if res := a.runJob(context.Background(), dcproto.Job{ID: 1, Kind: dcproto.JobBindAddress, Payload: payload}); !res.OK {
		t.Fatalf("bind = %+v", res)
	}
	if got := read(t, a.Paths.PamWinbindConf); got != "[global]\nrequire_membership_of = ENTREPRISE\\Linux Admins\n" {
		t.Errorf("pam_winbind.conf =\n%s", got)
	}
	if conf := read(t, a.Paths.SambaConf); strings.Contains(conf, "/bin/bash") {
		t.Errorf("smb.conf =\n%s", conf)
	}

	b, g := testAgent(t, "dc1", "ENTREPRISE.LAN")
	usePam(t, b, "")
	payload = boundController(t, b, g, "[global]\n\tworkgroup = ENTREPRISE\n\tinterfaces = lo 127.0.0.1/8\n\tbind interfaces only = yes\n\tdns forwarder = 192.0.2.1\n")
	if res := b.runJob(context.Background(), dcproto.Job{ID: 1, Kind: dcproto.JobBindAddress, Payload: payload}); !res.OK {
		t.Fatalf("bind = %+v", res)
	}
	if got := read(t, b.Paths.PamWinbindConf); got != "[global]\n# libreds-dc: only the members of Domain Admins open a session on the controllers.\nrequire_membership_of = ENTREPRISE\\Domain Admins\n" {
		t.Errorf("pam_winbind.conf =\n%s", got)
	}
}
