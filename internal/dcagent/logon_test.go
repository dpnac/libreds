package dcagent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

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

// TestBindAddressOpensResolvedDir: a 0.1.1 companion created the drop-in
// directory 0700 (UMask=0077), so systemd-resolved ignored the drop-in.
func TestBindAddressOpensResolvedDir(t *testing.T) {
	a, f := testAgent(t, "dc2", "ENTREPRISE.LAN")
	useResolved(t, a, "nameserver 198.51.100.53\n")
	must(t, os.MkdirAll(a.Paths.ResolvedConfD, 0o700))
	must(t, os.Chmod(a.Paths.ResolvedConfD, 0o700))
	must(t, os.WriteFile(a.resolvedDropInPath(), []byte("# libreds-dc\n[Resolve]\nDNS=127.0.0.1 10.0.0.10\nDomains=~entreprise.lan\n"), 0o600))
	payload := boundController(t, a, f, "[global]\n\tworkgroup = ENTREPRISE\n\tinterfaces = lo 127.0.0.1/8\n\tbind interfaces only = yes\n\tdns forwarder = 192.0.2.1\n")
	if res := a.runJob(context.Background(), dcproto.Job{ID: 1, Kind: dcproto.JobBindAddress, Payload: payload}); !res.OK {
		t.Fatalf("bind = %+v", res)
	}
	for path, want := range map[string]os.FileMode{a.Paths.ResolvedConfD: 0o755, a.resolvedDropInPath(): 0o644} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %o", path, fi.Mode(), err, want)
		}
	}
	if !f.has("systemctl restart systemd-resolved") {
		t.Errorf("systemd-resolved not restarted: %v", f.calls)
	}
	// The servers chosen at the join stay.
	if got := read(t, a.resolvedDropInPath()); !strings.Contains(got, "DNS=127.0.0.1 10.0.0.10\n") {
		t.Errorf("drop-in =\n%s", got)
	}
	f.calls = nil
	if res := a.runJob(context.Background(), dcproto.Job{ID: 2, Kind: dcproto.JobBindAddress, Payload: payload}); !res.OK || f.has("systemctl restart systemd-resolved") {
		t.Fatalf("second bind = %+v, calls %v", res, f.calls)
	}
}

// TestWriteFileUnderUmask: the directories the companion creates are
// readable by the other daemons despite UMask=0077.
func TestWriteFileUnderUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	root := t.TempDir()
	path := filepath.Join(root, "etc/systemd/resolved.conf.d/libreds-dc.conf")
	must(t, writeFile(path, []byte("x\n"), 0o644))
	for _, dir := range []string{filepath.Join(root, "etc"), filepath.Join(root, "etc/systemd"), filepath.Dir(path)} {
		if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("%s: %v %v", dir, fi.Mode(), err)
		}
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
		t.Errorf("file mode %v", fi.Mode())
	}
}

// TestParseShowreplStates: a link never replicated yet is pending, not
// failed, and samba-tool's local times keep their offset.
func TestParseShowreplStates(t *testing.T) {
	local := time.Local
	time.Local = time.FixedZone("CET", 3600)
	defer func() { time.Local = local }()
	links, err := parseShowrepl(`WARNING: x
{"repsFrom": [
 {"NC dn": "DC=entreprise,DC=lan", "DSA": "Site\\DC2", "last attempt message": "was successful", "consecutive failures": 0, "last success": "Wed Dec 16 11:54:14 2026 CET", "is deleted": false},
 {"NC dn": "CN=Configuration,DC=entreprise,DC=lan", "DSA": "Site\\DC2", "last attempt message": "was successful", "consecutive failures": 0, "last success": "NTTIME(0)", "is deleted": false},
 {"NC dn": "DC=ForestDnsZones,DC=entreprise,DC=lan", "DSA": "Site\\DC2", "last attempt message": "failed, result 64 (WERR_NETNAME_DELETED)", "consecutive failures": 1, "last success": "NTTIME(0)", "is deleted": false}
]}`)
	if err != nil || len(links) != 3 {
		t.Fatalf("links = %+v, %v", links, err)
	}
	want := time.Date(2026, 12, 16, 10, 54, 14, 0, time.UTC)
	if l := links[0]; !l.OK || l.Pending || l.LastSuccess == nil || !l.LastSuccess.Equal(want) || l.Partner != "DC2" {
		t.Errorf("replicated link = %+v (last success %v)", l, l.LastSuccess)
	}
	if l := links[1]; !l.OK || !l.Pending || l.Error != "" {
		t.Errorf("pending link = %+v", l)
	}
	if l := links[2]; l.OK || l.Pending || l.Error != "failed, result 64 (WERR_NETNAME_DELETED)" {
		t.Errorf("failed link = %+v", l)
	}
}
