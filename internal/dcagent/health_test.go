package dcagent

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostsContent(t *testing.T) {
	entries := map[string]string{"dc1.entreprise.lan": "10.0.0.10"}
	tests := []struct {
		name, in, want string
	}{
		{
			name: "debian alias",
			in:   "127.0.0.1\tlocalhost\n127.0.1.1\tdc1.entreprise.lan dc1\n",
			want: "127.0.0.1\tlocalhost\n10.0.0.10\tdc1.entreprise.lan dc1 # libreds-dc\n",
		},
		{
			name: "other names on the line are kept",
			in:   "127.0.0.1\tlocalhost dc1 # loopback\n203.0.113.7\tdc1.entreprise.lan www.example.org\n",
			want: "127.0.0.1\tlocalhost # loopback\n203.0.113.7\twww.example.org\n10.0.0.10\tdc1.entreprise.lan dc1 # libreds-dc\n",
		},
		{
			name: "already right",
			in:   "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost\n\n10.0.0.10\tdc1.entreprise.lan dc1 # libreds-dc\n",
			want: "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost\n\n10.0.0.10\tdc1.entreprise.lan dc1 # libreds-dc\n",
		},
		{
			name: "other hosts untouched",
			in:   "# static\n10.0.0.11\tdc2.entreprise.lan dc2\n",
			want: "# static\n10.0.0.11\tdc2.entreprise.lan dc2\n10.0.0.10\tdc1.entreprise.lan dc1 # libreds-dc\n",
		},
		{
			name: "empty",
			in:   "",
			want: "10.0.0.10\tdc1.entreprise.lan dc1 # libreds-dc\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hostsContent(tt.in, entries, "dc1"); got != tt.want {
				t.Errorf("got\n%q\nwant\n%q", got, tt.want)
			}
		})
	}
}

func TestBoundAddress(t *testing.T) {
	a, _ := testAgent(t, "dc1", "ENTREPRISE.LAN")
	for conf, want := range map[string]string{
		"[global]\n\trealm = X\n":                                    "",
		"[global]\n\tinterfaces = lo 10.0.0.10\n":                    "10.0.0.10",
		"[global]\n\tInterfaces = 127.0.0.1 fd00::10\n":              "fd00::10",
		"[global]\n\tinterfaces = lo eth0\n":                         "",
		"[global]\n\trealm = X\n[share]\n\tinterfaces = 10.0.0.10\n": "",
	} {
		must(t, os.WriteFile(a.Paths.SambaConf, []byte(conf), 0o644))
		if got := a.boundAddress(); got != want {
			t.Errorf("boundAddress(%q) = %q, want %q", conf, got, want)
		}
	}
}

// TestHealthReconcilesHosts: a cloud image put the 127.0.1.1 alias back;
// the health check points the name at Samba's address again, stops
// cloud-init from rewriting the file, and asks DRS over the loopback.
func TestHealthReconcilesHosts(t *testing.T) {
	a, f := testAgent(t, "dc1", "ENTREPRISE.LAN")
	a.Paths.CloudCfgD = filepath.Join(filepath.Dir(a.Paths.Hosts), "cloud/cloud.cfg.d")
	must(t, os.MkdirAll(a.Paths.CloudCfgD, 0o755))
	must(t, os.MkdirAll(a.Paths.SambaPriv, 0o755))
	must(t, os.WriteFile(a.Paths.SambaPriv+"/sam.ldb", nil, 0o600))
	must(t, os.WriteFile(a.Paths.SambaConf, []byte("[global]\n\tinterfaces = lo 10.0.0.10\n\tbind interfaces only = yes\n\trealm = ENTREPRISE.LAN\n"), 0o644))
	ctx := context.Background()

	h := a.Health(ctx)
	if !f.has("samba-tool drs showrepl --json 127.0.0.1") || len(h.Replication) != 2 {
		t.Fatalf("showrepl not over the loopback: %v / %+v", f.calls, h)
	}
	// Nothing listens on 10.0.0.10 here.
	if len(h.Errors) != 1 || !strings.Contains(h.Errors[0], "Samba n'écoute pas sur 10.0.0.10") {
		t.Errorf("health errors = %q", h.Errors)
	}
	hosts := read(t, a.Paths.Hosts)
	if strings.Contains(hosts, "127.0.1.1") || !strings.Contains(hosts, "10.0.0.10\tdc1.entreprise.lan dc1 # libreds-dc") {
		t.Errorf("hosts =\n%s", hosts)
	}
	if c := read(t, filepath.Join(a.Paths.CloudCfgD, "99-libreds-dc.cfg")); !strings.Contains(c, "manage_etc_hosts: false") {
		t.Errorf("cloud-init config =\n%s", c)
	}

	// Next check: nothing to change, no new backup.
	a.Health(ctx)
	if backups, _ := filepath.Glob(a.Paths.Hosts + ".libreds-*"); len(backups) != 1 {
		t.Errorf("hosts backups = %v", backups)
	}
}

func TestIfaceSpec(t *testing.T) {
	a := &Agent{prefixes: func() []netip.Prefix {
		return []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/8"), netip.MustParsePrefix("10.199.1.6/16"),
			netip.MustParsePrefix("100.64.0.7/32"), netip.MustParsePrefix("fd00::5/128"),
		}
	}}
	for addr, want := range map[string]string{
		"10.199.1.6":  "10.199.1.6/16", // NetBird
		"100.64.0.7":  "100.64.0.7/28", // a /32 would read as a broadcast address
		"fd00::5":     "fd00::5/126",
		"192.0.2.10":  "192.0.2.10/24", // not present: a default length
		"2001:db8::9": "2001:db8::9/64",
		"pas-une-ip":  "pas-une-ip",
	} {
		if got := a.ifaceSpec(addr); got != want {
			t.Errorf("ifaceSpec(%s) = %s, want %s", addr, got, want)
		}
	}
}

func TestCheckListening(t *testing.T) {
	a, f := testAgent(t, "dc1", "ENTREPRISE.LAN")
	ctx := context.Background()
	// The LDAPS stand-in listens on 127.0.0.1; Samba holds port 53.
	f.out["ss -Hlntup src 127.0.0.1:53"] = `udp UNCONN 0 0 127.0.0.1:53 0.0.0.0:* users:(("dns[master]",pid=995335,fd=49))` + "\n"
	if errs := a.checkListening(ctx, "127.0.0.1"); len(errs) != 0 {
		t.Fatalf("errors = %q", errs)
	}
	// NetBird's resolver took the port.
	f.out["ss -Hlntup src 127.0.0.1:53"] = `tcp LISTEN 0 4096 127.0.0.1:53 0.0.0.0:* users:(("netbird",pid=995094,fd=30))` + "\n"
	errs := a.checkListening(ctx, "127.0.0.1")
	if len(errs) != 1 || !strings.Contains(errs[0], "pris par netbird") || !strings.Contains(errs[0], "--dns-resolver-address 127.0.0.153:53") {
		t.Fatalf("errors = %q", errs)
	}
}
