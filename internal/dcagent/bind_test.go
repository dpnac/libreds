package dcagent

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/dcproto"
)

func TestProvisionBindsToAddress(t *testing.T) {
	a, f := testAgent(t, "dc1", "ENTREPRISE.LAN")
	payload, _ := json.Marshal(dcproto.ProvisionPayload{
		Realm: "ENTREPRISE.LAN", Domain: "ENTREPRISE", DNSDomain: "entreprise.lan",
		Hostname: "dc1", Address: "127.0.0.1", AdminPassword: "S3cret-Admin-Pass",
	})
	if res := a.runJob(context.Background(), dcproto.Job{ID: 1, Kind: dcproto.JobProvision, Payload: payload}); !res.OK {
		t.Fatalf("provision = %+v", res)
	}
	all := strings.Join(f.calls, "\n")
	if !strings.Contains(all, "--option=interfaces = lo 127.0.0.1/8 --option=bind interfaces only = yes") {
		t.Errorf("provision not bound to the address: %v", f.calls)
	}
	unit := read(t, a.dropInPath())
	if !strings.Contains(unit, "ip -o addr show to 127.0.0.1") || !strings.Contains(unit, "After=network-online.target netbird.service") {
		t.Errorf("drop-in =\n%s", unit)
	}
	if !f.has("systemctl daemon-reload") {
		t.Error("systemd not reloaded")
	}
}

// TestBindAddress: a controller installed listening everywhere is limited
// to its declared address, and its other addresses leave the DNS.
func TestBindAddress(t *testing.T) {
	a, f := testAgent(t, "dc1", "ENTREPRISE.LAN")
	must(t, os.MkdirAll(a.Paths.SambaPriv, 0o755))
	must(t, os.WriteFile(a.Paths.SambaPriv+"/sam.ldb", nil, 0o600))
	must(t, os.MkdirAll(a.Paths.SambaPriv+"/tls", 0o755))
	must(t, os.WriteFile(a.Paths.SambaPriv+"/tls/ca.pem", f.caPEM, 0o644))
	must(t, os.WriteFile(a.Paths.SambaConf, []byte("# Global parameters\n[global]\n\tnetbios name = DC1\n\trealm = ENTREPRISE.LAN\n\tInterfaces = eth0\n\n[sysvol]\n\tpath = /var/lib/samba/sysvol\n"), 0o644))
	// Only some records exist; the others fail to delete.
	f.fail["samba-tool dns delete 127.0.0.1 entreprise.lan DomainDnsZones"] = "WERR_DNS_ERROR_NAME_DOES_NOT_EXIST"
	payload, _ := json.Marshal(dcproto.BindPayload{Address: "127.0.0.1", Hostname: "dc1", DNSDomain: "entreprise.lan"})
	res := a.runJob(context.Background(), dcproto.Job{ID: 1, Kind: dcproto.JobBindAddress, Payload: payload})
	if !res.OK {
		t.Fatalf("bind = %+v", res)
	}
	conf := read(t, a.Paths.SambaConf)
	if !strings.Contains(conf, "[global]\n\tinterfaces = lo 127.0.0.1/8\n\tbind interfaces only = yes\n\tnetbios name = DC1") ||
		strings.Contains(conf, "eth0") || !strings.Contains(conf, "[sysvol]\n\tpath") {
		t.Errorf("smb.conf =\n%s", conf)
	}
	for _, want := range []string{
		"systemctl daemon-reload", "systemctl restart samba-ad-dc",
		"samba-tool dns delete 127.0.0.1 entreprise.lan @ A 203.0.113.7 -P",
		"samba-tool dns delete 127.0.0.1 entreprise.lan dc1 A 203.0.113.7 -P",
		"samba-tool dns delete 127.0.0.1 _msdcs.entreprise.lan gc A 203.0.113.7 -P",
		"samba-tool dns delete 127.0.0.1 entreprise.lan dc1 AAAA 2001:db8::7 -P",
	} {
		if !f.has(want) {
			t.Errorf("missing %q in %v", want, f.calls)
		}
	}
	if hosts := read(t, a.Paths.Hosts); strings.Contains(hosts, "127.0.1.1") || !strings.Contains(hosts, "127.0.0.1\tdc1.entreprise.lan dc1 # libreds-dc") {
		t.Errorf("hosts =\n%s", hosts)
	}
	if f.has("samba-tool dns delete 127.0.0.1 entreprise.lan @ A 127.0.0.1") {
		t.Error("the declared address was removed from DNS")
	}
	if !strings.Contains(res.Output, "dc1 entreprise.lan A → 203.0.113.7 supprimé") || strings.Contains(res.Output, "DomainDnsZones entreprise.lan A → 203.0.113.7") {
		t.Errorf("output:\n%s", res.Output)
	}

	// Again: nothing to change, no restart.
	f.calls = nil
	if res := a.runJob(context.Background(), dcproto.Job{ID: 2, Kind: dcproto.JobBindAddress, Payload: payload}); !res.OK || f.has("systemctl restart") {
		t.Fatalf("second bind = %+v, calls %v", res, f.calls)
	}
	if n := strings.Count(read(t, a.Paths.SambaConf), "interfaces"); n != 2 {
		t.Errorf("smb.conf rewritten: %d interfaces lines", n)
	}
}

func TestBindAddressNoDomain(t *testing.T) {
	a, _ := testAgent(t, "dc1", "ENTREPRISE.LAN")
	payload, _ := json.Marshal(dcproto.BindPayload{Address: "127.0.0.1", Hostname: "dc1", DNSDomain: "entreprise.lan"})
	if res := a.runJob(context.Background(), dcproto.Job{ID: 1, Kind: dcproto.JobBindAddress, Payload: payload}); res.OK {
		t.Fatalf("bind without a domain = %+v", res)
	}
}
