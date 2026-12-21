package dcagent

import (
	"context"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/dcproto"
)

func TestReplicateJob(t *testing.T) {
	a, f := testAgent(t, "dc2", "ENTREPRISE.LAN")
	ctx := context.Background()
	l := &log{}
	p := dcproto.ReplicatePayload{Source: "DC1", NamingContexts: []string{"DC=entreprise,DC=lan", "CN=Configuration,DC=entreprise,DC=lan"}}
	if err := a.replicate(ctx, l, p); err != nil {
		t.Fatal(err)
	}
	want := "samba-tool drs replicate 127.0.0.1 DC1 CN=Configuration,DC=entreprise,DC=lan"
	if f.calls[len(f.calls)-1] != want {
		t.Fatalf("calls = %v", f.calls)
	}
	f.fail["samba-tool drs replicate 127.0.0.1 DC1 DC=entreprise"] = "WERR_DS_DRA_CONNECTION_FAILED"
	err := a.replicate(ctx, l, p)
	if err == nil || !strings.Contains(err.Error(), "DC=entreprise,DC=lan") || strings.Contains(err.Error(), "CN=Configuration") {
		t.Fatalf("partial failure: %v", err)
	}
	for _, bad := range []dcproto.ReplicatePayload{
		{Source: "--help", NamingContexts: p.NamingContexts},
		{Source: "DC1", NamingContexts: []string{"-H ldap://x"}},
		{Source: "DC1"},
	} {
		n := len(f.calls)
		if err := a.replicate(ctx, l, bad); err == nil || len(f.calls) != n {
			t.Fatalf("payload %+v accepted (%v)", bad, err)
		}
	}
}

func TestTransferFSMOJob(t *testing.T) {
	a, f := testAgent(t, "dc2", "ENTREPRISE.LAN")
	ctx := context.Background()
	// The fake still shows DC1 as the owner: the transfer did not happen.
	err := a.transferFSMO(ctx, &log{})
	if err == nil || !strings.Contains(err.Error(), "SchemaMaster") {
		t.Fatalf("transfer not checked: %v", err)
	}
	var show strings.Builder
	for _, r := range []string{"SchemaMaster", "InfrastructureMaster", "RidAllocationMaster", "PdcEmulationMaster", "DomainNamingMaster", "DomainDnsZonesMaster"} {
		show.WriteString(r + "Role owner: CN=NTDS Settings,CN=DC2,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=entreprise,DC=lan\n")
	}
	f.out["samba-tool fsmo show"] = show.String()
	l := &log{}
	if err := a.transferFSMO(ctx, l); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "samba-tool fsmo transfer --role=all") || !strings.Contains(l.String(), "PdcEmulationMaster") {
		t.Fatalf("calls = %v\nlog = %s", f.calls, l.String())
	}
}
