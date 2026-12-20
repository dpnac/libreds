package devices

import (
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
)

func TestPolicy(t *testing.T) {
	in := policyInputs{
		domain:   agentproto.Domain{Name: "example.test"},
		settings: Settings{ShortNames: true},
		hbac: []ruleRow{
			{groups: []string{"Domain Admins"}, allHosts: true},
			{groups: []string{"Équipe Web", "domain admins"}, hosts: []string{"dev1"}},
		},
		sudo: []ruleRow{
			{groups: []string{"Domain Admins"}, allHosts: true},
			{groups: []string{"Domain Admins"}, hosts: []string{"dev1"}, noPassword: true},
		},
	}
	p1, p2 := in.policy("dev1", agentproto.Facts{}), in.policy("dev2", agentproto.Facts{})
	if len(p1.LoginGroups) != 2 || p1.LoginGroups[0] != "domain admins" || p1.LoginGroups[1] != "équipe web" {
		t.Errorf("dev1 login = %v", p1.LoginGroups)
	}
	if len(p1.Sudo) != 1 || !p1.Sudo[0].NoPassword {
		t.Errorf("dev1 sudo = %v", p1.Sudo)
	}
	if len(p2.LoginGroups) != 1 || len(p2.Sudo) != 1 || p2.Sudo[0].NoPassword {
		t.Errorf("dev2 = %+v", p2)
	}
	if p1.Revision == p2.Revision || p1.Revision != in.policy("dev1", agentproto.Facts{}).Revision || len(p1.Revision) != 16 {
		t.Errorf("revisions %q %q", p1.Revision, p2.Revision)
	}
	// Controllers: the rules for all servers only.
	in.sudo = append(in.sudo, ruleRow{groups: []string{"Équipe Ops"}, allHosts: true, noPassword: true})
	dc := in.sudoGrants(func(r ruleRow) bool { return r.allHosts })
	if len(dc) != 2 || dc[0].Group != "domain admins" || dc[0].NoPassword || dc[1].Group != "équipe ops" || !dc[1].NoPassword {
		t.Errorf("controller sudo = %+v", dc)
	}
	// SSH keys: only to agents that write them, without changing the
	// revision of the others.
	base := in.policy("dev1", agentproto.Facts{})
	in.keys = []agentproto.SSHUserKeys{{User: "alice", Keys: []string{"ssh-ed25519 AAAA"}}}
	if p := in.policy("dev1", agentproto.Facts{}); p.SSHKeys != nil || p.Revision != base.Revision {
		t.Errorf("keys sent to an old agent: %+v", p)
	}
	withKeys := in.policy("dev1", agentproto.Facts{Features: []string{agentproto.FeatureSSHKeys}})
	if len(withKeys.SSHKeys) != 1 || withKeys.Revision == base.Revision {
		t.Errorf("keys not sent: %+v", withKeys)
	}
	// Elevations: to agents announcing them, for the device's grants.
	until := time.Date(2026, 12, 20, 11, 30, 0, 500, time.FixedZone("x", 3600))
	in.elev = []ElevationGrant{
		{User: "c.martin", AllHosts: true, Until: until},
		{User: "a.durand", Hosts: []string{"dev2"}, NoPassword: true, Until: until},
		{User: "c.martin", AllHosts: true, Until: until},
	}
	if p := in.policy("dev1", agentproto.Facts{Features: []string{agentproto.FeatureSSHKeys}}); p.Elevations != nil || p.Revision != withKeys.Revision {
		t.Errorf("elevations sent to an old agent: %+v", p.Elevations)
	}
	el := agentproto.Facts{Features: []string{agentproto.FeatureElevation}}
	if p := in.policy("dev1", el); len(p.Elevations) != 1 || p.Elevations[0] != (agentproto.Elevation{User: "c.martin", Until: "2026-12-20T10:30:00Z"}) {
		t.Errorf("dev1 elevations = %+v", p.Elevations)
	}
	if p := in.policy("dev2", el); len(p.Elevations) != 2 || p.Elevations[0].User != "a.durand" || !p.Elevations[0].NoPassword {
		t.Errorf("dev2 elevations = %+v", p.Elevations)
	}
	empty := policyInputs{}.policy("x", agentproto.Facts{})
	if empty.LoginGroups == nil || empty.Sudo == nil || empty.Domain.Controllers == nil {
		t.Errorf("empty policy has nil lists: %+v", empty)
	}
}

func TestTokens(t *testing.T) {
	id, tok, hash, err := newSecret(agentproto.EnrollPrefix)
	if err != nil {
		t.Fatal(err)
	}
	gotID, secret, ok := parseToken(agentproto.EnrollPrefix, " "+tok+"\n")
	if !ok || gotID != id || string(hashSecret(secret)) != string(hash) {
		t.Fatalf("parse %q", tok)
	}
	for _, bad := range []string{"", tok[:len(tok)-1], agentproto.DevicePrefix + tok[len(agentproto.EnrollPrefix):], tok + "x", "lds_enr_abc_def"} {
		if _, _, ok := parseToken(agentproto.EnrollPrefix, bad); ok {
			t.Errorf("parsed %q", bad)
		}
	}
	for range 20 {
		p, err := oneTimePassword()
		if err != nil || len(p) != 28 {
			t.Fatalf("otp %q %v", p, err)
		}
	}
}

func TestSafeGroupName(t *testing.T) {
	for n, want := range map[string]bool{
		"Domain Admins": true, "Équipe Web": true, "adm_serveurs-2": true, "O'Neil": false,
		"": false, "-x": false, "a,b": false, "a%b": false, "a\\b": false, "a\nb": false, "a=b": false, "a#b": false, "a!b": false,
	} {
		if got := safeGroupName(n); got != want {
			t.Errorf("safeGroupName(%q) = %v", n, got)
		}
	}
}
