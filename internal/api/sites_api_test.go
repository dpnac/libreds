package api

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// dropTestSites removes the sites named prefix… with their subnets and
// links (a failed run leaves them in the test directory).
func dropTestSites(e *testEnv, prefix, server, home string) {
	ctx := context.Background()
	_ = e.samba.MoveServer(ctx, server, home)
	t, err := e.samba.Topology(ctx)
	if err != nil {
		return
	}
	var ids []string
	for _, s := range t.Sites {
		if strings.HasPrefix(s.Name, prefix) {
			ids = append(ids, s.ID)
		}
	}
	for _, l := range t.Links {
		if strings.HasPrefix(l.Name, prefix) {
			_ = e.samba.DeleteSiteLink(ctx, l.ID)
		}
	}
	for _, n := range t.Subnets {
		if slices.Contains(ids, n.SiteID) {
			_ = e.samba.DeleteSubnet(ctx, n.ID)
		}
	}
	for _, id := range ids {
		_ = e.samba.DeleteSite(ctx, id)
	}
}

func TestSitesAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	topo := admin.must(200, "GET", "/sites", nil)
	var home map[string]any
	for _, s := range topo["sites"].([]any) {
		if s := s.(map[string]any); len(s["servers"].([]any)) > 0 {
			home = s
		}
	}
	if home == nil || len(topo["links"].([]any)) == 0 {
		t.Fatalf("topology = %v", topo)
	}
	homeID := home["id"].(string)
	server := home["servers"].([]any)[0].(map[string]any)["dns_host_name"].(string)

	dropTestSites(env, "Agence-API", server, homeID)
	t.Cleanup(func() { dropTestSites(env, "Agence-API", server, homeID) })
	admin.expectErr(422, "validation_failed", "POST", "/sites", map[string]any{"name": "agence nord"})
	site := admin.must(201, "POST", "/sites", map[string]any{"name": "Agence-API", "description": "Agence de test"})
	id := site["id"].(string)
	admin.expectErr(422, "validation_failed", "POST", "/sites", map[string]any{"name": "Agence-API"})
	admin.must(200, "PUT", "/sites/"+id, map[string]any{"name": "Agence-API-2"})

	net := admin.must(201, "POST", "/sites/subnets", map[string]any{"prefix": "198.51.100.0/24", "site_id": id})
	if net["prefix"] != "198.51.100.0/24" {
		t.Fatalf("subnet = %v", net)
	}
	admin.expectErr(422, "validation_failed", "POST", "/sites/subnets", map[string]any{"prefix": "2001:db8::/8", "site_id": id})
	admin.expectErr(409, "site_not_empty", "DELETE", "/sites/"+id, nil)
	admin.must(200, "PUT", "/sites/subnets/"+net["id"].(string), map[string]any{"prefix": "198.51.100.0/25", "site_id": id, "location": "Bâtiment B"})

	// A single controller needs no site link (refusals: dirsvc tests).
	link := admin.must(201, "POST", "/sites/links", map[string]any{
		"name": "Agence-API-Siege", "site_ids": []string{homeID, id}, "cost": 200, "repl_interval": 30,
	})
	admin.expectErr(422, "validation_failed", "PUT", "/sites/links/"+link["id"].(string), map[string]any{
		"name": "Agence-API-Siege", "site_ids": []string{homeID, id}, "cost": 200, "repl_interval": 20,
	})
	admin.must(204, "POST", "/sites/"+id+"/controllers", map[string]any{"dns_host_name": server})
	admin.must(204, "POST", "/sites/"+homeID+"/controllers", map[string]any{"dns_host_name": server})
	admin.expectErr(404, "not_found", "POST", "/sites/"+id+"/controllers", map[string]any{"dns_host_name": "absent.entreprise.lan"})

	admin.must(204, "DELETE", "/sites/links/"+link["id"].(string), nil)
	admin.must(204, "DELETE", "/sites/subnets/"+net["id"].(string), nil)
	admin.must(204, "DELETE", "/sites/"+id, nil)

	var actions []string
	rows, err := env.pool.Query(context.Background(), `SELECT action FROM audit_events WHERE action LIKE 'site%' OR action LIKE 'subnet.%' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		actions = append(actions, a)
	}
	if got := strings.Join(actions, " "); got != "site.create site.update subnet.create subnet.update site_link.create "+
		"site.move_controller site.move_controller site_link.delete subnet.delete site.delete" {
		t.Fatalf("audit = %s", got)
	}

	// Reading needs system.read; changes settings.write.
	hp := admin.must(201, "POST", "/admins", map[string]any{"username": "support4", "roles": []string{"helpdesk"}})["initial_password"].(string)
	hd := env.client()
	hd.must(200, "POST", "/auth/login", map[string]string{"username": "support4", "password": hp})
	hd.enroll()
	hd.must(200, "POST", "/me/password", map[string]string{"current_password": hp, "new_password": "Another-passw0rd"})
	hd.expectErr(403, "forbidden", "POST", "/sites", map[string]any{"name": "Interdit"})
}

func TestReplicationActionsAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	_, codes := admin.enroll()
	ctx := context.Background()
	cs := admin.must(200, "GET", "/controllers", nil)["controllers"].([]any)
	id1, id2 := cs[0].(map[string]any)["id"].(string), cs[1].(map[string]any)["id"].(string)
	set := func(id, health, companion string) {
		t.Helper()
		if _, err := env.pool.Exec(ctx, `
UPDATE domain_controllers SET status = 'active', samba_bound = true, health = $2::jsonb,
    facts = jsonb_set(facts, '{companion_version}', to_jsonb($3::text)) WHERE id = $1`, id, health, companion); err != nil {
			t.Fatal(err)
		}
	}
	set(id1, `{"fsmo": ["SchemaMaster","InfrastructureMaster","RidAllocationMaster","PdcEmulationMaster","DomainNamingMaster"]}`, "0.17.0")
	set(id2, `{"replication": [{"partner": "DC1", "naming_context": "DC=entreprise,DC=lan", "ok": false}]}`, "0.16.0")

	admin.expectErr(409, "companion_outdated", "POST", "/controllers/"+id2+"/replicate", map[string]any{"source": "DC1"})
	set(id2, `{"replication": [{"partner": "DC1", "naming_context": "DC=entreprise,DC=lan", "ok": false}]}`, "0.17.0")
	admin.expectErr(422, "validation_failed", "POST", "/controllers/"+id2+"/replicate", map[string]any{})
	admin.expectErr(409, "unknown_partner", "POST", "/controllers/"+id2+"/replicate", map[string]any{"source": "DC3"})
	admin.must(202, "POST", "/controllers/"+id2+"/replicate", map[string]any{"source": "DC1"})
	admin.expectErr(409, "job_pending", "POST", "/controllers/"+id2+"/replicate", map[string]any{"source": "DC1"})

	admin.expectErr(422, "invalid_current_code", "POST", "/controllers/"+id2+"/fsmo", map[string]any{"current_code": "000000"})
	admin.expectErr(409, "holds_roles", "POST", "/controllers/"+id1+"/fsmo", map[string]any{"current_code": codes[0]})
	admin.must(202, "POST", "/controllers/"+id2+"/fsmo", map[string]any{"current_code": codes[1]})

	c := admin.must(200, "GET", "/controllers", nil)["controllers"].([]any)[1].(map[string]any)
	var kinds []string
	for _, j := range c["jobs"].([]any) {
		kinds = append(kinds, j.(map[string]any)["kind"].(string))
	}
	if strings.Join(kinds, " ") != "fsmo_transfer replicate" {
		t.Fatalf("jobs = %v", kinds)
	}
	var n int
	if err := env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action IN ('dc.replicate', 'dc.fsmo_transfer')`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("audit = %d, %v", n, err)
	}
}
