package api

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/radius"
)

func TestTacacsAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	ctx := context.Background()

	st := admin.must(200, "GET", "/tacacs/settings", nil)
	if st["enabled"] != false || len(st["controllers"].([]any)) != 0 || st["port"] != float64(49) {
		t.Fatalf("settings = %v", st)
	}
	admin.expectErr(422, "validation_failed", "PUT", "/tacacs/settings", map[string]any{})

	// Devices: IPv4 and IPv6; the secret is shown once.
	d1 := admin.must(201, "POST", "/tacacs/devices", map[string]any{"name": "Coeur de reseau", "address": "192.0.2.1", "description": "Baie A"})
	secret1 := d1["secret"].(string)
	dev1 := d1["device"].(map[string]any)
	id1 := dev1["id"].(string)
	if len(secret1) != 24 || !strings.HasSuffix(secret1, dev1["secret_hint"].(string)) {
		t.Fatalf("device = %v", d1)
	}
	d2 := admin.must(201, "POST", "/tacacs/devices", map[string]any{"name": "Commutateurs acces", "address": "2001:db8:10::/64", "secret": "Secret-Tacacs-Fictif-01"})
	id2 := d2["device"].(map[string]any)["id"].(string)
	if d2["device"].(map[string]any)["address"] != "2001:db8:10::/64" {
		t.Fatalf("device 2 = %v", d2)
	}
	for _, tc := range []struct {
		body  map[string]any
		field string
	}{
		{map[string]any{"name": "", "address": "192.0.2.2"}, "name"},
		{map[string]any{"name": "Routeur", "address": "routeur.example.test"}, "address"},
		{map[string]any{"name": "Routeur", "address": "::/0"}, "address"},
		{map[string]any{"name": "Routeur", "address": "fe80::1%eth0"}, "address"},
		{map[string]any{"name": "Routeur", "address": "192.0.2.2", "secret": "court"}, "secret"},
	} {
		r := admin.do("POST", "/tacacs/devices", tc.body)
		if r.status != 422 || !strings.Contains(r.raw, `"`+tc.field+`"`) {
			t.Errorf("create %v = %d %s", tc.body, r.status, r.raw)
		}
	}
	admin.expectErr(409, "tacacs_device_exists", "POST", "/tacacs/devices", map[string]any{"name": "coeur de reseau", "address": "192.0.2.3"})
	admin.expectErr(409, "tacacs_device_exists", "POST", "/tacacs/devices", map[string]any{"name": "Autre", "address": "192.0.2.1"})
	if l := admin.do("GET", "/tacacs/devices", nil); l.status != 200 || strings.Contains(l.raw, secret1) || strings.Contains(l.raw, "Secret-Tacacs-Fictif-01") {
		t.Fatalf("list = %d %s", l.status, l.raw)
	}
	rot := admin.must(200, "POST", "/tacacs/devices/"+id1+"/secret", nil)
	if rot["secret"] == secret1 {
		t.Fatalf("rotate = %v", rot)
	}
	secret1 = rot["secret"].(string)

	// Rules.
	env.server.radius.Dir = func(context.Context) (radius.Directory, error) { return radiusDir{}, nil }
	r1 := admin.must(201, "POST", "/tacacs/rules", map[string]any{"name": "Reseau lecture", "groups": []string{"comptabilite"}, "privilege": 1,
		"allow_commands": []string{"show", "  SHOW  ip*", "ping", "show"}, "deny_commands": []string{"show running-config"}, "devices": []string{id1}})
	if r1["privilege"] != float64(1) || !slices.Equal(anyStrings(r1["allow_commands"]), []string{"show", "show ip*", "ping"}) ||
		!slices.Equal(anyStrings(r1["groups"]), []string{"Comptabilite"}) {
		t.Fatalf("rule = %v", r1)
	}
	r2 := admin.must(201, "POST", "/tacacs/rules", map[string]any{"name": "Reseau admin", "groups": []string{"Wifi Personnel"}, "deny_commands": []string{"reload"}})
	if r2["privilege"] != float64(15) || len(r2["devices"].([]any)) != 0 || len(r2["allow_commands"].([]any)) != 0 {
		t.Fatalf("rule 2 = %v", r2)
	}
	for _, tc := range []struct {
		body  map[string]any
		field string
	}{
		{map[string]any{"name": "X", "groups": []string{"Comptabilite"}, "privilege": 16}, "privilege"},
		{map[string]any{"name": "X", "groups": []string{"Comptabilite"}, "allow_commands": []string{"sh*w"}}, "allow_commands"},
		{map[string]any{"name": "X", "groups": []string{"Comptabilite"}, "deny_commands": []string{"a\tb\x00"}}, "deny_commands"},
		{map[string]any{"name": "X", "groups": []string{"Inconnu"}}, "groups"},
		{map[string]any{"name": "X", "groups": []string{"Comptabilite"}, "devices": []string{"00000000-0000-0000-0000-000000000000"}}, "devices"},
	} {
		r := admin.do("POST", "/tacacs/rules", tc.body)
		if r.status != 422 || !strings.Contains(r.raw, `"`+tc.field+`"`) {
			t.Errorf("create rule %v = %d %s", tc.body, r.status, r.raw)
		}
	}
	admin.expectErr(409, "tacacs_device_in_use", "DELETE", "/tacacs/devices/"+id1, nil)
	ord := admin.must(200, "PUT", "/tacacs/rules/order", map[string]any{"ids": []string{r2["id"].(string), r1["id"].(string)}})["rules"].([]any)
	if ord[0].(map[string]any)["name"] != "Reseau admin" {
		t.Fatalf("order = %v", ord)
	}
	admin.must(200, "PUT", "/tacacs/rules/order", map[string]any{"ids": []string{r1["id"].(string), r2["id"].(string)}})
	if u := admin.must(200, "PATCH", "/tacacs/rules/"+r2["id"].(string), map[string]any{"privilege": 7}); u["privilege"] != float64(7) || !slices.Equal(anyStrings(u["deny_commands"]), []string{"reload"}) {
		t.Fatalf("rule update = %v", u)
	}

	// The companions get it only when on and announced.
	comp, bearer, ctlID := radiusCompanion(t, env, admin)
	policy := func(body any) map[string]any {
		t.Helper()
		r := comp.do("POST", "/dc/policy", body, bearer...)
		if r.status != 200 {
			t.Fatalf("policy = %d %v", r.status, r.body)
		}
		return r.body
	}
	feat := []string{"tacacs"}
	if p := policy(map[string]any{"features": feat}); p["tacacs"] != nil {
		t.Fatalf("tacacs while off: %v", p)
	}
	admin.must(200, "PUT", "/tacacs/settings", map[string]any{"enabled": true})
	if p := policy(map[string]any{"features": []string{"radius"}}); p["tacacs"] != nil {
		t.Fatalf("tacacs without the feature: %v", p)
	}
	tac := policy(map[string]any{"features": feat})["tacacs"].(map[string]any)
	devices := tac["devices"].([]any)
	secrets := map[string]string{}
	for _, d := range devices {
		d := d.(map[string]any)
		secrets[d["id"].(string)] = d["secret"].(string)
	}
	if tac["domain"] != "entreprise.lan" || secrets[id1] != secret1 || secrets[id2] != "Secret-Tacacs-Fictif-01" {
		t.Fatalf("tacacs = %v", tac)
	}
	rules := tac["rules"].([]any)
	ru1 := rules[0].(map[string]any)
	if len(rules) != 2 || !slices.Equal(anyStrings(ru1["members"]), []string{"claire.bernard", "louis.petit"}) || ru1["privilege"] != float64(1) ||
		!slices.Equal(anyStrings(ru1["deny"]), []string{"show running-config"}) || !slices.Equal(anyStrings(ru1["devices"]), []string{id1}) {
		t.Fatalf("rules = %v", rules)
	}
	// A rule naming only disabled devices applies to none.
	admin.must(200, "PATCH", "/tacacs/devices/"+id1, map[string]any{"enabled": false})
	tac2 := policy(map[string]any{"features": feat})["tacacs"].(map[string]any)
	if tac2["revision"] == tac["revision"] || len(tac2["devices"].([]any)) != 1 || len(tac2["rules"].([]any)) != 1 {
		t.Fatalf("tacacs = %v", tac2)
	}
	admin.must(200, "PATCH", "/tacacs/devices/"+id1, map[string]any{"enabled": true})

	// Report: state and events.
	now := time.Now().UTC().Truncate(time.Second)
	policy(map[string]any{"features": feat, "tacacs": map[string]any{"running": true, "revision": tac["revision"], "events": []map[string]any{
		{"at": now.Add(-3 * time.Minute), "device": id1, "user": "louis.petit", "remote": "198.51.100.20", "kind": "login", "result": "accept", "rule": "Reseau lecture", "privilege": 1},
		{"at": now.Add(-2 * time.Minute), "device": id1, "user": "louis.petit", "kind": "command", "result": "reject", "reason": "command_denied", "command": "show running-config"},
		{"at": now.Add(-time.Minute), "device": id2, "user": "claire.bernard", "kind": "accounting", "result": "stop", "command": "configure terminal", "privilege": 99},
		{"at": now, "device": id1, "user": "x", "kind": "login", "result": "stop"},
		{"at": now, "device": id1, "user": "x", "kind": "autre", "result": "accept"},
	}}})
	ev := admin.must(200, "GET", "/tacacs/events", nil)["events"].([]any)
	if len(ev) != 3 {
		t.Fatalf("events = %v", ev)
	}
	if e := ev[0].(map[string]any); e["device"] != "Commutateurs acces" || e["kind"] != "accounting" || e["privilege"] != float64(15) || e["controller"] != "dc1" {
		t.Fatalf("event = %v", e)
	}
	if ev := admin.must(200, "GET", "/tacacs/events?q=RUNNING", nil)["events"].([]any); len(ev) != 1 || ev[0].(map[string]any)["reason"] != "command_denied" {
		t.Fatalf("search = %v", ev)
	}
	if ev := admin.must(200, "GET", "/tacacs/events?kind=login&device="+id1, nil)["events"].([]any); len(ev) != 1 || ev[0].(map[string]any)["remote"] != "198.51.100.20" {
		t.Fatalf("logins = %v", ev)
	}
	admin.expectErr(422, "validation_failed", "GET", "/tacacs/events?kind=autre", nil)
	admin.expectErr(422, "validation_failed", "GET", "/tacacs/events?result=peut-etre", nil)
	st = admin.must(200, "GET", "/tacacs/settings", nil)
	if c := st["controllers"].([]any); len(c) != 1 || c[0].(map[string]any)["controller_id"] != ctlID || c[0].(map[string]any)["running"] != true {
		t.Fatalf("settings = %v", st)
	}

	// Removal.
	admin.must(204, "DELETE", "/tacacs/rules/"+r1["id"].(string), nil)
	admin.must(204, "DELETE", "/tacacs/devices/"+id1, nil)
	admin.expectErr(404, "not_found", "DELETE", "/tacacs/devices/"+id1, nil)

	// RBAC: a read-only operator reads, does not change.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/tacacs/devices", nil)
	ro.must(200, "GET", "/tacacs/events", nil)
	ro.expectErr(403, "forbidden", "POST", "/tacacs/devices", map[string]any{"name": "Routeur", "address": "192.0.2.30"})
	ro.expectErr(403, "forbidden", "PUT", "/tacacs/settings", map[string]any{"enabled": false})

	// Audit: every change, never a secret.
	var leaks int
	if err := env.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE concat(before::text, after::text, details::text) LIKE '%' || $1 || '%'
		OR concat(before::text, after::text, details::text) LIKE '%Secret-Tacacs-Fictif-01%') FROM audit_events`, secret1).Scan(&leaks); err != nil {
		t.Fatal(err)
	}
	var actions []string
	rows, _ := env.pool.Query(ctx, `SELECT DISTINCT action FROM audit_events WHERE action LIKE 'tacacs.%'`)
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		actions = append(actions, a)
	}
	rows.Close()
	slices.Sort(actions)
	want := []string{"tacacs.device_create", "tacacs.device_delete", "tacacs.device_secret", "tacacs.device_update", "tacacs.rule_create",
		"tacacs.rule_delete", "tacacs.rule_update", "tacacs.rules_order", "tacacs.settings_update"}
	if leaks != 0 || !slices.Equal(actions, want) {
		t.Fatalf("audit: %d leaks, actions %v", leaks, actions)
	}
}
