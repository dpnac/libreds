package api

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestAutoGroupsAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	const dept = "Finance Auto9"
	u1 := admin.must(201, "POST", "/users", map[string]any{
		"given_name": "Camille", "family_name": "Perrin", "department": dept,
		"company": "Entreprise", "office": "Bâtiment B", "city": "Lyon", "country": "France", "employee_type": "Salarié",
	})["user"].(map[string]any)
	u2 := admin.must(201, "POST", "/users", map[string]any{"given_name": "Théo", "family_name": "Marchand", "department": dept})["user"].(map[string]any)
	u3 := admin.must(201, "POST", "/users", map[string]any{"given_name": "Inès", "family_name": "Lambert", "department": "Ventes Auto9"})["user"].(map[string]any)
	g := admin.must(201, "POST", "/groups", map[string]any{"name": "Test Auto Finance"})
	other := admin.must(201, "POST", "/groups", map[string]any{"name": "Test Auto Autre"})
	nested := admin.must(201, "POST", "/groups", map[string]any{"name": "Test Auto Admins"})
	gid := g["id"].(string)
	var created []map[string]any
	t.Cleanup(func() {
		for _, u := range append([]map[string]any{u1, u2, u3}, created...) {
			admin.do("DELETE", "/users/"+u["id"].(string), nil)
		}
		for _, x := range []map[string]any{g, other, nested} {
			admin.do("DELETE", "/groups/"+x["id"].(string), nil)
		}
	})
	if u1["company"] != "Entreprise" || u1["office"] != "Bâtiment B" || u1["city"] != "Lyon" || u1["country"] != "France" || u1["employee_type"] != "Salarié" {
		t.Fatalf("organisation fields = %v", u1)
	}
	if c := fieldErr(t, admin.do("PATCH", "/users/"+u3["id"].(string), map[string]any{"company": strings.Repeat("x", 65)}), "company"); c != "invalid" {
		t.Fatalf("long company: %s", c)
	}
	admin.must(200, "POST", "/groups/"+gid+"/members", map[string]any{"add": []string{u3["dn"].(string), other["dn"].(string)}})

	// Validation.
	if c := fieldErr(t, admin.do("POST", "/auto-groups", map[string]any{"conditions": []any{}}), "group_id"); c != "required" {
		t.Fatalf("no group: %s", c)
	}
	if c := fieldErr(t, admin.do("POST", "/auto-groups", map[string]any{"group_id": gid}), "conditions"); c != "required" {
		t.Fatalf("no condition: %s", c)
	}
	for _, tc := range []struct {
		cond  map[string]any
		field string
		code  string
	}{
		{map[string]any{"attribute": "manager", "operator": "equals", "values": []string{"x"}}, "conditions.0.attribute", "invalid"},
		{map[string]any{"attribute": "department", "operator": "under", "values": []string{"x"}}, "conditions.0.operator", "invalid"},
		{map[string]any{"attribute": "department", "operator": "equals"}, "conditions.0.values", "required"},
		{map[string]any{"attribute": "state", "operator": "equals", "values": []string{"actif"}}, "conditions.0.values", "invalid"},
		{map[string]any{"attribute": "ou", "operator": "under", "values": []string{"00000000-0000-0000-0000-000000000000"}}, "conditions.0.values", "unknown"},
	} {
		if c := fieldErr(t, admin.do("POST", "/auto-groups", map[string]any{"group_id": gid, "conditions": []any{tc.cond}}), tc.field); c != tc.code {
			t.Fatalf("%v: %s = %q, want %q", tc.cond, tc.field, c, tc.code)
		}
	}
	finance := []map[string]any{
		{"attribute": "department", "operator": "equals", "values": []string{strings.ToLower(dept)}},
		{"attribute": "state", "operator": "equals", "values": []string{"enabled"}},
	}
	var domainAdmins, domainUsers string
	for _, x := range admin.must(200, "GET", "/groups", nil)["groups"].([]any) {
		gr := x.(map[string]any)
		switch gr["name"] {
		case "Domain Admins":
			domainAdmins = gr["id"].(string)
		case "Domain Users":
			domainUsers = gr["id"].(string)
		}
	}
	if c := fieldErr(t, admin.do("POST", "/auto-groups", map[string]any{"group_id": domainUsers, "conditions": finance}), "group_id"); c != "builtin" {
		t.Fatalf("built-in group: %s", c)
	}
	// A group inside Domain Admins would make administrators.
	admin.must(200, "POST", "/groups/"+domainAdmins+"/members", map[string]any{"add": []string{nested["dn"].(string)}})
	t.Cleanup(func() {
		admin.do("POST", "/groups/"+domainAdmins+"/members", map[string]any{"remove": []string{nested["dn"].(string)}})
	})
	if c := fieldErr(t, admin.do("POST", "/auto-groups", map[string]any{"group_id": nested["id"], "conditions": finance}), "group_id"); c != "privileged" {
		t.Fatalf("group inside Domain Admins: %s", c)
	}
	if c := fieldErr(t, admin.do("POST", "/auto-groups/preview", map[string]any{"group_id": nested["id"], "conditions": finance}), "group_id"); c != "privileged" {
		t.Fatalf("preview of a privileged group: %s", c)
	}

	// Preview: nothing changes.
	pv := admin.must(200, "POST", "/auto-groups/preview", map[string]any{"group_id": gid, "conditions": finance})
	if pv["matching"] != float64(2) || pv["added_count"] != float64(2) || pv["removed_count"] != float64(2) {
		t.Fatalf("preview = %v", pv)
	}
	if got := memberNames(pv["added"]); !slices.Equal(got, []string{u1["login"].(string), u2["login"].(string)}) && !slices.Equal(got, []string{u2["login"].(string), u1["login"].(string)}) {
		t.Fatalf("preview added = %v", got)
	}
	removed := pv["removed"].([]any)
	kinds := map[string]string{}
	for _, m := range removed {
		mm := m.(map[string]any)
		kinds[mm["name"].(string)] = mm["kind"].(string)
	}
	if kinds[u3["login"].(string)] != "user" || kinds["Test Auto Autre"] != "other" {
		t.Fatalf("preview removed = %v", removed)
	}
	if n := len(admin.must(200, "GET", "/groups/"+gid, nil)["members"].([]any)); n != 2 {
		t.Fatalf("preview changed the group: %d members", n)
	}

	// Create: applied at once.
	saved := admin.must(201, "POST", "/auto-groups", map[string]any{"group_id": strings.ToUpper(gid), "description": "Service financier", "conditions": finance})
	rule, res := saved["rule"].(map[string]any), saved["result"].(map[string]any)
	if rule["group_id"] != strings.ToLower(gid) || rule["group_name"] != "Test Auto Finance" || rule["enabled"] != true || rule["match"] != "all" ||
		rule["last_added"] != float64(2) || rule["last_removed"] != float64(2) || rule["last_error"] != "" {
		t.Fatalf("rule = %v", rule)
	}
	if res["added_count"] != float64(2) || res["removed_count"] != float64(2) {
		t.Fatalf("result = %v", res)
	}
	if c := fieldErr(t, admin.do("POST", "/auto-groups", map[string]any{"group_id": gid, "conditions": finance}), "group_id"); c != "taken" {
		t.Fatalf("second rule: %s", c)
	}
	grp := admin.must(200, "GET", "/groups/"+gid, nil)
	if grp["auto_membership"] != true || !sameDNs(grp["members"], u1["dn"], u2["dn"]) {
		t.Fatalf("group = %v", grp)
	}
	list := admin.must(200, "GET", "/auto-groups", nil)["rules"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["members"] != float64(2) {
		t.Fatalf("list = %v", list)
	}

	// Members are not changed by hand.
	admin.expectErr(409, "managed_group", "POST", "/groups/"+gid+"/members", map[string]any{"add": []string{u3["dn"].(string)}})
	// A new account asking for the group: the rule decides.
	u4 := admin.must(201, "POST", "/users", map[string]any{"given_name": "Nina", "family_name": "Garnier", "department": "Ventes Auto9", "groups": []string{g["dn"].(string)}})["user"].(map[string]any)
	created = append(created, u4)
	if slices.ContainsFunc(strs(u4["member_of"]), func(dn string) bool { return strings.EqualFold(dn, g["dn"].(string)) }) {
		t.Fatalf("new account added by hand to a managed group: %v", u4["member_of"])
	}

	// Disabled account out, changed department in.
	admin.must(200, "PATCH", "/users/"+u2["id"].(string), map[string]any{"enabled": false})
	admin.must(200, "PATCH", "/users/"+u3["id"].(string), map[string]any{"department": dept})
	res = admin.must(200, "POST", "/auto-groups/"+gid+"/sync", nil)
	if res["added_count"] != float64(1) || res["removed_count"] != float64(1) {
		t.Fatalf("sync = %v", res)
	}
	if grp := admin.must(200, "GET", "/groups/"+gid, nil); !sameDNs(grp["members"], u1["dn"], u3["dn"]) {
		t.Fatalf("after sync = %v", grp["members"])
	}
	if res := admin.must(200, "POST", "/auto-groups/"+gid+"/sync", nil); res["added_count"] != float64(0) || res["removed_count"] != float64(0) {
		t.Fatalf("second sync = %v", res)
	}

	// Any: department or OU (the new account's OU).
	ous := admin.must(200, "GET", "/ous", nil)["ous"].([]any)
	var ouID string
	for _, o := range ous {
		if strings.EqualFold(o.(map[string]any)["dn"].(string), u4["ou"].(string)) {
			ouID = o.(map[string]any)["id"].(string)
		}
	}
	saved = admin.must(200, "PATCH", "/auto-groups/"+gid, map[string]any{"match": "any", "conditions": []map[string]any{
		{"attribute": "department", "operator": "in", "values": []string{"Comptabilité", dept}},
		{"attribute": "ou", "operator": "under", "values": []string{ouID}},
	}})
	if n := saved["result"].(map[string]any)["matching"].(float64); n < 4 {
		t.Fatalf("any: matching = %v", n)
	}
	if grp := admin.must(200, "GET", "/groups/"+gid, nil); !strings.Contains(strings.ToLower(strings.Join(strs(grp["members"]), "|")), strings.ToLower(u4["dn"].(string))) {
		t.Fatalf("OU condition: %v", grp["members"])
	}

	// Disabled rule: members kept, editable by hand.
	saved = admin.must(200, "PATCH", "/auto-groups/"+gid, map[string]any{"enabled": false})
	if saved["result"] != nil || saved["rule"].(map[string]any)["enabled"] != false {
		t.Fatalf("disabled = %v", saved)
	}
	admin.must(200, "POST", "/groups/"+gid+"/members", map[string]any{"add": []string{other["dn"].(string)}})

	// Read-only administrators read and preview, never change.
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture8", "roles": []string{"read_only"}})["initial_password"].(string)
	ro := env.client()
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture8", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd-8"})
	ro.must(200, "GET", "/auto-groups", nil)
	ro.must(200, "GET", "/auto-groups/"+gid, nil)
	ro.must(200, "POST", "/auto-groups/preview", map[string]any{"group_id": gid, "conditions": finance})
	ro.expectErr(403, "forbidden", "PATCH", "/auto-groups/"+gid, map[string]any{"enabled": true})
	ro.expectErr(403, "forbidden", "POST", "/auto-groups/"+gid+"/sync", nil)
	ro.expectErr(403, "forbidden", "DELETE", "/auto-groups/"+gid, nil)

	// A deleted group takes its rule along.
	admin.must(200, "PATCH", "/auto-groups/"+gid, map[string]any{"enabled": true})
	admin.must(204, "DELETE", "/groups/"+gid, nil)
	admin.expectErr(404, "not_found", "GET", "/auto-groups/"+gid, nil)
	admin.expectErr(404, "not_found", "DELETE", "/auto-groups/"+gid, nil)

	var actions []string
	rows, err := env.pool.Query(context.Background(), `SELECT action FROM audit_events WHERE target_type = 'auto_group' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, a)
	}
	want := []string{"auto_group.create", "auto_group.sync", "auto_group.sync", "auto_group.update", "auto_group.sync", "auto_group.update", "auto_group.update", "auto_group.sync", "auto_group.delete"}
	if !slices.Equal(actions, want) {
		t.Fatalf("audit = %v\nwant    %v", actions, want)
	}
}

func memberNames(v any) []string {
	var out []string
	for _, m := range v.([]any) {
		out = append(out, m.(map[string]any)["name"].(string))
	}
	return out
}

func sameDNs(got any, want ...any) bool {
	g := strs(got)
	if len(g) != len(want) {
		return false
	}
	for _, w := range want {
		if !slices.ContainsFunc(g, func(dn string) bool { return strings.EqualFold(dn, w.(string)) }) {
			return false
		}
	}
	return true
}
