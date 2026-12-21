package api

import (
	"context"
	"strings"
	"testing"
	"time"
)

// binEntry returns the recycle bin entry of id, nil when not listed.
func binEntry(c *client, id string) map[string]any {
	c.env.t.Helper()
	for _, o := range c.must(200, "GET", "/recycle-bin", nil)["objects"].([]any) {
		if o := o.(map[string]any); o["id"] == id {
			return o
		}
	}
	return nil
}

func TestRecycleBinAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	_, codes := admin.enroll()
	ctx := context.Background()

	var usersOU string
	for _, o := range admin.must(200, "GET", "/ous", nil)["ous"].([]any) {
		if o := o.(map[string]any); o["name"] == "Utilisateurs" {
			usersOU = o["dn"].(string)
		}
	}
	ou := admin.must(201, "POST", "/ous", map[string]any{"name": "Agence Test Corbeille", "parent": usersOU, "description": "Agence de test"})
	grp := admin.must(201, "POST", "/groups", map[string]any{"name": "Test API Corbeille", "description": "Équipe"})
	list := admin.must(201, "POST", "/groups", map[string]any{"name": "Test API Corbeille Liste", "type": "distribution", "description": "Liste"})
	boss := admin.must(201, "POST", "/users", map[string]any{"given_name": "Emma", "family_name": "Moreau", "ou": ou["dn"]})["user"].(map[string]any)
	u := admin.must(201, "POST", "/users", map[string]any{
		"given_name": "Léa", "family_name": "Petit", "ou": ou["dn"], "title": "Comptable", "department": "Finance",
		"phone": "+33 1 00 00 00 00", "groups": []string{grp["dn"].(string)},
	})["user"].(map[string]any)
	id := u["id"].(string)
	u = admin.must(200, "PATCH", "/users/"+id, map[string]any{"manager": boss["dn"], "aliases": []string{"compta@entreprise.fr"}})
	admin.must(200, "POST", "/groups/"+list["id"].(string)+"/members", map[string]any{"add": []string{u["dn"].(string), boss["dn"].(string)}})
	box := admin.must(201, "POST", "/shared-mailboxes", map[string]any{"name": "Contact Corbeille", "mail": "contact.corbeille@entreprise.fr"})
	t.Cleanup(func() { _ = env.samba.DeleteUser(ctx, box["id"].(string)) })
	admin.must(200, "PUT", "/shared-mailboxes/"+box["id"].(string)+"/access", map[string]any{"grants": []map[string]any{
		{"principal_id": id, "access": "full", "send_as": true},
	}})
	countAccess := func() int {
		var n int
		if err := env.pool.QueryRow(ctx, `SELECT count(*) FROM shared_mailbox_access WHERE principal_guid = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Deleted: listed with what LibreDS kept.
	admin.must(204, "DELETE", "/users/"+id, nil)
	if countAccess() != 0 {
		t.Fatal("access kept after the deletion")
	}
	e := binEntry(admin, id)
	if e == nil || e["kind"] != "user" || e["kept"] != true || e["login"] != u["login"] || e["display_name"] != "Léa Petit" ||
		e["mail"] != u["mail"] || e["groups"].(float64) != 2 || e["deleted_by"] != adminUser || e["enabled"] != true || e["privileged"] == true {
		t.Fatalf("recycle bin entry = %v", e)
	}
	deleted, _ := time.Parse(time.RFC3339, e["deleted_at"].(string))
	until, _ := time.Parse(time.RFC3339, e["restorable_until"].(string))
	if d := until.Sub(deleted); d < 24*time.Hour {
		t.Fatalf("restorable for %v", d)
	}

	// A helpdesk administrator sees it but cannot restore it.
	hp := admin.must(201, "POST", "/admins", map[string]any{"username": "support3", "roles": []string{"helpdesk"}})["initial_password"].(string)
	hd := env.client()
	hd.must(200, "POST", "/auth/login", map[string]string{"username": "support3", "password": hp})
	hd.enroll()
	hd.must(200, "POST", "/me/password", map[string]string{"current_password": hp, "new_password": "Another-passw0rd"})
	if binEntry(hd, id) == nil {
		t.Fatal("helpdesk does not see the recycle bin")
	}
	hd.expectErr(403, "forbidden", "POST", "/recycle-bin/"+id+"/restore", map[string]any{})
	hd.expectErr(403, "forbidden", "POST", "/recycle-bin/"+id+"/forget", map[string]any{"current_code": codes[0]})

	// Restored whole: attributes, manager, groups, access, a new password.
	r := admin.must(200, "POST", "/recycle-bin/"+id+"/restore", map[string]any{})
	back := r["user"].(map[string]any)
	pw, _ := r["password"].(string)
	if r["kind"] != "user" || r["kept"] != true || len(pw) < 14 || r["must_change_password"] != true || len(r["warnings"].([]any)) != 0 {
		t.Fatalf("restore = %v", r)
	}
	if back["id"] != id || back["sid"] != u["sid"] || back["dn"] != u["dn"] || back["title"] != "Comptable" || back["department"] != "Finance" ||
		back["phone"] != "+33 1 00 00 00 00" || back["manager"] != boss["dn"] || back["mail"] != u["mail"] || back["upn"] != u["upn"] ||
		back["enabled"] != true || back["must_change_password"] != true || len(back["member_of"].([]any)) != 2 {
		t.Fatalf("restored user = %v", back)
	}
	if a := back["aliases"].([]any); len(a) != 1 || a[0] != "compta@entreprise.fr" {
		t.Fatalf("aliases = %v", a)
	}
	if countAccess() != 1 {
		t.Fatal("shared mailbox access not restored")
	}
	if binEntry(admin, id) != nil {
		t.Fatal("restored user still in the recycle bin")
	}
	var leaks, restores int
	if err := env.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE concat(before::text, after::text, details::text) LIKE '%' || $1 || '%'),
  count(*) FILTER (WHERE action = 'users.restore' AND target_id = $2) FROM audit_events`, pw, id).Scan(&leaks, &restores); err != nil || leaks != 0 || restores != 1 {
		t.Fatalf("audit: %d leaks, %d restores, %v", leaks, restores, err)
	}
	admin.expectErr(404, "not_found", "POST", "/recycle-bin/"+id+"/restore", map[string]any{})

	// Its address and account name were taken meanwhile.
	admin.must(204, "DELETE", "/users/"+id, nil)
	other := admin.must(201, "POST", "/users", map[string]any{"given_name": "Camille", "family_name": "Bernard", "ou": ou["dn"]})["user"].(map[string]any)
	admin.must(200, "PATCH", "/users/"+other["id"].(string), map[string]any{"aliases": []string{"compta@entreprise.fr"}})
	again := admin.must(201, "POST", "/users", map[string]any{"given_name": "Léa", "family_name": "Petit", "ou": ou["dn"]})["user"].(map[string]any)
	if again["login"] != u["login"] {
		t.Fatalf("namesake login = %v", again["login"])
	}
	admin.expectErr(409, "login_taken", "POST", "/recycle-bin/"+id+"/restore", map[string]any{})
	admin.must(204, "DELETE", "/users/"+again["id"].(string), nil)
	r = admin.must(200, "POST", "/recycle-bin/"+id+"/restore", map[string]any{})
	if w := r["warnings"].([]any); len(w) != 1 || w[0].(map[string]any)["code"] != "address_taken" || w[0].(map[string]any)["value"] != "compta@entreprise.fr" {
		t.Fatalf("warnings = %v", r["warnings"])
	}
	// The namesake deleted last is listed, without being privileged.
	if e := binEntry(admin, again["id"].(string)); e == nil || e["kept"] != true {
		t.Fatalf("namesake entry = %v", e)
	}

	// A group comes back with its members and address.
	admin.must(204, "DELETE", "/groups/"+list["id"].(string), nil)
	if e := binEntry(admin, list["id"].(string)); e == nil || e["kind"] != "group" || e["members"].(float64) != 2 || e["mail"] != list["mail"] {
		t.Fatalf("group entry = %v", e)
	}
	g := admin.must(200, "POST", "/recycle-bin/"+list["id"].(string)+"/restore", map[string]any{})["group"].(map[string]any)
	if g["mail"] != list["mail"] || g["description"] != "Liste" || g["type"] != "distribution" || len(g["members"].([]any)) != 2 {
		t.Fatalf("restored group = %v", g)
	}

	// An OU deleted after its content comes back first.
	sub := admin.must(201, "POST", "/ous", map[string]any{"name": "Agence Test Annexe", "parent": ou["dn"], "description": "Annexe"})
	tmp := admin.must(201, "POST", "/users", map[string]any{"given_name": "Camille", "family_name": "Bernard", "ou": sub["dn"]})["user"].(map[string]any)
	admin.must(204, "DELETE", "/users/"+tmp["id"].(string), nil)
	admin.must(204, "DELETE", "/ous/"+sub["id"].(string), nil)
	res := admin.do("POST", "/recycle-bin/"+tmp["id"].(string)+"/restore", map[string]any{})
	if res.status != 409 || res.errCode() != "parent_missing" {
		t.Fatalf("restore under a deleted OU = %d %v", res.status, res.body)
	}
	if p := res.body["error"].(map[string]any)["details"].(map[string]any)["parent"].(map[string]any); p["id"] != sub["id"] || p["name"] != "Agence Test Annexe" {
		t.Fatalf("parent = %v", p)
	}
	o := admin.must(200, "POST", "/recycle-bin/"+sub["id"].(string)+"/restore", map[string]any{})["ou"].(map[string]any)
	if o["dn"] != sub["dn"] || o["description"] != "Annexe" {
		t.Fatalf("restored OU = %v", o)
	}
	if u := admin.must(200, "POST", "/recycle-bin/"+tmp["id"].(string)+"/restore", map[string]any{})["user"].(map[string]any); u["ou"] != sub["dn"] {
		t.Fatalf("restored into %v", u["ou"])
	}

	// Elsewhere when asked; a shared mailbox comes back without a password
	// shown and stays disabled.
	admin.must(204, "DELETE", "/shared-mailboxes/"+box["id"].(string), nil)
	sh := admin.must(200, "POST", "/recycle-bin/"+box["id"].(string)+"/restore", map[string]any{})
	if sh["password"] != nil || sh["user"].(map[string]any)["enabled"] != false || sh["user"].(map[string]any)["shared_mailbox"] != true || countAccess() != 1 {
		t.Fatalf("restored shared mailbox = %v", sh)
	}
	admin.must(204, "DELETE", "/users/"+tmp["id"].(string), nil)
	admin.expectErr(409, "shared_mailbox_ou", "POST", "/recycle-bin/"+tmp["id"].(string)+"/restore",
		map[string]any{"ou": sh["user"].(map[string]any)["ou"]})
	// A namesake lives there.
	admin.expectErr(409, "name_taken", "POST", "/recycle-bin/"+tmp["id"].(string)+"/restore", map[string]any{"ou": ou["dn"]})
	tmp = admin.must(200, "POST", "/recycle-bin/"+tmp["id"].(string)+"/restore", map[string]any{"ou": usersOU})["user"].(map[string]any)
	if tmp["ou"] != usersOU {
		t.Fatalf("restored into %v", tmp["ou"])
	}

	// A member of an administration group needs admins.write.
	if _, err := env.pool.Exec(ctx, `INSERT INTO roles (id, name, permissions) VALUES ('dir_manager', 'Annuaire', '{users.read,users.write,groups.write}')`); err != nil {
		t.Fatal(err)
	}
	dm := admin.must(201, "POST", "/admins", map[string]any{"username": "annuaire1", "roles": []string{"dir_manager"}})["initial_password"].(string)
	mgr := env.client()
	mgr.must(200, "POST", "/auth/login", map[string]string{"username": "annuaire1", "password": dm})
	mgr.enroll()
	mgr.must(200, "POST", "/me/password", map[string]string{"current_password": dm, "new_password": "Another-passw0rd"})
	gs, err := env.samba.Groups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range gs {
		if strings.EqualFold(x.Name, "Domain Admins") {
			if err := env.samba.AddMembers(ctx, x.GUID, []string{tmp["dn"].(string)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	admin.must(204, "DELETE", "/users/"+tmp["id"].(string), nil)
	if e := binEntry(mgr, tmp["id"].(string)); e == nil || e["privileged"] != true {
		t.Fatalf("privileged entry = %v", e)
	}
	mgr.expectErr(403, "privilege_escalation", "POST", "/recycle-bin/"+tmp["id"].(string)+"/restore", map[string]any{})
	// groups.write is enough for a group, which gets its members back.
	admin.must(204, "DELETE", "/groups/"+grp["id"].(string), nil)
	mgr.expectErr(400, "invalid_json", "POST", "/recycle-bin/"+grp["id"].(string)+"/restore", map[string]any{"x": 1})
	if g := mgr.must(200, "POST", "/recycle-bin/"+grp["id"].(string)+"/restore", map[string]any{})["group"].(map[string]any); len(g["members"].([]any)) != 1 {
		t.Fatalf("restored group members = %v", g["members"])
	}

	// Deleted for good: global administrators only, with a code.
	mgr.expectErr(403, "forbidden", "POST", "/recycle-bin/"+tmp["id"].(string)+"/forget", map[string]any{"current_code": "000000"})
	admin.expectErr(422, "invalid_current_code", "POST", "/recycle-bin/"+tmp["id"].(string)+"/forget", map[string]any{"current_code": "000000"})
	admin.must(204, "POST", "/recycle-bin/"+tmp["id"].(string)+"/forget", map[string]any{"current_code": codes[0]})
	if binEntry(admin, tmp["id"].(string)) != nil {
		t.Fatal("forgotten object still listed")
	}
	admin.expectErr(404, "not_found", "POST", "/recycle-bin/"+tmp["id"].(string)+"/restore", map[string]any{})
	admin.expectErr(404, "not_found", "POST", "/recycle-bin/"+tmp["id"].(string)+"/forget", map[string]any{"current_code": codes[1]})
	var kept, forgets int
	if err := env.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM recycle_bin WHERE object_guid = $1 AND snapshot IS NOT NULL),
  (SELECT count(*) FROM audit_events WHERE action = 'recycle_bin.forget' AND target_id = $1)`, tmp["id"]).Scan(&kept, &forgets); err != nil || kept != 0 || forgets != 1 {
		t.Fatalf("after forget: %d copies, %d audit events, %v", kept, forgets, err)
	}
}
