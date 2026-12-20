package api

import (
	"strings"
	"testing"
)

func TestSharedMailboxesAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	u1 := admin.must(201, "POST", "/users", map[string]any{"given_name": "Manon", "family_name": "Lefèvre"})["user"].(map[string]any)
	u2 := admin.must(201, "POST", "/users", map[string]any{"given_name": "Hugo", "family_name": "Fontaine"})["user"].(map[string]any)
	u3 := admin.must(201, "POST", "/users", map[string]any{"given_name": "Chloé", "family_name": "Roux"})["user"].(map[string]any)
	inner := admin.must(201, "POST", "/groups", map[string]any{"name": "Test BAL Accueil"})
	outer := admin.must(201, "POST", "/groups", map[string]any{"name": "Test BAL Standard"})
	t.Cleanup(func() {
		for _, u := range []map[string]any{u1, u2, u3} {
			admin.do("DELETE", "/users/"+u["id"].(string), nil)
		}
		admin.do("DELETE", "/groups/"+inner["id"].(string), nil)
		admin.do("DELETE", "/groups/"+outer["id"].(string), nil)
	})
	// Nested: Standard ⊃ Accueil ⊃ Hugo.
	admin.must(200, "POST", "/groups/"+inner["id"].(string)+"/members", map[string]any{"add": []string{u2["dn"].(string)}})
	admin.must(200, "POST", "/groups/"+outer["id"].(string)+"/members", map[string]any{"add": []string{inner["dn"].(string)}})

	if got := admin.must(200, "GET", "/shared-mailboxes", nil)["shared_mailboxes"].([]any); len(got) != 0 {
		t.Fatalf("shared mailboxes before any: %v", got)
	}
	if c := fieldErr(t, admin.do("POST", "/shared-mailboxes", map[string]any{"name": "Contact", "mail": "pas une adresse"}), "mail"); c != "invalid" {
		t.Fatalf("invalid mail: %s", c)
	}
	if c := fieldErr(t, admin.do("POST", "/shared-mailboxes", map[string]any{"name": "Contact", "mail": u1["mail"]}), "mail"); c != "taken" {
		t.Fatalf("taken mail: %s", c)
	}
	box := admin.must(201, "POST", "/shared-mailboxes", map[string]any{
		"name": "Contact test", "mail": "Contact.Test@entreprise.fr", "aliases": []string{"accueil.test@entreprise.fr"},
	})
	id := box["id"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/shared-mailboxes/"+id, nil) })
	if box["mail"] != "contact.test@entreprise.fr" || box["login"] != "contact.test" || !strings.HasPrefix(box["dn"].(string), "CN=Contact test,OU=Boîtes partagées,") {
		t.Fatalf("box = %v", box)
	}
	if a := strs(box["aliases"]); len(a) != 1 || a[0] != "accueil.test@entreprise.fr" {
		t.Fatalf("aliases = %v", a)
	}
	acct := admin.must(200, "GET", "/users/"+id, nil)
	if acct["enabled"] != false || acct["shared_mailbox"] != true {
		t.Fatalf("account = %v", acct)
	}

	// No sign-in with a shared mailbox, no ordinary account in its OU.
	admin.expectErr(409, "shared_mailbox", "POST", "/users/"+id+"/password", map[string]any{})
	admin.expectErr(409, "shared_mailbox", "PATCH", "/users/"+id, map[string]any{"enabled": true})
	ou := acct["ou"].(string)
	admin.expectErr(409, "shared_mailbox_ou", "POST", "/users/"+u3["id"].(string)+"/move", map[string]any{"ou": ou})
	admin.expectErr(409, "shared_mailbox_ou", "POST", "/users", map[string]any{"given_name": "Paul", "family_name": "Girard", "ou": ou})

	// Access: a user (send as only), a nested group (full), a user (read).
	if c := fieldErr(t, admin.do("PUT", "/shared-mailboxes/"+id+"/access", map[string]any{"grants": []map[string]any{
		{"principal_id": id, "access": "read"},
	}}), "grants.0.principal_id"); c != "shared_mailbox" {
		t.Fatalf("box as member: %s", c)
	}
	if c := fieldErr(t, admin.do("PUT", "/shared-mailboxes/"+id+"/access", map[string]any{"grants": []map[string]any{
		{"principal_id": u1["id"], "access": "all"},
	}}), "grants.0.access"); c != "invalid" {
		t.Fatalf("bad access: %s", c)
	}
	got := admin.must(200, "PUT", "/shared-mailboxes/"+id+"/access", map[string]any{"grants": []map[string]any{
		{"principal_id": u1["id"], "access": "none", "send_as": true},
		{"principal_id": outer["id"], "access": "full"},
		{"principal_id": u3["id"], "access": "read", "send_as": false},
		{"principal_id": u2["id"], "access": "none"}, // nothing: dropped
	}})
	grants := got["grants"].([]any)
	if len(grants) != 3 || got["members"].(float64) != 3 {
		t.Fatalf("grants = %v members = %v", grants, got["members"])
	}
	if g := grants[0].(map[string]any); g["kind"] != "group" || g["name"] != "Test BAL Standard" {
		t.Fatalf("group grant = %v", g)
	}

	// The mail server reads the mailboxes with its auth client token.
	cr := admin.must(201, "POST", "/auth-clients", map[string]any{"name": "Serveur de messagerie", "usages": []string{"imap", "smtp"}})
	mail := env.client()
	mail.hdr = []string{"Authorization", "Bearer " + cr["token"].(string)}
	sync := mail.must(200, "GET", "/mail/sync", nil)
	boxes := sync["mailboxes"].([]any)
	if len(boxes) != 1 {
		t.Fatalf("sync mailboxes = %v", boxes)
	}
	b := boxes[0].(map[string]any)
	if b["mail"] != "contact.test@entreprise.fr" || b["login"] != "contact.test" {
		t.Fatalf("sync box = %v", b)
	}
	members := map[string]map[string]any{}
	for _, m := range b["members"].([]any) {
		mm := m.(map[string]any)
		members[mm["login"].(string)] = mm
	}
	check := func(u map[string]any, access string, send bool) {
		t.Helper()
		m := members[u["login"].(string)]
		if m == nil || m["access"] != access || m["send_as"] != send || m["mail"] != u["mail"] {
			t.Fatalf("member %v = %v, want %s %v", u["login"], m, access, send)
		}
	}
	check(u1, "none", true)
	check(u2, "full", false) // through two nested groups
	check(u3, "read", false)
	accounts := map[string]bool{}
	for _, a := range sync["accounts"].([]any) {
		accounts[a.(map[string]any)["login"].(string)] = true
	}
	if !accounts[u1["login"].(string)] || accounts["contact.test"] {
		t.Fatalf("accounts = %v", accounts)
	}
	smtpOnly := admin.must(201, "POST", "/auth-clients", map[string]any{"name": "Relais", "usages": []string{"smtp"}})
	relay := env.client()
	relay.hdr = []string{"Authorization", "Bearer " + smtpOnly["token"].(string)}
	relay.expectErr(403, "mail_sync_not_allowed", "GET", "/mail/sync", nil)
	env.client().expectErr(401, "unauthorized", "GET", "/mail/sync", nil)

	// A disabled member loses access; a deleted group's grant goes away.
	admin.must(200, "PATCH", "/users/"+u3["id"].(string), map[string]any{"enabled": false})
	admin.must(204, "DELETE", "/groups/"+outer["id"].(string), nil)
	sync = mail.must(200, "GET", "/mail/sync", nil)
	b = sync["mailboxes"].([]any)[0].(map[string]any)
	if ms := b["members"].([]any); len(ms) != 1 || ms[0].(map[string]any)["login"] != u1["login"] {
		t.Fatalf("members after changes = %v", ms)
	}
	if g := admin.must(200, "GET", "/shared-mailboxes/"+id, nil)["grants"].([]any); len(g) != 2 {
		t.Fatalf("grants after group deletion = %v", g)
	}

	// Rename and change addresses.
	up := admin.must(200, "PATCH", "/shared-mailboxes/"+id, map[string]any{"name": "Accueil test", "aliases": []string{}})
	if up["name"] != "Accueil test" || len(strs(up["aliases"])) != 0 {
		t.Fatalf("updated = %v", up)
	}
	admin.expectErr(404, "not_found", "GET", "/shared-mailboxes/"+u1["id"].(string), nil)

	ev := admin.must(200, "GET", "/audit?action=shared_mailbox.&limit=20", nil)["events"].([]any)
	actions := map[string]bool{}
	for _, e := range ev {
		actions[e.(map[string]any)["action"].(string)] = true
	}
	for _, a := range []string{"shared_mailbox.create", "shared_mailbox.access", "shared_mailbox.update"} {
		if !actions[a] {
			t.Fatalf("audit lacks %s: %v", a, actions)
		}
	}

	admin.must(204, "DELETE", "/shared-mailboxes/"+id, nil)
	admin.expectErr(404, "not_found", "GET", "/users/"+id, nil)
	if got := mail.must(200, "GET", "/mail/sync", nil)["mailboxes"].([]any); len(got) != 0 {
		t.Fatalf("sync after deletion = %v", got)
	}

	if ev := admin.must(200, "GET", "/audit?action=shared_mailbox.delete&limit=5", nil)["events"].([]any); len(ev) != 1 {
		t.Fatalf("delete audit = %v", ev)
	}
}
