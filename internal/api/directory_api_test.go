package api

import (
	"context"
	"crypto/x509"
	"os"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/devices"
	"github.com/dpnac/libreds/internal/dirsvc"
	"github.com/dpnac/libreds/internal/samba"
	"github.com/dpnac/libreds/internal/smartcard"
)

// useTestDirectory points the directory service at the Samba test DC
// (scripts/samba-testdc.sh), bound as Administrator.
func (e *testEnv) useTestDirectory() {
	e.t.Helper()
	addr := os.Getenv("LIBREDS_TEST_SAMBA_ADDRESS")
	if addr == "" {
		e.t.Skip("LIBREDS_TEST_SAMBA_ADDRESS not set")
	}
	ca, err := os.ReadFile(os.Getenv("LIBREDS_TEST_SAMBA_CA"))
	if err != nil {
		e.t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	d, err := samba.New(samba.Config{
		Domain:   os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN"),
		Servers:  []samba.Server{{Hostname: os.Getenv("LIBREDS_TEST_SAMBA_HOSTNAME"), Address: addr}},
		BindUser: os.Getenv("LIBREDS_TEST_SAMBA_USER"), BindPassword: os.Getenv("LIBREDS_TEST_SAMBA_PASSWORD"),
		RootCAs: roots,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	ctx := context.Background()
	for _, ou := range []string{d.UsersOU(), d.GroupsOU()} {
		if err := d.EnsureOU(ctx, ou); err != nil {
			e.t.Fatal(err)
		}
	}
	e.samba = d
	e.server.dir = dirsvc.New(e.pool, func(context.Context) (dirsvc.Connector, error) { return d, nil }, dc.ServiceAccount)
	e.server.dir.SetRevoker(e.server.apppass)
	e.server.dir.AddCertificateRevoker(e.server.ssh)
	if e.server.sshkeys != nil {
		e.server.dir.AddCertificateRevoker(e.server.sshkeys)
	}
	if e.server.autogroups != nil {
		e.server.autogroups.SetDirectory(e.server.dir)
		e.server.dir.SetManagedGroups(e.server.autogroups)
	}
	if e.server.elevation != nil {
		e.server.dir.AddCertificateRevoker(e.server.elevation)
		e.server.elevation.SetDirectory(e.server.dir)
	}
	if e.server.smartcard != nil {
		e.server.dir.AddCertificateRevoker(e.server.smartcard)
		dir := e.server.dir
		e.server.smartcard.Dir = func(context.Context) (smartcard.Directory, error) { return dir, nil }
	}
	if e.server.compliance != nil {
		e.server.compliance.Dir = e.server.dir
	}
	if sc := e.server.secscore; sc != nil {
		sc.Users, sc.Groups, sc.PasswordPolicy = e.server.dir.Users, e.server.dir.Groups, e.server.dir.DomainPasswordPolicy
	}
	domain := os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN")
	box := e.server.devices.Box
	e.server.devices = devices.New(e.pool, func(context.Context) (devices.Directory, error) { return d, nil },
		func(context.Context) (agentproto.Domain, error) {
			return agentproto.Domain{
				Name: domain, Realm: strings.ToUpper(domain), NetBIOS: strings.ToUpper(strings.Split(domain, ".")[0]),
				Controllers: []agentproto.Controller{{Hostname: os.Getenv("LIBREDS_TEST_SAMBA_HOSTNAME") + "." + domain, Address: addr}},
			}, nil
		})
	e.server.devices.Box = box
	e.server.devices.SSH = e.server.ssh
	srv := e.server
	e.server.devices.Installer = func() (string, int64, error) { return srv.agentMSI.info() }
	if e.server.sshkeys != nil {
		e.server.devices.SSHKeys = e.server.sshkeys
	}
	if e.server.elevation != nil {
		e.server.devices.Elevations = e.server.elevation
	}
	// Leftovers of an interrupted run.
	cleanup := func() {
		us, _ := d.Users(ctx)
		for _, u := range us {
			if strings.HasPrefix(u.Login, "c.bernard") || strings.HasPrefix(u.Login, "l.petit") || strings.HasPrefix(u.Login, "e.moreau") {
				_ = d.DeleteUser(ctx, u.GUID)
			}
		}
		gs, _ := d.Groups(ctx)
		for _, g := range gs {
			if strings.HasPrefix(g.Name, "Test API") {
				_ = d.DeleteGroup(ctx, g.GUID)
			}
		}
		for _, n := range []string{"srvapi1", "srvapi2"} { // devices tests
			_ = d.DeleteComputer(ctx, n)
		}
		ous, _ := d.OUs(ctx)
		for i := len(ous) - 1; i >= 0; i-- {
			if strings.HasPrefix(ous[i].Name, "Agence Test") {
				_ = d.DeleteOU(ctx, ous[i].GUID)
			}
		}
	}
	cleanup()
	e.t.Cleanup(cleanup)
}

func TestDirectoryNotReady(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	admin.expectErr(409, "directory_not_ready", "GET", "/users", nil)
	admin.expectErr(409, "directory_not_ready", "POST", "/groups", map[string]any{"name": "Comptabilité"})
	// Templates live in PostgreSQL: usable before the domain exists.
	admin.must(201, "POST", "/user-templates", map[string]any{"name": "Comptabilité", "title": "Comptable"})
	admin.expectErr(422, "validation_failed", "POST", "/user-templates", map[string]any{"name": "Comptabilité"})
}

func TestDirectoryAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	// OUs: the default layout exists and is protected.
	ous := admin.must(200, "GET", "/ous", nil)["ous"].([]any)
	var usersOU, usersOUID string
	for _, o := range ous {
		o := o.(map[string]any)
		if o["name"] == "Utilisateurs" {
			usersOU, usersOUID = o["dn"].(string), o["id"].(string)
		}
	}
	if usersOU == "" {
		t.Fatalf("OU=Utilisateurs missing: %v", ous)
	}
	admin.expectErr(409, "protected", "DELETE", "/ous/"+usersOUID, nil)
	lyon := admin.must(201, "POST", "/ous", map[string]any{"name": "Agence Test Lyon", "parent": usersOU, "description": "Agence de Lyon"})
	admin.expectErr(409, "exists", "POST", "/ous", map[string]any{"name": "Agence Test Lyon", "parent": usersOU})
	admin.expectErr(422, "validation_failed", "POST", "/ous", map[string]any{"name": " "})

	// Groups.
	sec := admin.must(201, "POST", "/groups", map[string]any{"name": "Test API Compta", "description": "Comptabilité"})
	if sec["type"] != "security" || sec["mail"] != nil && sec["mail"] != "" {
		t.Fatalf("security group = %v", sec)
	}
	if sec["description"] != "Comptabilité" {
		t.Fatalf("description not kept at creation: %v", sec)
	}
	for _, g := range admin.must(200, "GET", "/groups", nil)["groups"].([]any) {
		if gm := g.(map[string]any); gm["id"] == sec["id"] && gm["description"] != "Comptabilité" {
			t.Fatalf("listed group = %v", gm)
		}
	}
	if g := admin.must(200, "PATCH", "/groups/"+sec["id"].(string), map[string]any{"description": "Comptabilité générale", "mail": ""}); g["description"] != "Comptabilité générale" {
		t.Fatalf("patched group = %v", g)
	}
	dist := admin.must(201, "POST", "/groups", map[string]any{"name": "Test API Équipe Lyon", "type": "distribution"})
	if dist["mail"] != "test-api-equipe-lyon@entreprise.fr" || dist["scope"] != "universal" {
		t.Fatalf("distribution group = %v", dist)
	}
	admin.expectErr(422, "validation_failed", "POST", "/groups", map[string]any{"name": "a/b"})
	admin.expectErr(409, "exists", "POST", "/groups", map[string]any{"name": "Test API Compta"})

	// Templates.
	tpl := admin.must(201, "POST", "/user-templates", map[string]any{
		"name": "Comptable Lyon", "ou": lyon["dn"], "groups": []string{sec["dn"].(string)}, "title": "Comptable", "department": "Finance",
	})

	// Users: login, addresses and password follow the conventions.
	p := admin.must(200, "GET", "/users/proposal?given_name=Camille&family_name=Bernard", nil)
	if p["login"] != "c.bernard" || p["mail"] != "camille.bernard@entreprise.fr" || p["upn"] != "c.bernard@entreprise.fr" {
		t.Fatalf("proposal = %v", p)
	}
	admin.expectErr(422, "validation_failed", "POST", "/users", map[string]any{"given_name": "Camille"})
	r := admin.must(201, "POST", "/users", map[string]any{"given_name": "Camille", "family_name": "Bernard", "template": tpl["id"]})
	u1 := r["user"].(map[string]any)
	pw := r["password"].(string)
	if u1["login"] != "c.bernard" || u1["mail"] != "camille.bernard@entreprise.fr" || u1["title"] != "Comptable" ||
		u1["ou"] != lyon["dn"] || u1["must_change_password"] != true || u1["enabled"] != true || len(pw) != 14 {
		t.Fatalf("created = %v (password length %d)", r, len(pw))
	}
	if m := u1["member_of"].([]any); len(m) != 1 || m[0] != sec["dn"] {
		t.Fatalf("member_of = %v", u1["member_of"])
	}
	var leaks int
	if err := env.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events
WHERE concat(before::text, after::text, details::text) LIKE '%' || $1 || '%'`, pw).Scan(&leaks); err != nil || leaks != 0 {
		t.Fatalf("password in the audit log: %d, %v", leaks, err)
	}
	// A namesake gets a numeric suffix, on the login and the address.
	u2 := admin.must(201, "POST", "/users", map[string]any{"given_name": "Camille", "family_name": "Bernard"})["user"].(map[string]any)
	if u2["login"] != "c.bernard2" || u2["mail"] != "camille.bernard2@entreprise.fr" || u2["ou"] != usersOU {
		t.Fatalf("namesake = %v", u2)
	}
	id1, id2 := u1["id"].(string), u2["id"].(string)

	// The service account and the built-in accounts.
	users := admin.must(200, "GET", "/users", nil)["users"].([]any)
	for _, u := range users {
		if u.(map[string]any)["login"] == dc.ServiceAccount {
			t.Fatal("service account listed")
		}
	}

	// Update, disable, enable.
	u := admin.must(200, "PATCH", "/users/"+id1, map[string]any{"department": "Comptabilité", "phone": "+33 1 00 00 00 00"})
	if u["department"] != "Comptabilité" {
		t.Fatalf("update = %v", u)
	}
	if u = admin.must(200, "PATCH", "/users/"+id1, map[string]any{"enabled": false}); u["enabled"] != false {
		t.Fatalf("disable = %v", u)
	}
	admin.must(200, "PATCH", "/users/"+id1, map[string]any{"enabled": true})

	// Password reset: generated, or chosen and checked by the domain.
	np := admin.must(200, "POST", "/users/"+id1+"/password", map[string]any{})["password"].(string)
	if np == "" || np == pw {
		t.Fatal("no new password")
	}
	admin.expectErr(422, "password_policy", "POST", "/users/"+id1+"/password", map[string]any{"password": "abc"})
	admin.must(200, "POST", "/users/"+id1+"/unlock", nil)

	// Membership through the group, then departure.
	admin.must(200, "POST", "/groups/"+dist["id"].(string)+"/members", map[string]any{"add": []string{u1["dn"].(string), sec["dn"].(string)}})
	g := admin.must(200, "GET", "/groups/"+dist["id"].(string), nil)
	if len(g["members"].([]any)) != 2 {
		t.Fatalf("members = %v", g["members"])
	}
	off := admin.must(200, "POST", "/users/"+id1+"/offboard", map[string]any{"disable": true, "remove_groups": true})
	ou := off["user"].(map[string]any)
	if off["actions"] != float64(2) || ou["enabled"] != false || len(ou["member_of"].([]any)) != 0 {
		t.Fatalf("offboard = %v", off)
	}

	// Moves and deletions.
	moved := admin.must(200, "POST", "/users/"+id2+"/move", map[string]any{"ou": lyon["dn"]})
	if moved["ou"] != lyon["dn"] {
		t.Fatalf("move = %v", moved)
	}
	admin.expectErr(409, "not_empty", "DELETE", "/ous/"+lyon["id"].(string), nil)
	admin.must(204, "DELETE", "/users/"+id1, nil)
	admin.must(204, "DELETE", "/users/"+id2, nil)
	admin.expectErr(404, "not_found", "GET", "/users/"+id1, nil)
	admin.must(200, "PATCH", "/ous/"+lyon["id"].(string), map[string]any{"name": "Agence Test Lyon 2"})
	admin.must(204, "DELETE", "/ous/"+lyon["id"].(string), nil)
	admin.must(204, "DELETE", "/groups/"+sec["id"].(string), nil)
	admin.must(204, "DELETE", "/groups/"+dist["id"].(string), nil)

	// CSV import: one line per account, bad lines reported.
	imp := admin.must(200, "POST", "/users/import", map[string]any{
		"csv": "prenom;nom;ou\nLucas;Petit;Utilisateurs\nÉlise;Moreau;\n;Sans prénom;\nLucas;Petit;OU inconnue\n",
	})["results"].([]any)
	if len(imp) != 4 {
		t.Fatalf("import = %v", imp)
	}
	first, second := imp[0].(map[string]any), imp[1].(map[string]any)
	if first["login"] != "l.petit" || first["password"] == "" || second["login"] != "e.moreau" || second["mail"] != "elise.moreau@entreprise.fr" {
		t.Fatalf("import = %v", imp)
	}
	if imp[2].(map[string]any)["error"] != "given_name:required" || imp[3].(map[string]any)["error"] != "ou_not_found" {
		t.Fatalf("import errors = %v", imp)
	}
	admin.expectErr(422, "validation_failed", "POST", "/users/import", map[string]any{"csv": "\n"})

	// Audit trail.
	var n int
	if err := env.pool.QueryRow(context.Background(), `
SELECT count(*) FROM audit_events WHERE action IN ('users.create','users.update','users.disable','users.enable','users.password',
 'users.unlock','users.offboard','users.move','users.delete','groups.create','groups.members','groups.delete',
 'ous.create','ous.update','ous.delete','templates.create','users.import')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n < 20 {
		t.Fatalf("audit entries = %d", n)
	}

	// RBAC: the helpdesk reads and resets passwords, nothing else.
	helpdesk := env.client()
	hp := admin.must(201, "POST", "/admins", map[string]any{"username": "support1", "roles": []string{"helpdesk"}})["initial_password"].(string)
	helpdesk.must(200, "POST", "/auth/login", map[string]string{"username": "support1", "password": hp})
	helpdesk.enroll()
	helpdesk.must(200, "POST", "/me/password", map[string]string{"current_password": hp, "new_password": "Support-passw0rd"})
	helpdesk.must(200, "GET", "/users", nil)
	helpdesk.expectErr(403, "forbidden", "POST", "/groups", map[string]any{"name": "Test API Interdit"})
	helpdesk.expectErr(403, "forbidden", "POST", "/users", map[string]any{"given_name": "A", "family_name": "B"})
}

func TestDNSAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	zone := os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN")
	cleanup := func() {
		rs := admin.must(200, "GET", "/dns/zones/"+zone+"/records", nil)["records"].([]any)
		for _, r := range rs {
			r := r.(map[string]any)
			if strings.HasPrefix(r["name"].(string), "srv-api-") || r["name"] == "intranet-api" {
				admin.do("DELETE", "/dns/zones/"+zone+"/records/"+r["id"].(string), nil)
			}
		}
	}
	cleanup()
	t.Cleanup(cleanup)

	zs := admin.must(200, "GET", "/dns/zones", nil)["zones"].([]any)
	found := false
	for _, z := range zs {
		found = found || z.(map[string]any)["name"] == zone
	}
	if !found {
		t.Fatalf("zones = %v", zs)
	}
	admin.expectErr(404, "not_found", "GET", "/dns/zones/inconnue.lan/records", nil)

	a := admin.must(201, "POST", "/dns/zones/"+zone+"/records", map[string]any{"name": "srv-api-01", "type": "A", "value": "10.0.1.30"})
	if a["origin"] != "manual" || a["ttl"] != float64(900) {
		t.Fatalf("added = %v", a)
	}
	admin.expectErr(409, "exists", "POST", "/dns/zones/"+zone+"/records", map[string]any{"name": "srv-api-01", "type": "A", "value": "10.0.1.30"})
	admin.expectErr(422, "validation_failed", "POST", "/dns/zones/"+zone+"/records", map[string]any{"name": "srv-api-02", "type": "A", "value": "2001:db8::1"})
	admin.expectErr(422, "validation_failed", "POST", "/dns/zones/"+zone+"/records", map[string]any{"name": "srv-api-01", "type": "CNAME", "value": "ailleurs"})
	c := admin.must(201, "POST", "/dns/zones/"+zone+"/records", map[string]any{"name": "intranet-api", "type": "CNAME", "value": "srv-api-01"})
	if c["value"] != "srv-api-01."+zone {
		t.Fatalf("cname = %v", c)
	}

	rs := admin.must(200, "GET", "/dns/zones/"+zone+"/records", nil)["records"].([]any)
	var sambaID string
	for _, r := range rs {
		r := r.(map[string]any)
		if r["origin"] == "samba" && r["type"] == "SRV" && sambaID == "" {
			sambaID = r["id"].(string)
		}
	}
	if sambaID == "" {
		t.Fatalf("no Samba records in %v", rs)
	}
	admin.expectErr(409, "protected", "DELETE", "/dns/zones/"+zone+"/records/"+sambaID, nil)
	admin.must(204, "DELETE", "/dns/zones/"+zone+"/records/"+c["id"].(string), nil)
	admin.must(204, "DELETE", "/dns/zones/"+zone+"/records/"+a["id"].(string), nil)
	admin.expectErr(404, "not_found", "DELETE", "/dns/zones/"+zone+"/records/"+a["id"].(string), nil)

	var n int
	if err := env.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE action IN ('dns.create', 'dns.delete')`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("DNS audit entries = %d, %v", n, err)
	}
	// Read-only administrators see the zone, but cannot change it.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/dns/zones/"+zone+"/records", nil)
	ro.expectErr(403, "forbidden", "POST", "/dns/zones/"+zone+"/records", map[string]any{"name": "srv-api-03", "type": "A", "value": "10.0.0.3"})
}
