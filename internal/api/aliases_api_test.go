package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"slices"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// fieldErr returns the code of a field of a 422 answer.
func fieldErr(t *testing.T, r resp, field string) string {
	t.Helper()
	if r.status != 422 || r.errCode() != "validation_failed" {
		t.Fatalf("status %d %v, want 422 validation_failed", r.status, r.body)
	}
	e, _ := r.body["error"].(map[string]any)
	d, _ := e["details"].(map[string]any)
	f, _ := d["fields"].(map[string]any)
	code, _ := f[field].(string)
	return code
}

// proxyAddressesOf reads an object's proxyAddresses on the test DC.
func proxyAddressesOf(t *testing.T, dn string) []string {
	t.Helper()
	ca, err := os.ReadFile(os.Getenv("LIBREDS_TEST_SAMBA_CA"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	c, err := ldap.DialURL("ldaps://"+os.Getenv("LIBREDS_TEST_SAMBA_ADDRESS"),
		// The test DC's certificate names its host in the CN only: the
		// chain is checked, as by the connector.
		ldap.DialWithTLSConfig(&tls.Config{InsecureSkipVerify: true, //nolint:gosec // verified below.
			VerifyConnection: func(cs tls.ConnectionState) error {
				opts := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool()}
				for _, c := range cs.PeerCertificates[1:] {
					opts.Intermediates.AddCert(c)
				}
				_, err := cs.PeerCertificates[0].Verify(opts)
				return err
			}}))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Bind(os.Getenv("LIBREDS_TEST_SAMBA_USER")+"@"+os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN"), os.Getenv("LIBREDS_TEST_SAMBA_PASSWORD")); err != nil {
		t.Fatal(err)
	}
	r, err := c.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"proxyAddresses"}, nil))
	if err != nil || len(r.Entries) != 1 {
		t.Fatalf("read %s: %v", dn, err)
	}
	return r.Entries[0].GetAttributeValues("proxyAddresses")
}

func TestMailAliasesAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	ctx := context.Background()

	u1 := admin.must(201, "POST", "/users", map[string]any{"given_name": "Camille", "family_name": "Bernard"})["user"].(map[string]any)
	u2 := admin.must(201, "POST", "/users", map[string]any{"given_name": "Léa", "family_name": "Petit"})["user"].(map[string]any)
	id1, mail1, mail2 := u1["id"].(string), u1["mail"].(string), u2["mail"].(string)
	if a := strs(u1["aliases"]); len(a) != 0 {
		t.Fatalf("new user aliases = %v", a)
	}

	// Aliases are cleaned (case, blanks, duplicates, the primary address).
	got := admin.must(200, "PATCH", "/users/"+id1, map[string]any{"aliases": []string{
		" Compta@Entreprise.fr ", "compta@entreprise.fr", "", mail1, "factures@entreprise.fr"}})
	if a := strs(got["aliases"]); !slices.Equal(a, []string{"compta@entreprise.fr", "factures@entreprise.fr"}) {
		t.Fatalf("aliases = %v", a)
	}
	// Written as Exchange does: SMTP: primary, smtp: aliases.
	pa := proxyAddressesOf(t, got["dn"].(string))
	slices.Sort(pa)
	if !slices.Equal(pa, []string{"SMTP:" + mail1, "smtp:compta@entreprise.fr", "smtp:factures@entreprise.fr"}) {
		t.Fatalf("proxyAddresses = %v", pa)
	}

	// The directory finds the account by an alias.
	if u, err := env.samba.FindUser(ctx, "factures@entreprise.fr"); err != nil || u.GUID != id1 {
		t.Fatalf("find by alias = %v, %v", u.Login, err)
	}

	// Another object's address is refused, wherever it is used.
	u2id := u2["id"].(string)
	if c := fieldErr(t, admin.do("PATCH", "/users/"+u2id, map[string]any{"aliases": []string{"libre@entreprise.fr", "compta@entreprise.fr"}}), "aliases.1"); c != "taken" {
		t.Fatalf("alias of another user: %q", c)
	}
	if c := fieldErr(t, admin.do("PATCH", "/users/"+u2id, map[string]any{"aliases": []string{mail1}}), "aliases.0"); c != "taken" {
		t.Fatalf("primary address of another user: %q", c)
	}
	if c := fieldErr(t, admin.do("PATCH", "/users/"+u2id, map[string]any{"mail": "factures@entreprise.fr"}), "mail"); c != "taken" {
		t.Fatalf("mail taken: %q", c)
	}
	if c := fieldErr(t, admin.do("PATCH", "/users/"+u2id, map[string]any{"aliases": []string{"pas une adresse"}}), "aliases.0"); c != "invalid" {
		t.Fatalf("invalid alias: %q", c)
	}
	if c := fieldErr(t, admin.do("PATCH", "/users/"+id1, map[string]any{"mail": ""}), "aliases"); c != "mail_required" {
		t.Fatalf("aliases without a primary address: %q", c)
	}

	// Renaming: the old primary address becomes an alias of the same account.
	got = admin.must(200, "PATCH", "/users/"+id1, map[string]any{"mail": "camille.bernard-martin@entreprise.fr",
		"aliases": []string{mail1, "compta@entreprise.fr", "factures@entreprise.fr"}})
	if got["mail"] != "camille.bernard-martin@entreprise.fr" || len(strs(got["aliases"])) != 3 {
		t.Fatalf("after rename: %v %v", got["mail"], got["aliases"])
	}
	// Removing every alias removes the SMTP entries too.
	got = admin.must(200, "PATCH", "/users/"+id1, map[string]any{"aliases": []string{}})
	if len(strs(got["aliases"])) != 0 {
		t.Fatalf("aliases left: %v", got["aliases"])
	}
	// The address freed is free for another object.
	admin.must(200, "PATCH", "/users/"+u2id, map[string]any{"aliases": []string{"compta@entreprise.fr"}})

	// Distribution groups.
	g := admin.must(201, "POST", "/groups", map[string]any{"name": "Test API Diffusion", "type": "distribution"})
	gid := g["id"].(string)
	if c := fieldErr(t, admin.do("PATCH", "/groups/"+gid, map[string]any{"aliases": []string{mail2}}), "aliases.0"); c != "taken" {
		t.Fatalf("group alias taken: %q", c)
	}
	g = admin.must(200, "PATCH", "/groups/"+gid, map[string]any{"aliases": []string{"Direction@entreprise.fr"}})
	if a := strs(g["aliases"]); !slices.Equal(a, []string{"direction@entreprise.fr"}) {
		t.Fatalf("group aliases = %v", a)
	}
	g = admin.must(200, "GET", "/groups/"+gid, nil)
	if a := strs(g["aliases"]); len(a) != 1 {
		t.Fatalf("group aliases read back = %v", a)
	}
	sec := admin.must(201, "POST", "/groups", map[string]any{"name": "Test API Sans adresse"})
	if c := fieldErr(t, admin.do("PATCH", "/groups/"+sec["id"].(string), map[string]any{"aliases": []string{"x@entreprise.fr"}}), "aliases"); c != "mail_required" {
		t.Fatalf("group without address: %q", c)
	}

	// Audit: before and after carry the aliases.
	var n int
	if err := env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'groups.update'
AND after->'aliases' ? 'direction@entreprise.fr'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit: %d %v", n, err)
	}

	// A delegated administrator cannot change the addresses of a privileged
	// account, but may save it unchanged.
	if _, err := env.pool.Exec(ctx, `INSERT INTO roles (id, name, permissions) VALUES ('comptes', 'Comptes', '{users.read,users.write}')`); err != nil {
		t.Fatal(err)
	}
	b := admin.must(201, "POST", "/admins", map[string]any{"username": "comptes1", "display_name": "Comptes", "roles": []string{"comptes"}})
	del := env.client()
	del.must(200, "POST", "/auth/login", map[string]string{"username": "comptes1", "password": b["initial_password"].(string)})
	del.enroll()
	del.must(200, "POST", "/me/password", map[string]string{"current_password": b["initial_password"].(string), "new_password": "Another-passw0rd"})
	var adm map[string]any
	for _, u := range admin.must(200, "GET", "/users", nil)["users"].([]any) {
		if u := u.(map[string]any); u["login"] == "Administrator" {
			adm = u
		}
	}
	if adm == nil {
		t.Fatal("Administrator not listed")
	}
	del.expectErr(403, "privilege_escalation", "PATCH", "/users/"+adm["id"].(string), map[string]any{"aliases": []string{"chef@entreprise.fr"}})
	del.expectErr(403, "privilege_escalation", "PATCH", "/users/"+adm["id"].(string), map[string]any{"mail": "chef@entreprise.fr"})
	del.must(200, "PATCH", "/users/"+adm["id"].(string), map[string]any{"mail": adm["mail"], "aliases": adm["aliases"]})
	// An ordinary account is fine.
	del.must(200, "PATCH", "/users/"+u2id, map[string]any{"aliases": []string{"accueil@entreprise.fr"}})
}
