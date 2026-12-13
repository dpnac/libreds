package api

import (
	"context"
	"crypto/x509"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/adminlink"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/dirsvc"
	"github.com/dpnac/libreds/internal/samba"
)

// canBind reports whether login/password open an LDAPS session on the
// test domain controller.
func canBind(t *testing.T, login, password string) bool {
	t.Helper()
	ca, err := os.ReadFile(os.Getenv("LIBREDS_TEST_SAMBA_CA"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	d, err := samba.New(samba.Config{
		Domain:   os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN"),
		Servers:  []samba.Server{{Hostname: os.Getenv("LIBREDS_TEST_SAMBA_HOSTNAME"), Address: os.Getenv("LIBREDS_TEST_SAMBA_ADDRESS")}},
		BindUser: login, BindPassword: password, RootCAs: roots,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.OUs(context.Background())
	return err == nil
}

func linkedAdmins(t *testing.T, d *dirsvc.Service) []directory.User {
	t.Helper()
	us, err := d.Users(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(us, func(u directory.User) bool { return u.Description != dirsvc.LinkedAdminDescription })
}

func TestLinkedAdmin(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Before the domain exists, the password waits, sealed.
	env.server.links = adminlink.New(env.server.auth, env.server.dir, log)
	admin := env.setupAdmin()
	env.server.links.Wait()
	var pending bool
	if err := env.pool.QueryRow(ctx, `SELECT directory_pending IS NOT NULL FROM accounts WHERE username = $1`, adminUser).Scan(&pending); err != nil || !pending {
		t.Fatalf("pending = %v, %v", pending, err)
	}

	// The domain is installed: the account is created, in Domain Admins.
	env.useTestDirectory()
	cleanup := func() {
		for _, u := range linkedAdmins(t, env.server.dir) {
			_ = env.server.dir.DeleteUser(ctx, u.GUID)
		}
	}
	cleanup()
	t.Cleanup(cleanup)
	links := adminlink.New(env.server.auth, env.server.dir, log)
	env.server.links = links
	if err := links.LinkPending(ctx); err != nil {
		t.Fatal(err)
	}
	us := linkedAdmins(t, env.server.dir)
	if len(us) != 1 || us[0].Login != adminUser || !us[0].Enabled || us[0].GivenName != "Jean" {
		t.Fatalf("linked accounts = %+v", us)
	}
	u := us[0]
	if !slices.ContainsFunc(u.MemberOf, func(g string) bool { return strings.HasPrefix(g, "CN=Domain Admins,") }) {
		t.Fatalf("member of = %v", u.MemberOf)
	}
	var guid string
	if err := env.pool.QueryRow(ctx, `SELECT directory_guid, directory_pending IS NOT NULL FROM accounts WHERE username = $1`, adminUser).Scan(&guid, &pending); err != nil || guid != u.GUID || pending {
		t.Fatalf("link = %q pending %v, %v", guid, pending, err)
	}
	if !canBind(t, u.Login, adminPass) {
		t.Fatal("directory password differs from the console password")
	}

	// Signing in again changes nothing; a new password is synchronised.
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	links.Wait()
	const newPass = "Nouveau-Passw0rd-2026"
	admin.must(200, "POST", "/me/password", map[string]string{"current_password": adminPass, "new_password": newPass})
	links.Wait()
	// (Samba still accepts the previous password for an hour: "old
	// password allowed period".)
	if !canBind(t, u.Login, newPass) {
		t.Fatal("new password not synchronised")
	}

	// Another global administrator removes the role: the directory account
	// is disabled and leaves Domain Admins.
	pw := admin.must(201, "POST", "/admins", map[string]any{"username": "admin2", "roles": []string{"global_admin"}})["initial_password"].(string)
	admin2 := env.client()
	admin2.must(200, "POST", "/auth/login", map[string]string{"username": "admin2", "password": pw})
	admin2.enroll()
	admin2.must(200, "POST", "/me/password", map[string]string{"current_password": pw, "new_password": "Second-Passw0rd-2026"})
	links.Wait()
	if n := len(linkedAdmins(t, env.server.dir)); n != 2 {
		t.Fatalf("linked accounts after admin2 = %d", n)
	}
	admins := admin2.must(200, "GET", "/admins", nil)["admins"].([]any)
	var id string
	for _, a := range admins {
		if a.(map[string]any)["username"] == adminUser {
			id = a.(map[string]any)["id"].(string)
		}
	}
	admin2.must(200, "PUT", "/admins/"+id+"/roles", map[string]any{"roles": []string{"helpdesk"}})
	links.Wait()
	got, err := env.server.dir.User(ctx, u.GUID)
	if err != nil || got.Enabled || slices.ContainsFunc(got.MemberOf, func(g string) bool { return strings.HasPrefix(g, "CN=Domain Admins,") }) {
		t.Fatalf("after revoke = %+v, %v", got, err)
	}
}
