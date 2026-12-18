package samba

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/directory"
)

func TestGUIDRoundTrip(t *testing.T) {
	raw := []byte{0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	s := guidString(raw)
	if s != "76543210-ba98-fedc-0123-456789abcdef" {
		t.Fatalf("guidString = %s", s)
	}
	back, err := guidBytes(s)
	if err != nil || string(back) != string(raw) {
		t.Fatalf("guidBytes(%s) = %x, %v", s, back, err)
	}
	if _, err := guidBytes("not-a-guid"); err == nil {
		t.Fatal("guidBytes accepted garbage")
	}
}

func TestFileTime(t *testing.T) {
	if fileTime("0") != nil || fileTime("9223372036854775807") != nil {
		t.Fatal("zero and never must be nil")
	}
	want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	got := fileTime(toFileTime(&want))
	if got == nil || !got.Equal(want) {
		t.Fatalf("round trip = %v", got)
	}
}

func TestDomainDN(t *testing.T) {
	if got := DomainDN("Entreprise.LAN"); got != "DC=entreprise,DC=lan" {
		t.Fatal(got)
	}
	if parentDN("CN=Jean Dupont,OU=RH,DC=entreprise,DC=lan") != "OU=RH,DC=entreprise,DC=lan" {
		t.Fatal("parentDN")
	}
	if !under("OU=RH,OU=Utilisateurs,DC=entreprise,DC=lan", "dc=Entreprise,dc=lan") || under("DC=autre,DC=lan", "DC=entreprise,DC=lan") {
		t.Fatal("under")
	}
}

func TestGroupType(t *testing.T) {
	for _, c := range []struct {
		typ, scope string
		want       int32
	}{
		{directory.GroupSecurity, directory.ScopeGlobal, -2147483646},
		{directory.GroupSecurity, directory.ScopeDomainLocal, -2147483644},
		{directory.GroupSecurity, directory.ScopeUniversal, -2147483640},
		{directory.GroupDistribution, directory.ScopeUniversal, 8},
	} {
		got, err := groupTypeValue(c.typ, c.scope)
		if err != nil || got != c.want {
			t.Errorf("groupTypeValue(%s, %s) = %d, %v", c.typ, c.scope, got, err)
		}
	}
}

// testDirectory connects to the Samba AD DC named by LIBREDS_TEST_SAMBA_*
// (started by scripts/samba-testdc.sh), or skips.
func testDirectory(t *testing.T) *Directory {
	t.Helper()
	addr := os.Getenv("LIBREDS_TEST_SAMBA_ADDRESS")
	if addr == "" {
		t.Skip("LIBREDS_TEST_SAMBA_ADDRESS not set")
	}
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(os.Getenv("LIBREDS_TEST_SAMBA_CA"))
	if err != nil || !pool.AppendCertsFromPEM(pem) {
		t.Fatalf("LIBREDS_TEST_SAMBA_CA: %v", err)
	}
	d, err := New(Config{
		Domain:       os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN"),
		Servers:      []Server{{Hostname: os.Getenv("LIBREDS_TEST_SAMBA_HOSTNAME"), Address: addr}},
		BindUser:     os.Getenv("LIBREDS_TEST_SAMBA_USER"),
		BindPassword: os.Getenv("LIBREDS_TEST_SAMBA_PASSWORD"),
		RootCAs:      pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// testOU creates a throwaway OU tree and removes it after the test.
func testOU(t *testing.T, d *Directory) directory.OU {
	t.Helper()
	ctx := context.Background()
	name := "test-" + strings.ReplaceAll(strings.ToLower(t.Name()), "/", "-") + "-" + time.Now().Format("150405.000")
	ou, err := d.CreateOU(ctx, name, "", "OU de test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanup(t, d, ou.DN) })
	return ou
}

func cleanup(t *testing.T, d *Directory, dn string) {
	ctx := context.Background()
	users, _ := d.Users(ctx)
	for _, u := range users {
		if under(u.DN, dn) {
			_ = d.DeleteUser(ctx, u.GUID)
		}
	}
	groups, _ := d.Groups(ctx)
	for _, g := range groups {
		if under(g.DN, dn) {
			_ = d.DeleteGroup(ctx, g.GUID)
		}
	}
	ous, _ := d.OUs(ctx)
	slices.Reverse(ous) // children first
	for _, o := range ous {
		if under(o.DN, dn) {
			if err := d.DeleteOU(ctx, o.GUID); err != nil {
				t.Logf("cleanup %s: %v", o.DN, err)
			}
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestSambaUsers(t *testing.T) {
	d := testDirectory(t)
	ctx := context.Background()
	if err := d.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	root := testOU(t, d)
	rh, err := d.CreateOU(ctx, "RH", root.DN, "")
	if err != nil {
		t.Fatal(err)
	}
	login := "jdupont" + time.Now().Format("150405")

	// Password policy: Samba's default complexity rejects this one.
	_, err = d.CreateUser(ctx, directory.UserInput{
		Login: &login, GivenName: ptr("Jean"), FamilyName: ptr("Dupont"), OU: &rh.DN, Password: "court",
	})
	if !errors.Is(err, directory.ErrPasswordPolicy) {
		t.Fatalf("weak password: %v", err)
	}

	u, err := d.CreateUser(ctx, directory.UserInput{
		Login: &login, GivenName: ptr("Jean"), FamilyName: ptr("Dupont"), Mail: ptr("jean.dupont@entreprise.fr"),
		OU: &rh.DN, Password: "Temp-Passw0rd-2026", MustChangePassword: ptr(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	if u.DN != "CN=Jean Dupont,"+rh.DN || u.UPN != login+"@"+d.cfg.Domain || !u.Enabled || !u.MustChangePassword || u.Mail != "jean.dupont@entreprise.fr" {
		t.Fatalf("created user = %+v", u)
	}
	got, err := d.User(ctx, u.GUID)
	if err != nil || got.Login != login {
		t.Fatalf("User(%s) = %+v, %v", u.GUID, got, err)
	}
	if taken, err := d.LoginTaken(ctx, login); err != nil || !taken {
		t.Fatalf("LoginTaken = %v, %v", taken, err)
	}

	// A namesake in the same OU gets a distinct CN.
	login2 := login + "2"
	u2, err := d.CreateUser(ctx, directory.UserInput{
		Login: &login2, GivenName: ptr("Jean"), FamilyName: ptr("Dupont"), OU: &rh.DN, Password: "Temp-Passw0rd-2026",
	})
	if err != nil || u2.DN != "CN=Jean Dupont ("+login2+"),"+rh.DN || u2.MustChangePassword {
		t.Fatalf("namesake = %+v, %v", u2, err)
	}

	// Update, disable, password, move.
	u, err = d.UpdateUser(ctx, u.GUID, directory.UserInput{Title: ptr("Comptable"), Enabled: ptr(false), Mail: ptr("")})
	if err != nil || u.Title != "Comptable" || u.Enabled || u.Mail != "" {
		t.Fatalf("update = %+v, %v", u, err)
	}
	if err := d.SetPassword(ctx, u.GUID, "x", false); !errors.Is(err, directory.ErrPasswordPolicy) {
		t.Fatalf("weak SetPassword: %v", err)
	}
	if err := d.SetPassword(ctx, u.GUID, "Other-Passw0rd-2026", false); err != nil {
		t.Fatal(err)
	}
	if u, _ = d.User(ctx, u.GUID); u.MustChangePassword {
		t.Fatal("must change still set")
	}
	if err := d.Unlock(ctx, u.GUID); err != nil {
		t.Fatal(err)
	}
	u, err = d.MoveUser(ctx, u.GUID, root.DN)
	if err != nil || u.OU != root.DN {
		t.Fatalf("move = %+v, %v", u, err)
	}
	u, err = d.UpdateUser(ctx, u.GUID, directory.UserInput{DisplayName: ptr("Jean Dupont-Martin")})
	if err != nil || !strings.HasPrefix(u.DN, "CN=Jean Dupont-Martin,") {
		t.Fatalf("rename = %+v, %v", u, err)
	}

	users, err := d.Users(ctx)
	if err != nil || !slices.ContainsFunc(users, func(x directory.User) bool { return x.GUID == u.GUID }) {
		t.Fatalf("Users: %v", err)
	}
	if !slices.ContainsFunc(users, func(x directory.User) bool { return x.Login == "krbtgt" && x.Builtin }) {
		t.Fatal("krbtgt not flagged built-in")
	}

	// The OU holding users cannot be deleted.
	if err := d.DeleteOU(ctx, root.GUID); !errors.Is(err, directory.ErrNotEmpty) {
		t.Fatalf("DeleteOU(non-empty) = %v", err)
	}
	if err := d.DeleteUser(ctx, u.GUID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.User(ctx, u.GUID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("deleted user: %v", err)
	}
}

func TestSambaGroups(t *testing.T) {
	d := testDirectory(t)
	ctx := context.Background()
	root := testOU(t, d)
	sfx := time.Now().Format("150405")
	login := "mmartin" + sfx
	u, err := d.CreateUser(ctx, directory.UserInput{
		Login: &login, GivenName: ptr("Marie"), FamilyName: ptr("Martin"), OU: &root.DN, Password: "Temp-Passw0rd-2026",
	})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := d.CreateGroup(ctx, directory.GroupInput{Name: ptr("GRP-Dev-" + sfx), OU: &root.DN, Description: ptr("Développeurs")})
	if err != nil || dev.Type != directory.GroupSecurity || dev.Scope != directory.ScopeGlobal {
		t.Fatalf("security group = %+v, %v", dev, err)
	}
	dl, err := d.CreateGroup(ctx, directory.GroupInput{
		Name: ptr("DL-Dev-" + sfx), Type: ptr(directory.GroupDistribution), Mail: ptr("dev@entreprise.fr"), OU: &root.DN,
	})
	if err != nil || dl.Type != directory.GroupDistribution || dl.Scope != directory.ScopeUniversal || dl.Mail != "dev@entreprise.fr" {
		t.Fatalf("distribution group = %+v, %v", dl, err)
	}
	if _, err := d.CreateGroup(ctx, directory.GroupInput{Name: ptr("GRP-Dev-" + sfx), OU: &root.DN}); !errors.Is(err, directory.ErrExists) {
		t.Fatalf("duplicate group: %v", err)
	}

	// Membership and nesting (a global group nests in a universal one).
	if err := d.AddMembers(ctx, dev.GUID, []string{u.DN, u.DN}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddMembers(ctx, dev.GUID, []string{strings.ToLower(u.DN)}); err != nil {
		t.Fatalf("re-adding a member: %v", err)
	}
	if err := d.AddMembers(ctx, dl.GUID, []string{dev.DN}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddMembers(ctx, dev.GUID, []string{dev.DN}); err == nil {
		t.Fatal("a group contained itself")
	}
	dev, _ = d.Group(ctx, dev.GUID)
	if len(dev.Members) != 1 || !sameDN(dev.Members[0], u.DN) || len(dev.MemberOf) != 1 {
		t.Fatalf("members = %+v", dev)
	}
	u, _ = d.User(ctx, u.GUID)
	if len(u.MemberOf) != 1 || !sameDN(u.MemberOf[0], dev.DN) {
		t.Fatalf("memberOf = %v", u.MemberOf)
	}

	// Rename and change type.
	dev, err = d.UpdateGroup(ctx, dev.GUID, directory.GroupInput{Name: ptr("GRP-Devs-" + sfx), Scope: ptr(directory.ScopeUniversal)})
	if err != nil || dev.Name != "GRP-Devs-"+sfx || !strings.HasPrefix(dev.DN, "CN=GRP-Devs-") || dev.Scope != directory.ScopeUniversal {
		t.Fatalf("rename = %+v, %v", dev, err)
	}
	if err := d.RemoveMembers(ctx, dev.GUID, []string{u.DN, "CN=absent," + root.DN}); err != nil {
		t.Fatal(err)
	}
	if dev, _ = d.Group(ctx, dev.GUID); len(dev.Members) != 0 {
		t.Fatalf("after removal = %v", dev.Members)
	}

	groups, err := d.Groups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	da := slices.IndexFunc(groups, func(g directory.Group) bool { return g.Name == "Domain Admins" })
	if da < 0 || !groups[da].Builtin || groups[da].Type != directory.GroupSecurity {
		t.Fatalf("Domain Admins = %+v", groups)
	}
	if err := d.DeleteGroup(ctx, groups[da].GUID); !errors.Is(err, directory.ErrProtected) {
		t.Fatalf("delete Domain Admins: %v", err)
	}
}

func TestSambaOUs(t *testing.T) {
	d := testDirectory(t)
	ctx := context.Background()
	root := testOU(t, d)
	a, err := d.CreateOU(ctx, "Support", root.DN, "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.CreateOU(ctx, "Niveau 2", root.DN, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateOU(ctx, "Support", root.DN, ""); !errors.Is(err, directory.ErrExists) {
		t.Fatalf("duplicate OU: %v", err)
	}
	b, err = d.MoveOU(ctx, b.GUID, a.DN)
	if err != nil || b.Parent != a.DN {
		t.Fatalf("move = %+v, %v", b, err)
	}
	if _, err := d.MoveOU(ctx, a.GUID, b.DN); err == nil {
		t.Fatal("moved an OU below itself")
	}
	a, err = d.UpdateOU(ctx, a.GUID, ptr("Assistance"), ptr("Équipe support"))
	if err != nil || a.Name != "Assistance" || a.Description != "Équipe support" {
		t.Fatalf("rename = %+v, %v", a, err)
	}
	if err := d.EnsureOU(ctx, a.DN); err != nil {
		t.Fatalf("EnsureOU(existing) = %v", err)
	}
	ous, err := d.OUs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ia := slices.IndexFunc(ous, func(o directory.OU) bool { return o.GUID == a.GUID })
	ib := slices.IndexFunc(ous, func(o directory.OU) bool { return o.Name == "Niveau 2" && under(o.DN, root.DN) })
	if ia < 0 || ib < 0 || ia > ib {
		t.Fatalf("OUs not parent-first: %d %d", ia, ib)
	}
	if !slices.ContainsFunc(ous, func(o directory.OU) bool { return o.Container && o.Name == "Users" }) {
		t.Fatal("CN=Users missing")
	}
	if !slices.ContainsFunc(ous, func(o directory.OU) bool { return o.Name == "Domain Controllers" && o.Builtin }) {
		t.Fatal("Domain Controllers not built-in")
	}
}

func TestSambaRejectsWrongHost(t *testing.T) {
	d := testDirectory(t)
	d.cfg.Servers = []Server{{Hostname: "dc9", Address: d.cfg.Servers[0].Address}}
	err := d.Ping(context.Background())
	if !errors.Is(err, directory.ErrUnavailable) || !strings.Contains(err.Error(), "dc9.") {
		t.Fatalf("Ping with a wrong host name = %v", err)
	}
	d = testDirectory(t)
	d.cfg.BindPassword = "wrong"
	if err := d.Ping(context.Background()); !errors.Is(err, directory.ErrUnavailable) || !strings.Contains(err.Error(), "Invalid Credentials") {
		t.Fatalf("Ping with a wrong password = %v", err)
	}
}

// Samba generates certificates with negative serial numbers about half of
// the time: go.mod must keep x509negativeserial=1 for them to parse.
func TestNegativeSerialCertificate(t *testing.T) {
	pemCert, err := os.ReadFile("testdata/negative-serial.pem")
	if err != nil {
		t.Fatal(err)
	}
	if !x509.NewCertPool().AppendCertsFromPEM(pemCert) {
		t.Fatal("certificate with a negative serial number rejected: check the godebug line in go.mod")
	}
}

func TestSambaPasswordChange(t *testing.T) {
	d := testDirectory(t)
	ctx := context.Background()
	ou := testOU(t, d)
	const temp = "Temporary-Pass-2026!"
	u, err := d.CreateUser(ctx, directory.UserInput{
		Login: ptr("change.test"), UPN: ptr("change.test@" + os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN")),
		GivenName: ptr("Change"), FamilyName: ptr("Test"), OU: &ou.DN, Enabled: ptr(true),
		Password: temp, MustChangePassword: ptr(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	// A bind refuses a temporary password; the probe tells right from wrong.
	if ok, err := d.CheckPassword(ctx, u, temp); ok || err != nil {
		t.Fatalf("bind with a temporary password = %v, %v", ok, err)
	}
	if ok, err := d.CheckTemporaryPassword(ctx, u, "Wrong-Pass-2026!"); ok || err != nil {
		t.Fatalf("probe wrong = %v, %v", ok, err)
	}
	if ok, err := d.CheckTemporaryPassword(ctx, u, temp); !ok || err != nil {
		t.Fatalf("probe right = %v, %v", ok, err)
	}
	if u2, _ := d.User(ctx, u.GUID); !u2.MustChangePassword {
		t.Fatal("the probe cleared must change")
	}
	if err := d.ChangePassword(ctx, u, "Wrong-Pass-2026!", "Next-Pass-2026!"); !errors.Is(err, directory.ErrInvalidCredentials) {
		t.Fatalf("wrong current: %v", err)
	}
	if err := d.ChangePassword(ctx, u, temp, "short"); !errors.Is(err, directory.ErrPasswordPolicy) {
		t.Fatalf("weak: %v", err)
	}
	if err := d.ChangePassword(ctx, u, temp, "Next-Pass-2026!"); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.CheckPassword(ctx, u, "Next-Pass-2026!"); !ok || err != nil {
		t.Fatalf("bind with the new password = %v, %v", ok, err)
	}
	if u2, _ := d.User(ctx, u.GUID); u2.MustChangePassword {
		t.Fatal("must change still set")
	}

	// The names a person signs in with, implicit ones included.
	dom := os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN")
	netbios := strings.ToUpper(strings.Split(dom, ".")[0])
	for _, n := range []string{"change.test", "CHANGE.TEST@" + strings.ToUpper(dom), netbios + `\change.test`} {
		if f, err := d.FindUser(ctx, n); err != nil || f.GUID != u.GUID {
			t.Errorf("FindUser(%s) = %v, %v", n, f.Login, err)
		}
	}
	for _, n := range []string{"change.test@example.test", `AUTRE\change.test`, "@" + dom, netbios + `\`} {
		if _, err := d.FindUser(ctx, n); !errors.Is(err, directory.ErrNotFound) {
			t.Errorf("FindUser(%s) = %v", n, err)
		}
	}

	// Nested groups.
	outer, err := d.CreateGroup(ctx, directory.GroupInput{Name: ptr("chg-outer"), OU: &ou.DN, Type: ptr(directory.GroupSecurity), Scope: ptr(directory.ScopeGlobal)})
	if err != nil {
		t.Fatal(err)
	}
	inner, err := d.CreateGroup(ctx, directory.GroupInput{Name: ptr("chg-inner"), OU: &ou.DN, Type: ptr(directory.GroupSecurity), Scope: ptr(directory.ScopeGlobal)})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AddMembers(ctx, outer.GUID, []string{inner.DN}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddMembers(ctx, inner.GUID, []string{u.DN}); err != nil {
		t.Fatal(err)
	}
	gs, err := d.GroupsOf(ctx, u.DN)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, g := range gs {
		names = append(names, g.Name)
	}
	slices.Sort(names)
	if !slices.Contains(names, "chg-inner") || !slices.Contains(names, "chg-outer") {
		t.Fatalf("groups = %v", names)
	}
}

func TestSIDString(t *testing.T) {
	b := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0xfe, 0x5a, 0xf8, 0xb0, 0x42, 0x3c, 0x11, 0xfa, 0xc0, 0x2e, 0x5a, 0x51, 0xf7, 0x07, 0, 0}
	if got := sidString(b); got != "S-1-5-21-2969066238-4195433538-1364864704-2039" {
		t.Fatalf("sid = %s", got)
	}
	for _, bad := range [][]byte{nil, {1}, {2, 0, 0, 0, 0, 0, 0, 5}, b[:20]} {
		if sidString(bad) != "" {
			t.Errorf("sidString(%v) accepted", bad)
		}
	}
}
