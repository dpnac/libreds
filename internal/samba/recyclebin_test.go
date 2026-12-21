package samba

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/directory"
)

func TestTombstoneNames(t *testing.T) {
	if got := tombstoneName("Jean Dupont\nDEL:0b4c2f3e-1d2a-4b5c-8d9e-0f1a2b3c4d5e"); got != "Jean Dupont" {
		t.Fatalf("tombstoneName = %q", got)
	}
	if got := tombstoneName("Plain"); got != "Plain" {
		t.Fatalf("tombstoneName(plain) = %q", got)
	}
	dn := `OU=RH\0ADEL:0B4C2F3E-1d2a-4b5c-8d9e-0f1a2b3c4d5e,CN=Deleted Objects,DC=entreprise,DC=lan`
	if got := deletedGUID(dn); got != "0b4c2f3e-1d2a-4b5c-8d9e-0f1a2b3c4d5e" {
		t.Fatalf("deletedGUID = %q", got)
	}
	for _, live := range []string{"OU=RH,DC=entreprise,DC=lan", `OU=RH\0ADEL:nope,CN=Deleted Objects,DC=entreprise,DC=lan`, ""} {
		if got := deletedGUID(live); got != "" {
			t.Errorf("deletedGUID(%q) = %q", live, got)
		}
	}
}

func TestSambaRecycleBin(t *testing.T) {
	d := testDirectory(t)
	ctx := context.Background()
	root := testOU(t, d)
	sub, err := d.CreateOU(ctx, "Bin", root.DN, "Sous-OU")
	if err != nil {
		t.Fatal(err)
	}
	login := "rbin" + time.Now().Format("150405")
	u, err := d.CreateUser(ctx, directory.UserInput{
		Login: &login, GivenName: ptr("Lina"), FamilyName: ptr("Martin"), Title: ptr("Comptable"),
		OU: &sub.DN, Password: "Temp-Passw0rd-2026",
	})
	if err != nil {
		t.Fatal(err)
	}
	gname := "RbinGrp" + time.Now().Format("150405")
	g, err := d.CreateGroup(ctx, directory.GroupInput{Name: &gname, OU: &sub.DN, Scope: ptr(directory.ScopeUniversal)})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AddMembers(ctx, g.GUID, []string{u.DN}); err != nil {
		t.Fatal(err)
	}

	lifetime, err := d.TombstoneLifetime(ctx)
	if err != nil || lifetime < 24*time.Hour {
		t.Fatalf("TombstoneLifetime = %v, %v", lifetime, err)
	}

	// Delete the user, the group, then their OU.
	for _, del := range []func() error{
		func() error { return d.DeleteUser(ctx, u.GUID) },
		func() error { return d.DeleteGroup(ctx, g.GUID) },
		func() error { return d.DeleteOU(ctx, sub.GUID) },
	} {
		if err := del(); err != nil {
			t.Fatal(err)
		}
	}
	all, err := d.DeletedObjects(ctx)
	if err != nil {
		t.Fatal(err)
	}
	find := func(id string) directory.DeletedObject {
		i := slices.IndexFunc(all, func(o directory.DeletedObject) bool { return o.GUID == id })
		if i < 0 {
			t.Fatalf("%s not in the deleted objects", id)
		}
		return all[i]
	}
	du, dg, do := find(u.GUID), find(g.GUID), find(sub.GUID)
	if du.Kind != directory.KindUser || du.Name != "Lina Martin" || du.Login != login || du.SID != u.SID || !du.Enabled {
		t.Fatalf("deleted user = %+v", du)
	}
	if du.ParentGUID != sub.GUID || dg.ParentGUID != sub.GUID {
		t.Fatalf("parents = %q, %q, want %s", du.ParentGUID, dg.ParentGUID, sub.GUID)
	}
	if dg.Kind != directory.KindGroup || dg.Login != gname || do.Kind != directory.KindOU || do.Name != "Bin" ||
		!sameDN(do.LastKnownParent, root.DN) || do.ParentGUID != "" {
		t.Fatalf("deleted group = %+v, OU = %+v", dg, do)
	}
	if time.Since(du.DeletedAt) > time.Hour {
		t.Fatalf("deleted at %v", du.DeletedAt)
	}
	if one, err := d.DeletedObject(ctx, u.GUID); err != nil || one.DN != du.DN {
		t.Fatalf("DeletedObject = %+v, %v", one, err)
	}
	if _, err := d.DeletedObject(ctx, root.GUID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("DeletedObject(live) = %v", err)
	}

	// The parent is gone: the user cannot go back there.
	if _, err := d.RestoreObject(ctx, u.GUID, du.LastKnownParent); !errors.Is(err, directory.ErrParentMissing) {
		t.Fatalf("restore under a deleted OU = %v", err)
	}
	if _, err := d.RestoreObject(ctx, u.GUID, "OU=Absente,"+root.DN); !errors.Is(err, directory.ErrParentMissing) {
		t.Fatalf("restore under a missing OU = %v", err)
	}

	// OU first, then its content: lastKnownParent follows the OU back.
	dn, err := d.RestoreObject(ctx, sub.GUID, do.LastKnownParent)
	if err != nil || !sameDN(dn, sub.DN) {
		t.Fatalf("restore OU = %q, %v", dn, err)
	}
	du, err = d.DeletedObject(ctx, u.GUID)
	if err != nil || !sameDN(du.LastKnownParent, sub.DN) {
		t.Fatalf("user parent after the OU came back = %+v, %v", du, err)
	}
	dn, err = d.RestoreObject(ctx, u.GUID, du.LastKnownParent)
	if err != nil || !sameDN(dn, u.DN) {
		t.Fatalf("restore user = %q, %v", dn, err)
	}
	back, err := d.User(ctx, u.GUID)
	if err != nil {
		t.Fatal(err)
	}
	if back.SID != u.SID || back.Login != login || back.Enabled || back.Title != "" || len(back.MemberOf) != 0 || back.Expires != nil {
		t.Fatalf("restored user = %+v", back)
	}
	if err := d.SetPassword(ctx, u.GUID, "Back-Passw0rd-2026", true); err != nil {
		t.Fatal(err)
	}

	// A group named like the deleted one takes its account name.
	other, err := d.CreateGroup(ctx, directory.GroupInput{Name: &gname, OU: &root.DN})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreObject(ctx, g.GUID, sub.DN); !errors.Is(err, directory.ErrLoginTaken) {
		t.Fatalf("restore with a taken name = %v", err)
	}
	if err := d.DeleteGroup(ctx, other.GUID); err != nil {
		t.Fatal(err)
	}
	dn, err = d.RestoreObject(ctx, g.GUID, sub.DN)
	if err != nil {
		t.Fatal(err)
	}
	gb, err := d.Group(ctx, g.GUID)
	if err != nil || !sameDN(gb.DN, dn) || gb.Scope != directory.ScopeUniversal || len(gb.Members) != 0 {
		t.Fatalf("restored group = %+v, %v", gb, err)
	}
	if _, err := d.DeletedObject(ctx, g.GUID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("restored group still deleted: %v", err)
	}
	if _, err := d.RestoreObject(ctx, g.GUID, sub.DN); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("restore twice = %v", err)
	}
}
