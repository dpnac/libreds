package samba

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/directory"
)

func TestTicks(t *testing.T) {
	if fromTicks("-9223372036854775808", ticksPerDay) != 0 || fromTicks("0", ticksPerDay) != 0 || fromTicks("", ticksPerDay) != 0 {
		t.Fatal("never")
	}
	if got := fromTicks(toTicks(42, ticksPerDay), ticksPerDay); got != 42 {
		t.Fatalf("42 days = %d", got)
	}
	if toTicks(0, ticksPerMinute) != "-9223372036854775808" || toTicksZero(0, ticksPerMinute) != "0" {
		t.Fatal("zero")
	}
	if toTicks(30, ticksPerMinute) != "-18000000000" {
		t.Fatal(toTicks(30, ticksPerMinute))
	}
}

// TestSambaPasswordPolicies changes the domain policy (only settings that
// do not refuse the other tests' passwords nor lock their accounts) and
// applies a fine-grained policy to a group.
func TestSambaPasswordPolicies(t *testing.T) {
	d := testDirectory(t)
	ctx := context.Background()
	orig, err := d.DomainPasswordPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("domain policy: %+v", orig)
	t.Cleanup(func() {
		if err := d.SetDomainPasswordPolicy(context.Background(), orig); err != nil {
			t.Errorf("restore: %v", err)
		}
	})
	next := orig
	next.History = 5
	next.MaxAgeDays = 0
	next.MinAgeDays = 0
	next.LockoutMinutes, next.ObservationMinutes = 45, 20
	if err := d.SetDomainPasswordPolicy(ctx, next); err != nil {
		t.Fatal(err)
	}
	if got, err := d.DomainPasswordPolicy(ctx); err != nil || !reflect.DeepEqual(got, next) {
		t.Fatalf("domain policy = %+v, %v; want %+v", got, err, next)
	}

	// A fine-grained policy for one group: a longer password.
	root := testOU(t, d)
	sfx := time.Now().Format("150405")
	grp, err := d.CreateGroup(ctx, directory.GroupInput{Name: ptr("GRP-Admins-" + sfx), OU: &root.DN})
	if err != nil {
		t.Fatal(err)
	}
	login := "padmin" + sfx
	u, err := d.CreateUser(ctx, directory.UserInput{
		Login: &login, GivenName: ptr("Paul"), FamilyName: ptr("Admin"), OU: &root.DN, Password: "Temp-Passw0rd-2026",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AddMembers(ctx, grp.GUID, []string{u.DN}); err != nil {
		t.Fatal(err)
	}
	want := directory.PasswordPolicy{
		Name: "Administrateurs " + sfx, Precedence: 10, AppliesTo: []string{grp.DN},
		MinLength: 24, Complexity: true, History: 12, MaxAgeDays: 90, MinAgeDays: 1,
		LockoutThreshold: 3, LockoutMinutes: 30, ObservationMinutes: 30,
	}
	pso, err := d.CreateFineGrainedPolicy(ctx, want)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteFineGrainedPolicy(context.Background(), pso.ID) })
	want.ID = pso.ID
	if pso.ID == "" || pso.Name != want.Name || pso.MinLength != 24 || pso.MaxAgeDays != 90 || pso.MinAgeDays != 1 ||
		len(pso.AppliesTo) != 1 || pso.LockoutThreshold != 3 || pso.LockoutMinutes != 30 || !pso.Complexity {
		t.Fatalf("pso = %+v", pso)
	}
	if _, err := d.CreateFineGrainedPolicy(ctx, want); !errors.Is(err, directory.ErrExists) {
		t.Fatalf("duplicate: %v", err)
	}
	list, err := d.FineGrainedPolicies(ctx)
	if err != nil || len(list) == 0 {
		t.Fatalf("list = %v, %v", list, err)
	}
	// Samba applies it: a 20-character password is refused to the member.
	if err := d.SetPassword(ctx, u.GUID, "Abcdefghij-12345678x", false); !errors.Is(err, directory.ErrPasswordPolicy) {
		t.Fatalf("short password for the group: %v", err)
	}
	if err := d.SetPassword(ctx, u.GUID, "Abcdefghij-12345678x-Long", false); err != nil {
		t.Fatalf("long password: %v", err)
	}
	// The policy's maximum age gives the password's expiry; an account
	// exempted has none.
	if got, err := d.User(ctx, u.GUID); err != nil || got.PasswordExpires == nil ||
		time.Until(*got.PasswordExpires) < 89*24*time.Hour || time.Until(*got.PasswordExpires) > 91*24*time.Hour {
		t.Fatalf("password expiry = %v, %v", got.PasswordExpires, err)
	}
	never := true
	if got, err := d.UpdateUser(ctx, u.GUID, directory.UserInput{PasswordNeverExpires: &never}); err != nil || !got.PasswordNeverExpires || got.PasswordExpires != nil {
		t.Fatalf("never expires = %+v, %v", got, err)
	}

	// Update: shorter, no group.
	want.MinLength, want.AppliesTo, want.MaxAgeDays = 14, nil, 0
	got, err := d.UpdateFineGrainedPolicy(ctx, pso.ID, want)
	if err != nil || got.MinLength != 14 || len(got.AppliesTo) != 0 || got.MaxAgeDays != 0 {
		t.Fatalf("updated = %+v, %v", got, err)
	}
	if err := d.DeleteFineGrainedPolicy(ctx, pso.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.FineGrainedPolicy(ctx, pso.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}
