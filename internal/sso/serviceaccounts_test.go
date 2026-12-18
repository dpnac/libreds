package sso

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/testdb"
)

func TestServiceAccounts(t *testing.T) {
	pool := testdb.New(t)
	dir := newFakeDir()
	dir.ous = []directory.OU{
		{GUID: "0b0b0b0b-0000-4000-8000-000000000001", DN: "OU=Systeme,DC=entreprise,DC=lan", Name: "Systeme"},
		{GUID: "0b0b0b0b-0000-4000-8000-000000000002", DN: "OU=Utilisateurs,DC=entreprise,DC=lan", Name: "Utilisateurs"},
		{GUID: "0b0b0b0b-0000-4000-8000-000000000003", DN: "CN=Users,DC=entreprise,DC=lan", Name: "Users", Container: true},
	}
	s := newService(t, pool, nil, dir)
	ctx := context.Background()
	enable(t, s, true)

	person := dir.add("a.martin", "Mot-de-passe-1")
	svc := dir.add("svc_sauvegarde", "Mot-de-passe-2")
	dir.set(svc.GUID, func(u *directory.User) { u.DN = "CN=svc_sauvegarde,OU=Applications,OU=Systeme,DC=entreprise,DC=lan" })

	// Before: the service account is asked to set up a second factor.
	_, sess, err := s.SignIn(ctx, "svc_sauvegarde", "Mot-de-passe-2", "192.0.2.10", "test")
	if err != nil || sess.Stage != StageEnroll {
		t.Fatalf("before: %v, %v", sess.Stage, err)
	}

	for _, bad := range [][]string{
		{"0b0b0b0b-0000-4000-8000-000000000003"}, // CN=Users holds everyone
		{"0b0b0b0b-0000-4000-8000-0000000000ff"}, // unknown
	} {
		var fe FieldErrors
		if _, err := s.UpdateSettings(adminCtx(), SettingsUpdate{ServiceOUs: &bad}); !errors.As(err, &fe) || fe["service_ous"] != "invalid" {
			t.Fatalf("service OUs %v: %v", bad, err)
		}
	}
	st, err := s.UpdateSettings(adminCtx(), SettingsUpdate{ServiceOUs: &[]string{
		"0B0B0B0B-0000-4000-8000-000000000001", "0b0b0b0b-0000-4000-8000-000000000001",
	}})
	if err != nil || len(st.ServiceOUs) != 1 || st.ServiceOUs[0] != "0b0b0b0b-0000-4000-8000-000000000001" {
		t.Fatalf("service OUs = %v, %v", st.ServiceOUs, err)
	}
	// Choosing the OU ended the session opened before.
	if _, err := s.SessionUser(ctx, sess); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("session after: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM user_sessions WHERE user_id = $1`, svc.GUID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("sessions left = %d, %v", n, err)
	}

	// A wrong password is still only a wrong password.
	if _, _, err := s.SignIn(ctx, "svc_sauvegarde", "wrong", "192.0.2.10", "test"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, _, err := s.SignIn(ctx, "svc_sauvegarde", "Mot-de-passe-2", "192.0.2.10", "test"); !errors.Is(err, ErrServiceAccount) {
		t.Fatalf("service account: %v", err)
	}
	if ok, err := s.IsServiceAccount(ctx, person); err != nil || ok {
		t.Fatalf("person = %v, %v", ok, err)
	}
	// People elsewhere sign in as before.
	_, psess, err := s.SignIn(ctx, "a.martin", "Mot-de-passe-1", "192.0.2.10", "test")
	if err != nil || psess.Stage != StageEnroll {
		t.Fatalf("person: %v, %v", psess.Stage, err)
	}
	// Moved into the OU: signed out.
	dir.set(person.GUID, func(u *directory.User) { u.DN = "CN=a.martin,OU=Systeme,DC=entreprise,DC=lan" })
	moved, _ := dir.User(ctx, person.GUID)
	if err := s.RevokeIfService(ctx, moved); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionUser(ctx, psess); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("moved: %v", err)
	}

	// Emptied: the account signs in again (and sets up its second factor).
	if _, err := s.UpdateSettings(adminCtx(), SettingsUpdate{ServiceOUs: &[]string{}}); err != nil {
		t.Fatal(err)
	}
	if _, sess, err := s.SignIn(ctx, "svc_sauvegarde", "Mot-de-passe-2", "192.0.2.10", "test"); err != nil || sess.Stage != StageEnroll {
		t.Fatalf("after: %v, %v", sess.Stage, err)
	}
	var reasons []string
	rows, err := pool.Query(ctx, `SELECT details->>'reason' FROM audit_events WHERE action = 'sso.sign_in' AND target_name = 'svc_sauvegarde' AND details->>'reason' IS NOT NULL`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var r string
		_ = rows.Scan(&r)
		reasons = append(reasons, r)
	}
	slices.Sort(reasons)
	if !slices.Equal(reasons, []string{"invalid_credentials", "service_account"}) {
		t.Fatalf("audit reasons = %v", reasons)
	}
}

func TestInServiceOU(t *testing.T) {
	dir := newFakeDir()
	dir.ous = []directory.OU{{GUID: "0b0b0b0b-0000-4000-8000-000000000001", DN: "OU=Systeme,DC=entreprise,DC=lan"}}
	s := &Service{dir: dir, now: time.Now}
	dns, err := s.serviceOUDNs(context.Background(), []string{"0b0b0b0b-0000-4000-8000-000000000001"})
	if err != nil {
		t.Fatal(err)
	}
	for dn, want := range map[string]bool{
		"CN=svc_a,OU=Systeme,DC=entreprise,DC=lan":           true,
		"cn=svc_a,ou=systeme,dc=ENTREPRISE,dc=lan":           true,
		"CN=svc_a,OU=Applis,OU=Systeme,DC=entreprise,DC=lan": true,
		"CN=a.martin,OU=Utilisateurs,DC=entreprise,DC=lan":   false,
		"CN=x,OU=SystemeBis,DC=entreprise,DC=lan":            false,
		"OU=Systeme,DC=entreprise,DC=lan":                    false,
		"not a dn":                                           false,
	} {
		if got := inServiceOU(dns, directory.User{DN: dn}); got != want {
			t.Errorf("inServiceOU(%q) = %v", dn, got)
		}
	}
}
