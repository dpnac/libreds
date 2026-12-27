package sso

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/testdb"
	"github.com/dpnac/libreds/internal/webauthntest"
)

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// registerPasskey registers a passkey of the authenticator in a session.
func registerPasskey(t *testing.T, s *Service, sess *UserSession, a *webauthntest.Authenticator, name string) (Passkey, error) {
	t.Helper()
	ctx := audit.WithActor(context.Background(), audit.Actor{Name: sess.Login})
	id, options, err := s.PasskeyRegisterBegin(ctx, *sess, "")
	if err != nil {
		return Passkey{}, err
	}
	resp, err := a.Create(mustJSON(t, options))
	if err != nil {
		t.Fatalf("authenticator create: %v", err)
	}
	return s.PasskeyRegisterFinish(ctx, sess, id, resp, name)
}

func passkeySignIn(t *testing.T, s *Service, a *webauthntest.Authenticator) (string, UserSession, error) {
	t.Helper()
	ctx := context.Background()
	id, options, err := s.PasskeyLoginBegin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := a.Get(mustJSON(t, options))
	if err != nil {
		t.Fatalf("authenticator get: %v", err)
	}
	return s.SignInPasskey(ctx, id, resp, "192.0.2.10", "test")
}

func TestPasskeys(t *testing.T) {
	pool := testdb.New(t)
	dir := newFakeDir()
	s := newService(t, pool, nil, dir)
	ctx := context.Background()
	enable(t, s, false)
	u := dir.add("a.martin", "Mot-de-passe-1")
	a := &webauthntest.Authenticator{Origin: "https://sso.example.test", AAGUID: [16]byte{1, 2, 3}}

	_, sess, err := s.SignIn(ctx, "a.martin", "Mot-de-passe-1", "192.0.2.10", "test")
	if err != nil || sess.Stage != StageFull {
		t.Fatalf("sign-in = %v, %v", sess.Stage, err)
	}
	if info, _ := s.PasskeyStatus(ctx); !info.Enabled || info.Origin != "https://sso.example.test" {
		t.Fatalf("status = %+v", info)
	}

	// The name is checked first.
	if _, err := registerPasskey(t, s, &sess, &webauthntest.Authenticator{Origin: "https://sso.example.test"}, "  "); !errors.As(err, new(FieldErrors)) {
		t.Fatalf("empty name: %v", err)
	}
	pk, err := registerPasskey(t, s, &sess, a, " Ordinateur   portable ")
	if err != nil {
		t.Fatal(err)
	}
	if pk.Name != "Ordinateur portable" || !pk.Usable || pk.Synced || pk.AAGUID != "01020300-0000-0000-0000-000000000000" {
		t.Fatalf("passkey = %+v", pk)
	}
	if st, _ := s.MFA(ctx, u.GUID); st.Passkeys != 1 {
		t.Fatalf("mfa = %+v", st)
	}
	// The same authenticator is excluded.
	if _, options, err := s.PasskeyRegisterBegin(ctx, sess, ""); err != nil {
		t.Fatal(err)
	} else if _, err := a.Create(mustJSON(t, options)); !errors.Is(err, webauthntest.ErrExcluded) {
		t.Fatalf("excluded = %v", err)
	}

	// A password sign-in now asks for the passkey (second factor).
	_, s2, err := s.SignIn(ctx, "a.martin", "Mot-de-passe-1", "192.0.2.10", "test")
	if err != nil || s2.Stage != StageMFA {
		t.Fatalf("second sign-in = %v, %v", s2.Stage, err)
	}
	cid, options, err := s.PasskeyMFABegin(ctx, s2)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := a.Get(mustJSON(t, options))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyPasskeyMFA(ctx, &s2, cid, resp); err != nil || s2.Stage != StageFull {
		t.Fatalf("passkey mfa = %v, %v", s2.Stage, err)
	}
	if !slices.Equal(s2.Methods, []string{MethodPassword, MethodPasskey}) || s2.Token() == "" {
		t.Fatalf("methods = %v", s2.Methods)
	}
	// A request is used once.
	if err := s.VerifyPasskeyMFA(ctx, &s2, cid, resp); !errors.Is(err, ErrStage) {
		t.Fatalf("stage full: %v", err)
	}
	_, s3, _ := s.SignIn(ctx, "a.martin", "Mot-de-passe-1", "192.0.2.10", "test")
	if err := s.VerifyPasskeyMFA(ctx, &s3, cid, resp); !errors.Is(err, ErrPasskeyExpired) {
		t.Fatalf("request of another session: %v", err)
	}

	// Without a user name; a temporary password is not asked for.
	dir.set(u.GUID, func(u *directory.User) { u.MustChangePassword = true })
	_, s4, err := passkeySignIn(t, s, a)
	if err != nil || s4.Stage != StageFull || !slices.Equal(s4.Methods, []string{MethodPasskey}) {
		t.Fatalf("passkey sign-in = %+v, %v", s4, err)
	}
	dir.set(u.GUID, func(u *directory.User) { u.MustChangePassword = false })
	list, err := s.Passkeys(ctx, u.GUID)
	if err != nil || len(list) != 1 || list[0].LastUsedAt == nil {
		t.Fatalf("passkeys = %+v, %v", list, err)
	}

	// Another site's answer, an unverified user, a copied key.
	other := &webauthntest.Authenticator{Origin: "https://phishing.example.test"}
	if _, err := registerPasskey(t, s, &s4, other, "Autre"); !errors.Is(err, ErrPasskeyFailed) {
		t.Fatalf("other origin: %v", err)
	}
	noUV := &webauthntest.Authenticator{Origin: "https://sso.example.test", NoUV: true}
	if _, err := registerPasskey(t, s, &s4, noUV, "Sans vérification"); !errors.Is(err, ErrPasskeyFailed) {
		t.Fatalf("no user verification: %v", err)
	}
	a.Rewind()
	if _, _, err := passkeySignIn(t, s, a); !errors.Is(err, ErrPasskeyFailed) {
		t.Fatalf("copied key: %v", err)
	}

	// A synced passkey (counter always 0) is accepted every time.
	synced := &webauthntest.Authenticator{Origin: "https://sso.example.test", Synced: true, FrozenCounter: true}
	v := dir.add("b.durand", "Mot-de-passe-2")
	_, sv, _ := s.SignIn(ctx, "b.durand", "Mot-de-passe-2", "192.0.2.10", "test")
	if pk, err := registerPasskey(t, s, &sv, synced, "Téléphone"); err != nil || !pk.Synced {
		t.Fatalf("synced = %+v, %v", pk, err)
	}
	for range 2 {
		if _, sp, err := passkeySignIn(t, s, synced); err != nil || sp.UserID != v.GUID {
			t.Fatalf("synced sign-in = %v", err)
		}
	}
	// A disabled account.
	dir.set(v.GUID, func(u *directory.User) { u.Enabled = false })
	if _, _, err := passkeySignIn(t, s, synced); !errors.Is(err, ErrAccountDisabled) {
		t.Fatalf("disabled: %v", err)
	}

	// Rename and delete, recorded in the audit.
	if _, err := s.RenamePasskey(adminCtx(), u, list[0].ID, "Clé du bureau"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePasskey(adminCtx(), v, list[0].ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another user's passkey: %v", err)
	}
	if err := s.DeletePasskey(adminCtx(), u, list[0].ID); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action LIKE 'user.passkey.%' AND target_id = $1`, u.GUID).Scan(&n)
	if n != 3 {
		t.Fatalf("audit = %d", n)
	}

	// Turned off: nothing works, and passkeys no longer count.
	if _, err := s.UpdateSettings(adminCtx(), SettingsUpdate{Passkeys: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PasskeyLoginBegin(ctx); !errors.Is(err, ErrPasskeysOff) {
		t.Fatalf("turned off: %v", err)
	}
	if st, _ := s.MFA(ctx, v.GUID); st.Passkeys != 0 {
		t.Fatalf("mfa while off = %+v", st)
	}
}

func TestPasskeyEnrollAndStepUp(t *testing.T) {
	pool := testdb.New(t)
	dir := newFakeDir()
	s := newService(t, pool, nil, dir)
	ctx := context.Background()
	enable(t, s, true)
	dir.add("a.martin", "Mot-de-passe-1")
	a := &webauthntest.Authenticator{Origin: "https://sso.example.test"}

	// MFA required: a passkey instead of an authenticator app.
	_, sess, err := s.SignIn(ctx, "a.martin", "Mot-de-passe-1", "192.0.2.10", "test")
	if err != nil || sess.Stage != StageEnroll {
		t.Fatalf("sign-in = %v, %v", sess.Stage, err)
	}
	if _, err := registerPasskey(t, s, &sess, a, "Ordinateur"); err != nil || sess.Stage != StageFull {
		t.Fatalf("enroll = %v, %v", sess.Stage, err)
	}

	// An authenticator app set up in a session opened with a password
	// only: adding a passkey then asks for one of its codes.
	b := dir.add("b.durand", "Mot-de-passe-2")
	enable(t, s, false)
	_, sb, _ := s.SignIn(ctx, "b.durand", "Mot-de-passe-2", "192.0.2.10", "test")
	setup, err := s.EnrollBegin(ctx, sb, "")
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := auth.DecodeTOTPSecret(setup.Secret)
	if _, err := s.EnrollConfirm(ctx, &sb, auth.GenerateTOTP(secret, time.Now())); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PasskeyRegisterBegin(ctx, sb, ""); !errors.Is(err, ErrCurrentCode) {
		t.Fatalf("without a code: %v", err)
	}
	if _, _, err := s.PasskeyRegisterBegin(ctx, sb, auth.GenerateTOTP(secret, time.Now().Add(30*time.Second))); err != nil {
		t.Fatalf("with a code: %v", err)
	}
	_ = b
}

func TestTemporaryAccessPass(t *testing.T) {
	pool := testdb.New(t)
	dir := newFakeDir()
	s := newService(t, pool, nil, dir)
	ctx := context.Background()
	enable(t, s, true)
	u := dir.add("a.martin", "Mot-de-passe-inconnu")
	a := &webauthntest.Authenticator{Origin: "https://sso.example.test"}

	if _, err := s.CreateTAP(adminCtx(), u, TAPInput{Hours: 9}); !errors.As(err, new(FieldErrors)) {
		t.Fatalf("9 hours: %v", err)
	}
	tap, err := s.CreateTAP(adminCtx(), u, TAPInput{Hours: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(tap.Code) != 19 || strings.Count(tap.Code, "-") != 3 || !tap.Active || tap.CreatedBy != "admin.test" {
		t.Fatalf("pass = %+v", tap)
	}
	if got, err := s.TAP(ctx, u.GUID); err != nil || got.ExpiresAt.Sub(got.StartsAt) != 2*time.Hour {
		t.Fatalf("state = %+v, %v", got, err)
	}

	// A wrong code, then the right one typed loosely.
	if _, _, err := s.SignInTAP(ctx, "a.martin", "AAAA-AAAA-AAAA-AAAA", "192.0.2.10", "test"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong code: %v", err)
	}
	loose := strings.ToLower(strings.ReplaceAll(tap.Code, "-", " "))
	_, sess, err := s.SignInTAP(ctx, "a.martin@example.test", loose, "192.0.2.10", "test")
	if err != nil || sess.Stage != StageSetup || !slices.Equal(sess.Methods, []string{MethodTAP}) {
		t.Fatalf("pass sign-in = %+v, %v", sess, err)
	}
	if time.Until(sess.ExpiresAt) > time.Hour+time.Minute {
		t.Fatalf("setup session until %v", sess.ExpiresAt)
	}
	// Used once.
	if _, _, err := s.SignInTAP(ctx, "a.martin", tap.Code, "192.0.2.10", "test"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("used twice: %v", err)
	}
	if _, err := s.TAP(ctx, u.GUID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pass kept: %v", err)
	}

	// The setup session registers a passkey and stays where it is; the
	// user then signs in with it.
	if _, err := registerPasskey(t, s, &sess, a, "Ordinateur"); err != nil || sess.Stage != StageSetup {
		t.Fatalf("register = %v, %v", sess.Stage, err)
	}
	if _, err := s.EnrollBegin(ctx, sess, ""); err != nil {
		t.Fatalf("authenticator app at setup: %v", err)
	}
	if _, sp, err := passkeySignIn(t, s, a); err != nil || sp.Stage != StageFull {
		t.Fatalf("passkey after the pass = %v, %v", sp.Stage, err)
	}

	// Five wrong codes remove the pass.
	tap2, _ := s.CreateTAP(adminCtx(), u, TAPInput{Hours: 1})
	for range 5 {
		_, _, _ = s.SignInTAP(ctx, "a.martin", "BBBB-BBBB-BBBB-BBBB", "192.0.2.10", "test")
	}
	if _, _, err := s.SignInTAP(ctx, "a.martin", tap2.Code, "192.0.2.10", "test"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("after five wrong codes: %v", err)
	}

	// A pass for a later day; revoke.
	start := time.Now().Add(24 * time.Hour)
	tap3, err := s.CreateTAP(adminCtx(), u, TAPInput{Hours: 8, StartsAt: &start})
	if err != nil || tap3.Active {
		t.Fatalf("later pass = %+v, %v", tap3, err)
	}
	if _, _, err := s.SignInTAP(ctx, "a.martin", tap3.Code, "192.0.2.10", "test"); !errors.Is(err, ErrTAPNotStarted) {
		t.Fatalf("not started: %v", err)
	}
	if err := s.RevokeTAP(adminCtx(), u); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeTAP(adminCtx(), u); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke twice: %v", err)
	}

	// A disabled account gets none.
	dir.set(u.GUID, func(u *directory.User) { u.Enabled = false })
	u, _ = dir.User(ctx, u.GUID)
	if _, err := s.CreateTAP(adminCtx(), u, TAPInput{Hours: 1}); !errors.Is(err, ErrTAPRefused) {
		t.Fatalf("disabled: %v", err)
	}

	var actions []string
	rows, _ := pool.Query(ctx, `SELECT action || ':' || COALESCE(details->>'reason', '') FROM audit_events WHERE action LIKE 'user.tap.%' ORDER BY id`)
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		actions = append(actions, a)
	}
	rows.Close()
	want := []string{"user.tap.create:", "user.tap.create:", "user.tap.revoke:too_many_codes", "user.tap.create:", "user.tap.revoke:"}
	if !slices.Equal(actions, want) {
		t.Fatalf("audit = %v", actions)
	}
}
