package sso

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/testdb"
)

// fakeDir is a directory with fictitious users.
type fakeDir struct {
	mu        sync.Mutex
	users     map[string]*directory.User // by GUID
	passwords map[string]string          // by GUID
	groups    map[string][]directory.Group
	ous       []directory.OU
}

func newFakeDir() *fakeDir {
	return &fakeDir{users: map[string]*directory.User{}, passwords: map[string]string{}, groups: map[string][]directory.Group{}}
}

func (f *fakeDir) add(login, password string, groups ...directory.Group) directory.User {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	h := hex.EncodeToString(b)
	guid := h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	u := &directory.User{
		GUID: guid, DN: "CN=" + login + ",OU=Utilisateurs,DC=entreprise,DC=lan", Login: login,
		UPN: login + "@entreprise.lan", Mail: login + "@example.test",
		GivenName: "Prénom", FamilyName: "Nom", DisplayName: "Prénom Nom", Enabled: true,
	}
	f.users[guid] = u
	f.passwords[guid] = password
	f.groups[guid] = groups
	return *u
}

func (f *fakeDir) FindUser(_ context.Context, name string) (directory.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if strings.EqualFold(u.Login, name) || strings.EqualFold(u.UPN, name) || strings.EqualFold(u.Mail, name) {
			return *u, nil
		}
	}
	return directory.User{}, directory.ErrNotFound
}

func (f *fakeDir) User(_ context.Context, id string) (directory.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[id]
	if !ok {
		return directory.User{}, directory.ErrNotFound
	}
	return *u, nil
}

func (f *fakeDir) CheckPassword(_ context.Context, u directory.User, pw string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// As a domain controller: a temporary password does not bind.
	return !f.users[u.GUID].MustChangePassword && f.users[u.GUID].Enabled && f.passwords[u.GUID] == pw, nil
}

func (f *fakeDir) CheckTemporaryPassword(_ context.Context, u directory.User, pw string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.passwords[u.GUID] == pw, nil
}

func (f *fakeDir) ChangeOwnPassword(_ context.Context, u directory.User, cur, next string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.passwords[u.GUID] != cur {
		return directory.ErrInvalidCredentials
	}
	if len(next) < 8 {
		return directory.ErrPasswordPolicy
	}
	f.passwords[u.GUID] = next
	f.users[u.GUID].MustChangePassword = false
	return nil
}

func (f *fakeDir) UserGroups(_ context.Context, u directory.User) ([]directory.Group, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.groups[u.GUID], nil
}

func (f *fakeDir) OUs(_ context.Context) ([]directory.OU, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ous), nil
}

func (f *fakeDir) Users(_ context.Context) ([]directory.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]directory.User, 0, len(f.users))
	for _, u := range f.users {
		out = append(out, *u)
	}
	return out, nil
}

func (f *fakeDir) set(guid string, fn func(u *directory.User)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f.users[guid])
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newService(t *testing.T, pool *pgxpool.Pool, runner *Runner, dir Directory) *Service {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	box, err := secretbox.New(key)
	if err != nil {
		t.Fatal(err)
	}
	return New(pool, box, runner, dir, quietLog())
}

func adminCtx() context.Context {
	return audit.WithActor(context.Background(), audit.Actor{Name: "admin.test", IP: "192.0.2.1"})
}

func enable(t *testing.T, s *Service, mfa bool) {
	t.Helper()
	_, err := s.UpdateSettings(adminCtx(), SettingsUpdate{Enabled: ptr(true), Issuer: ptr("https://sso.example.test"), RequireMFA: ptr(mfa)})
	if err != nil {
		t.Fatal(err)
	}
}

func ptr[T any](v T) *T { return &v }

func TestNormalizeIssuer(t *testing.T) {
	for in, want := range map[string]string{
		"https://SSO.example.test/":     "https://sso.example.test",
		"https://sso.example.test:8443": "https://sso.example.test:8443",
		"http://sso.example.test":       "",
		"https://sso.example.test/x":    "",
		"https://u@sso.example.test":    "",
		"sso.example.test":              "",
	} {
		got, ok := NormalizeIssuer(in)
		if got != want || ok != (want != "") {
			t.Errorf("NormalizeIssuer(%q) = %q, %v", in, got, ok)
		}
	}
}

func TestRedirectURIs(t *testing.T) {
	for in, want := range map[string]bool{
		"https://app.example.test/callback": true,
		"http://localhost:3000/cb":          true,
		"http://127.0.0.1/cb":               true,
		"http://app.example.test/cb":        false,
		"https://app.example.test/cb#x":     false,
		"javascript:alert(1)":               false,
		"https://user@app.example.test/cb":  false,
		"com.example.app:/oauth2redirect":   false,
	} {
		if got := CheckRedirectURI(in); got != want {
			t.Errorf("CheckRedirectURI(%q) = %v", in, got)
		}
	}
	if got := slug("Gestion des congés — RH"); got != "gestion-des-conges-rh" {
		t.Errorf("slug = %q", got)
	}
}

func TestSignInStages(t *testing.T) {
	pool := testdb.New(t)
	dir := newFakeDir()
	s := newService(t, pool, nil, dir)
	ctx := context.Background()

	if _, _, err := s.SignIn(ctx, "a.martin", "x", "192.0.2.10", "test"); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("sign-in while disabled: %v", err)
	}
	enable(t, s, true)
	u := dir.add("a.martin", "Mot-de-passe-1")

	if _, _, err := s.SignIn(ctx, "a.martin", "wrong", "192.0.2.10", "test"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, _, err := s.SignIn(ctx, "nobody", "x", "192.0.2.10", "test"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown account: %v", err)
	}

	// MFA required and not set up: enroll.
	token, sess, err := s.SignIn(ctx, "a.martin@example.test", "Mot-de-passe-1", "192.0.2.10", "test")
	if err != nil || sess.Stage != StageEnroll {
		t.Fatalf("sign-in = %v, %v", sess.Stage, err)
	}
	got, err := s.Authenticate(ctx, token)
	if err != nil || got.ID != sess.ID {
		t.Fatalf("authenticate: %v", err)
	}
	// Change the last character (to one it is not).
	last := "x"
	if strings.HasSuffix(token, "x") {
		last = "y"
	}
	if _, err := s.Authenticate(ctx, token[:len(token)-1]+last); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("tampered token: %v", err)
	}
	setup, err := s.EnrollBegin(ctx, got, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(setup.URI, "otpauth://totp/") {
		t.Fatalf("uri = %s", setup.URI)
	}
	secret, err := auth.DecodeTOTPSecret(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnrollConfirm(ctx, &got, "000000"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong code: %v", err)
	}
	codes, err := s.EnrollConfirm(ctx, &got, auth.GenerateTOTP(secret, time.Now()))
	if err != nil || len(codes) != auth.RecoveryCodeCount || got.Stage != StageFull {
		t.Fatalf("confirm = %d codes, %s, %v", len(codes), got.Stage, err)
	}

	// Next sign-in: the second factor, then full. A TOTP code is not
	// accepted twice.
	tok2, sess2, err := s.SignIn(ctx, "a.martin", "Mot-de-passe-1", "192.0.2.10", "test")
	if err != nil || sess2.Stage != StageMFA {
		t.Fatalf("second sign-in = %v, %v", sess2.Stage, err)
	}
	if err := s.VerifyMFA(ctx, &sess2, auth.GenerateTOTP(secret, time.Now())); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("replayed code: %v", err)
	}
	if err := s.VerifyMFA(ctx, &sess2, codes[0]); err != nil || sess2.Stage != StageFull {
		t.Fatalf("recovery code = %v, %v", sess2.Stage, err)
	}
	// The full session has a new secret: the cookie value of the pending
	// one (possibly planted) is worth nothing.
	if sess2.Token() == "" || sess2.Token() == tok2 {
		t.Fatal("session secret not renewed at the second factor")
	}
	if _, err := s.Authenticate(ctx, tok2); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("former cookie value: %v", err)
	}
	if a, err := s.Authenticate(ctx, sess2.Token()); err != nil || a.ID != sess2.ID || a.Stage != StageFull {
		t.Fatalf("renewed cookie value = %+v, %v", a, err)
	}
	_, sess3, _ := s.SignIn(ctx, "a.martin", "Mot-de-passe-1", "192.0.2.10", "test")
	if err := s.VerifyMFA(ctx, &sess3, codes[0]); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("recovery code used twice: %v", err)
	}
	if st, _ := s.MFA(ctx, u.GUID); !st.TOTP || st.RecoveryCodes != auth.RecoveryCodeCount-1 {
		t.Fatalf("mfa state = %+v", st)
	}

	// Sessions: list, revoke the others, password change.
	list, err := s.Sessions(ctx, u.GUID)
	if err != nil || len(list) != 2 {
		t.Fatalf("sessions = %d, %v", len(list), err)
	}
	if err := s.ChangePassword(ctx, &got, "wrong", "Nouveau-mot-1"); !errors.Is(err, directory.ErrInvalidCredentials) {
		t.Fatalf("change with a wrong password: %v", err)
	}
	if err := s.ChangePassword(ctx, &got, "Mot-de-passe-1", "Nouveau-mot-1"); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.Sessions(ctx, u.GUID); len(list) != 1 || list[0].ID != got.ID {
		t.Fatalf("other sessions not closed: %d", len(list))
	}

	// Administrator reset of the second factor: set up again.
	if err := s.ResetMFA(adminCtx(), u); err != nil {
		t.Fatal(err)
	}
	if _, s4, _ := s.SignIn(ctx, "a.martin", "Nouveau-mot-1", "192.0.2.10", "test"); s4.Stage != StageEnroll {
		t.Fatalf("after reset: %s", s4.Stage)
	}

	// A temporary password: the change comes first.
	v := dir.add("b.durand", "Temporaire-1")
	dir.set(v.GUID, func(u *directory.User) { u.MustChangePassword = true })
	_, sv, err := s.SignIn(ctx, "b.durand", "Temporaire-1", "192.0.2.10", "test")
	if err != nil || sv.Stage != StagePassword {
		t.Fatalf("temporary password = %v, %v", sv.Stage, err)
	}
	if err := s.ChangePassword(ctx, &sv, "Temporaire-1", "Definitif-12"); err != nil || sv.Stage != StageEnroll {
		t.Fatalf("after change = %v, %v", sv.Stage, err)
	}

	// A disabled account is told only with the right password.
	dir.set(v.GUID, func(u *directory.User) { u.Enabled = false; u.MustChangePassword = false })
	if _, _, err := s.SignIn(ctx, "b.durand", "Definitif-12", "192.0.2.10", "test"); !errors.Is(err, ErrInvalidCredentials) {
		// the fake refuses the bind of a disabled account, as Samba does
		t.Fatalf("disabled: %v", err)
	}

	// Without the MFA requirement, a password is enough.
	enable(t, s, false)
	w := dir.add("c.petit", "Mot-de-passe-3")
	if _, sw, err := s.SignIn(ctx, "c.petit", "Mot-de-passe-3", "192.0.2.10", "test"); err != nil || sw.Stage != StageFull {
		t.Fatalf("no mfa required = %v, %v", sw.Stage, err)
	}
	if n, err := s.RevokeUser(ctx, w); err != nil || n != 1 {
		t.Fatalf("revoke user = %d, %v", n, err)
	}
}

func TestClientsValidation(t *testing.T) {
	pool := testdb.New(t)
	s := newService(t, pool, nil, newFakeDir())
	ctx := adminCtx()
	for name, in := range map[string]ClientInput{
		"no name":          {Kind: KindWeb, RedirectURIs: &[]string{"https://app.example.test/cb"}},
		"no redirect":      {Kind: KindWeb, Name: ptr("App")},
		"http redirect":    {Kind: KindWeb, Name: ptr("App"), RedirectURIs: &[]string{"http://app.example.test/cb"}},
		"bad kind":         {Kind: "saml", Name: ptr("App")},
		"service no scope": {Kind: KindService, Name: ptr("Svc")},
		"unknown scope":    {Kind: KindService, Name: ptr("Svc"), Scopes: &[]string{"admins.write"}},
		"service with uri": {Kind: KindService, Name: ptr("Svc"), Scopes: &[]string{"users.read"}, RedirectURIs: &[]string{"https://x.example.test/"}},
		"bad group":        {Kind: KindWeb, Name: ptr("App"), RedirectURIs: &[]string{"https://app.example.test/cb"}, AllowedGroups: &[]string{"admins"}},
	} {
		var fe FieldErrors
		if _, _, err := s.CreateClient(ctx, in); !errors.As(err, &fe) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Valid, but Hydra is not running: nothing is kept.
	if _, _, err := s.CreateClient(ctx, ClientInput{Kind: KindWeb, Name: ptr("App"), RedirectURIs: &[]string{"https://app.example.test/cb"}}); !errors.Is(err, ErrHydraUnavailable) {
		t.Fatalf("without Hydra: %v", err)
	}
	if cs, _ := s.Clients(ctx); len(cs) != 0 {
		t.Fatalf("clients kept: %d", len(cs))
	}
}
