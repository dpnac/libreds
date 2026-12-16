package apppass

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/testdb"
)

// fakeDir is a directory of fictitious users; password is every user's
// directory password.
type fakeDir struct {
	users    []directory.User
	password string
	checks   int // CheckPassword calls
}

func (f *fakeDir) FindUser(_ context.Context, name string) (directory.User, error) {
	for _, u := range f.users {
		if strings.EqualFold(u.Login, name) || strings.EqualFold(u.UPN, name) || strings.EqualFold(u.Mail, name) {
			return u, nil
		}
	}
	return directory.User{}, directory.ErrNotFound
}

func (f *fakeDir) CheckPassword(_ context.Context, _ directory.User, pw string) (bool, error) {
	f.checks++
	return pw == f.password, nil
}

var (
	camille = directory.User{GUID: "0b6f4c1e-8a62-4f0e-9d1b-2f3c4d5e6f70", Login: "c.martin", UPN: "c.martin@entreprise.lan",
		Mail: "camille.martin@entreprise.fr", Enabled: true}
	louis = directory.User{GUID: "1c7a5d2f-9b73-4a1f-8e2c-3a4b5c6d7e81", Login: "l.petit", UPN: "l.petit@entreprise.lan",
		Mail: "louis.petit@entreprise.fr", Enabled: true}
)

func newStore(t *testing.T) (*Store, context.Context) {
	t.Helper()
	ctx := audit.WithActor(context.Background(), audit.Actor{Name: "admin"})
	return New(testdb.New(t)), ctx
}

func TestTokenFormat(t *testing.T) {
	_, tok, _, err := newSecret(PasswordPrefix)
	if err != nil {
		t.Fatal(err)
	}
	id, secret, ok := parseToken(PasswordPrefix, tok)
	if !ok || len(id) != idLen || len(secret) != secretLen || len(tok) != len(PasswordPrefix)+idLen+1+secretLen {
		t.Fatalf("token %q parsed as %q %q %v", tok, id, secret, ok)
	}
	for _, bad := range []string{"", "lds_app_", "lds_app_abc_def", "lds_svc_" + tok[8:], tok + "x", strings.Replace(tok, "_", "-", 2)} {
		if _, _, ok := parseToken(PasswordPrefix, bad); ok {
			t.Errorf("parseToken(%q) accepted", bad)
		}
	}
}

func TestNetworks(t *testing.T) {
	fe := FieldErrors{}
	nets := cleanNetworks([]string{"203.0.113.10", "198.51.100.7/24", " ", "2001:db8::/32", "203.0.113.10"}, fe)
	if len(fe) > 0 || strings.Join(nets, ",") != "203.0.113.10/32,198.51.100.0/24,2001:db8::/32" {
		t.Fatalf("nets = %v, errors %v", nets, fe)
	}
	cases := []struct {
		ip   string
		want bool
	}{{"203.0.113.10", true}, {"::ffff:203.0.113.10", true}, {"198.51.100.250", true}, {"2001:db8::1", true}, {"203.0.113.11", false}, {"", false}, {"nope", false}}
	for _, c := range cases {
		if got := allowedFrom(nets, c.ip); got != c.want {
			t.Errorf("allowedFrom(%q) = %v", c.ip, got)
		}
	}
	if !allowedFrom(nil, "") {
		t.Error("no restriction must allow any address")
	}
	cleanNetworks([]string{"300.1.1.1"}, fe)
	if fe["allowed_networks"] != "invalid" {
		t.Errorf("invalid network accepted: %v", fe)
	}
}

func TestCreateListRevoke(t *testing.T) {
	s, ctx := newStore(t)
	_, _, err := s.Create(ctx, camille, NewPassword{Name: " ", Usages: []string{"ftp"}})
	var fe FieldErrors
	if !errors.As(err, &fe) || fe["name"] != "required" || fe["usages"] != "invalid" {
		t.Fatalf("validation: %v", err)
	}
	p, tok, err := s.Create(ctx, camille, NewPassword{Name: "Agent mail", Usages: []string{"IMAP", "imap"}, ExpiresInDays: 90})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, PasswordPrefix+p.ID+"_") || p.UserLogin != "c.martin" || len(p.Usages) != 1 || p.ExpiresAt == nil || p.CreatedBy != "admin" {
		t.Fatalf("created %+v %q", p, tok)
	}
	if _, _, err := s.Create(ctx, camille, NewPassword{Name: "agent MAIL", Usages: []string{"smtp"}}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate name: %v", err)
	}
	if _, _, err := s.Create(ctx, louis, NewPassword{Name: "Agent mail", Usages: []string{"smtp"}}); err != nil {
		t.Fatalf("same name for another user: %v", err)
	}
	all, _ := s.List(ctx, "")
	mine, _ := s.List(ctx, strings.ToUpper(camille.GUID))
	if len(all) != 2 || len(mine) != 1 || mine[0].ID != p.ID {
		t.Fatalf("list: all %d, mine %v", len(all), mine)
	}
	if err := s.Revoke(ctx, louis.GUID, p.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke through another user: %v", err)
	}
	if err := s.Revoke(ctx, camille.GUID, p.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := s.RevokeUser(ctx, louis); err != nil || n != 1 {
		t.Fatalf("revoke user: %d %v", n, err)
	}
	var events int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action LIKE 'app_passwords.%'`).Scan(&events); err != nil || events != 4 {
		t.Fatalf("audit events = %d (%v)", events, err)
	}
	var leaked int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE after::text LIKE '%lds_app_%' OR before::text LIKE '%secret%'`).Scan(&leaked)
	if leaked != 0 {
		t.Fatal("a secret reached the audit log")
	}
}

func TestClients(t *testing.T) {
	s, ctx := newStore(t)
	c, tok, err := s.CreateClient(ctx, NewClient{Name: "Serveur de messagerie", Usages: []string{"imap", "smtp"}})
	if err != nil {
		t.Fatal(err)
	}
	if c.DirectoryPassword {
		t.Fatal("directory passwords must be off by default")
	}
	if _, _, err := s.CreateClient(ctx, NewClient{Name: "Serveur de messagerie", Usages: []string{"imap"}}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate: %v", err)
	}
	got, err := s.AuthenticateClient(ctx, tok, "192.0.2.25")
	if err != nil || got.ID != c.ID {
		t.Fatalf("authenticate: %+v %v", got, err)
	}
	// Another last character (the secret may already end with x).
	wrong := tok[:len(tok)-1] + map[bool]string{true: "y", false: "x"}[strings.HasSuffix(tok, "x")]
	for _, bad := range []string{"", "Bearer x", wrong, strings.Replace(tok, ClientPrefix, PasswordPrefix, 1)} {
		if _, err := s.AuthenticateClient(ctx, bad, ""); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("token %q: %v", bad, err)
		}
	}
	tok2, err := s.RotateClient(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateClient(ctx, tok, ""); !errors.Is(err, ErrInvalidToken) {
		t.Fatal("old token still valid after rotation")
	}
	if _, err := s.AuthenticateClient(ctx, tok2, ""); err != nil {
		t.Fatal(err)
	}
	on := true
	u, err := s.UpdateClient(ctx, c.ID, ClientUpdate{DirectoryPassword: &on, Usages: []string{"imap"}})
	if err != nil || !u.DirectoryPassword || len(u.Usages) != 1 {
		t.Fatalf("update: %+v %v", u, err)
	}
	if err := s.DeleteClient(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateClient(ctx, tok2, ""); !errors.Is(err, ErrInvalidToken) {
		t.Fatal("deleted client still authenticates")
	}
}

func TestCheck(t *testing.T) {
	s, ctx := newStore(t)
	dir := &fakeDir{users: []directory.User{camille, louis}, password: "Mot2Passe-Fictif-2026"}
	imapOnly := Client{ID: "c1", Usages: []string{"imap", "smtp"}}
	withDir := Client{ID: "c2", Usages: []string{"imap"}, DirectoryPassword: true}

	agent, agentTok, err := s.Create(ctx, camille, NewPassword{Name: "Agent", Usages: []string{"imap"}, AllowedNetworks: []string{"203.0.113.10"}})
	if err != nil {
		t.Fatal(err)
	}
	_, phoneTok, err := s.Create(ctx, camille, NewPassword{Name: "Téléphone", Usages: []string{"imap", "smtp"}})
	if err != nil {
		t.Fatal(err)
	}
	old, oldTok, err := s.Create(ctx, louis, NewPassword{Name: "Ancien", Usages: []string{"imap"}, ExpiresInDays: 1})
	if err != nil {
		t.Fatal(err)
	}
	_ = old

	cases := []struct {
		name   string
		client Client
		req    CheckRequest
		ok     bool
		want   string // method when ok, reason otherwise
	}{
		{"app password by login", imapOnly, CheckRequest{"c.martin", agentTok, "imap", "203.0.113.10"}, true, MethodAppPassword},
		{"app password by e-mail", imapOnly, CheckRequest{"Camille.Martin@entreprise.fr", phoneTok, "smtp", ""}, true, MethodAppPassword},
		{"other user's mailbox", imapOnly, CheckRequest{"l.petit", agentTok, "imap", "203.0.113.10"}, false, ReasonInvalidCredentials},
		{"outside allowed networks", imapOnly, CheckRequest{"c.martin", agentTok, "imap", "198.51.100.1"}, false, ReasonNetworkNotAllowed},
		{"usage not allowed", imapOnly, CheckRequest{"c.martin", agentTok, "smtp", "203.0.113.10"}, false, ReasonUsageNotAllowed},
		{"client may not check pop3", imapOnly, CheckRequest{"c.martin", phoneTok, "pop3", ""}, false, ReasonClientNotAllowed},
		{"unknown usage", imapOnly, CheckRequest{"c.martin", phoneTok, "ftp", ""}, false, ReasonUnknownUsage},
		{"wrong secret", imapOnly, CheckRequest{"c.martin", tamper(agentTok), "imap", "203.0.113.10"}, false, ReasonInvalidCredentials},
		{"malformed app password", withDir, CheckRequest{"c.martin", "lds_app_garbage", "imap", ""}, false, ReasonInvalidCredentials},
		{"directory password refused by default", imapOnly, CheckRequest{"c.martin", "Mot2Passe-Fictif-2026", "imap", ""}, false, ReasonDirectoryPassword},
		{"directory password allowed", withDir, CheckRequest{"c.martin", "Mot2Passe-Fictif-2026", "imap", ""}, true, MethodDirectoryPassword},
		{"wrong directory password", withDir, CheckRequest{"c.martin", "faux", "imap", ""}, false, ReasonInvalidCredentials},
		{"unknown user", withDir, CheckRequest{"x.inconnu", "Mot2Passe-Fictif-2026", "imap", ""}, false, ReasonInvalidCredentials},
		{"empty password", withDir, CheckRequest{"c.martin", "", "imap", ""}, false, ReasonInvalidCredentials},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := s.Check(ctx, dir, c.client, c.req)
			if err != nil {
				t.Fatal(err)
			}
			got := r.Reason
			if r.OK {
				got = r.Method
			}
			if r.OK != c.ok || got != c.want {
				t.Fatalf("got ok=%v %q, want ok=%v %q", r.OK, got, c.ok, c.want)
			}
			if r.OK && (r.User == nil || r.User.Login == "") {
				t.Fatal("successful check without the user")
			}
		})
	}

	// A malformed or revoked application password is never tried against
	// the directory: it would count against the domain lockout policy.
	before := dir.checks
	for _, pw := range []string{"lds_app_garbage", agentTok + "x", "Lds_app_" + agentTok[len(PasswordPrefix):], " LDS_APP_x"} {
		if r, _ := s.Check(ctx, dir, withDir, CheckRequest{"c.martin", pw, "imap", "203.0.113.10"}); r.OK {
			t.Fatalf("%q accepted", pw)
		}
	}
	if dir.checks != before {
		t.Fatal("an application password was checked against the directory")
	}

	// Last use is recorded.
	list, _ := s.List(ctx, camille.GUID)
	for _, p := range list {
		if p.ID == agent.ID && (p.LastUsedAt == nil || p.LastUsedIP != "203.0.113.10" || p.LastUsedService != "imap") {
			t.Fatalf("last use not recorded: %+v", p)
		}
	}

	// Expiry and disabled accounts.
	s.now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	if r, _ := s.Check(ctx, dir, imapOnly, CheckRequest{"l.petit", oldTok, "imap", ""}); r.Reason != ReasonExpired {
		t.Fatalf("expired: %+v", r)
	}
	s.now = time.Now
	dir.users[0].Enabled = false
	if r, _ := s.Check(ctx, dir, imapOnly, CheckRequest{"c.martin", phoneTok, "imap", ""}); r.Reason != ReasonAccountDisabled {
		t.Fatalf("disabled account: %+v", r)
	}
	// The state of an account is only told to whoever knows its password.
	if r, _ := s.Check(ctx, dir, withDir, CheckRequest{"c.martin", "faux", "imap", ""}); r.Reason != ReasonInvalidCredentials {
		t.Fatalf("disabled account, wrong directory password: %+v", r)
	}
	if r, _ := s.Check(ctx, dir, withDir, CheckRequest{"c.martin", "Mot2Passe-Fictif-2026", "imap", ""}); r.Reason != ReasonAccountDisabled {
		t.Fatalf("disabled account, right directory password: %+v", r)
	}
	// An application password with spaces around it is still accepted.
	dir.users[0].Enabled = true
	if r, _ := s.Check(ctx, dir, imapOnly, CheckRequest{"c.martin", " " + phoneTok + " ", "imap", ""}); !r.OK {
		t.Fatalf("app password with spaces: %+v", r)
	}
}

// tamper changes the last character of a secret (never to the same one).
func tamper(s string) string {
	c := "0"
	if strings.HasSuffix(s, c) {
		c = "1"
	}
	return s[:len(s)-1] + c
}
