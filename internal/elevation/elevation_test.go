package elevation

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/mail"
	"github.com/dpnac/libreds/internal/rbac"
	"github.com/dpnac/libreds/internal/testdb"
)

type fakeDir struct {
	users  map[string]directory.User
	groups []directory.Group
	member map[string][]string // user GUID → group names
}

func (d *fakeDir) User(_ context.Context, id string) (directory.User, error) {
	u, ok := d.users[strings.ToLower(id)]
	if !ok {
		return u, directory.ErrNotFound
	}
	return u, nil
}

func (d *fakeDir) Groups(context.Context) ([]directory.Group, error) { return d.groups, nil }

func (d *fakeDir) UserGroups(_ context.Context, u directory.User) ([]directory.Group, error) {
	var out []directory.Group
	for _, n := range d.member[strings.ToLower(u.GUID)] {
		out = append(out, directory.Group{Name: n})
	}
	return out, nil
}

type fakeMail struct {
	mu   sync.Mutex
	sent []mail.Message
}

func (m *fakeMail) Send(_ context.Context, msg mail.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, msg)
	return nil
}

func (m *fakeMail) take() []mail.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.sent
	m.sent = nil
	return out
}

const (
	aliceID = "0b6f4c1e-8a62-4f0e-9d1b-2f3c4d5e6f70"
	bobID   = "1c7a5d2f-9b73-4a1f-8e2c-3a4b5c6d7e81"
)

type env struct {
	ctx   context.Context
	pool  *pgxpool.Pool
	s     *Store
	dir   *fakeDir
	mail  *fakeMail
	clock time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	pool := testdb.New(t)
	if err := rbac.SyncBuiltins(ctx, pool); err != nil {
		t.Fatal(err)
	}
	dir := &fakeDir{
		users: map[string]directory.User{
			aliceID: {GUID: aliceID, Login: "C.Martin", DisplayName: "Camille Martin", Mail: "camille.martin@entreprise.fr", Enabled: true},
			bobID:   {GUID: bobID, Login: "l.bernard", DisplayName: "Léa Bernard", Enabled: true},
		},
		groups: []directory.Group{{Name: "Exploitation"}, {Name: "Support N2"}},
		member: map[string][]string{aliceID: {"exploitation"}, bobID: {"Support N2"}},
	}
	e := &env{ctx: ctx, pool: pool, dir: dir, mail: &fakeMail{}, clock: time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)}
	e.s = New(pool, dir)
	e.s.SetClock(func() time.Time { return e.clock })
	e.s.Mail = e.mail
	e.s.ConsoleURL = "https://console.entreprise.lan"
	for _, d := range []string{"dev1", "dev2"} {
		if _, err := pool.Exec(ctx, `INSERT INTO devices (id, name, secret_hash) VALUES ($1, $1, '\x00')`, d); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// approver adds a console account holding role.
func (e *env) approver(t *testing.T, name, email, guid, role string) Approver {
	t.Helper()
	var id string
	if err := e.pool.QueryRow(e.ctx, `INSERT INTO accounts (username, email, password_hash, directory_guid) VALUES ($1, $2, 'x', $3) RETURNING id`,
		name, email, guid).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(e.ctx, `INSERT INTO role_assignments (account_id, role_id, scope) VALUES ($1, $2, '*')`, id, role); err != nil {
		t.Fatal(err)
	}
	return Approver{ID: id, Name: name}
}

func (e *env) actions(t *testing.T, prefix string) []string {
	t.Helper()
	rows, err := e.pool.Query(e.ctx, `SELECT action FROM audit_events WHERE action LIKE $1 || '%' ORDER BY id`, prefix)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

func TestRules(t *testing.T) {
	e := newEnv(t)
	var fe FieldErrors
	if _, err := e.s.CreateRule(e.ctx, RuleInput{Name: " ", MaxHours: 9}); !errors.As(err, &fe) ||
		fe["name"] != "required" || fe["max_hours"] != "invalid" || fe["groups"] != "required" || fe["hosts"] != "required" {
		t.Fatalf("invalid rule: %v", err)
	}
	if _, err := e.s.CreateRule(e.ctx, RuleInput{Name: "x", Groups: []string{"Inconnu"}, Hosts: []string{"dev9"}}); !errors.As(err, &fe) ||
		fe["groups"] != "not_found" || fe["hosts"] != "not_found" {
		t.Fatalf("unknown groups and hosts: %v", err)
	}
	r, err := e.s.CreateRule(e.ctx, RuleInput{Name: "Serveurs web", Groups: []string{"EXPLOITATION", "exploitation"}, Hosts: []string{"dev1", "dev1"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.MaxHours != 4 || !r.Enabled || !slices.Equal(r.Groups, []string{"Exploitation"}) || !slices.Equal(r.Hosts, []string{"dev1"}) {
		t.Fatalf("rule = %+v", r)
	}
	if _, err := e.s.CreateRule(e.ctx, RuleInput{Name: "serveurs WEB", Groups: []string{"Support N2"}, AllHosts: true}); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("duplicate name: %v", err)
	}
	off := false
	r2, err := e.s.UpdateRule(e.ctx, r.ID, RuleInput{Name: "Serveurs web", Groups: []string{"Exploitation"}, AllHosts: true, MaxHours: 8, NoPassword: true, Enabled: &off})
	if err != nil || r2.Enabled || !r2.AllHosts || r2.MaxHours != 8 || !r2.NoPassword {
		t.Fatalf("update = %+v %v", r2, err)
	}
	if _, err := e.s.UpdateRule(e.ctx, "nope", RuleInput{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update unknown: %v", err)
	}
	rs, err := e.s.Eligible(e.ctx, e.dir.users[aliceID])
	if err != nil || len(rs) != 0 {
		t.Fatalf("disabled rule eligible: %+v %v", rs, err)
	}
	if err := e.s.DeleteRule(e.ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.s.DeleteRule(e.ctx, r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
	if got := e.actions(t, "elevation_rule."); !slices.Equal(got, []string{"elevation_rule.create", "elevation_rule.update", "elevation_rule.delete"}) {
		t.Fatalf("audit = %v", got)
	}
}

func TestRequestFlow(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.dir.users[aliceID], e.dir.users[bobID]
	rule, err := e.s.CreateRule(e.ctx, RuleInput{Name: "Serveurs web", Groups: []string{"Exploitation"}, Hosts: []string{"dev1"}, MaxHours: 2})
	if err != nil {
		t.Fatal(err)
	}
	admin := e.approver(t, "admin.parc", "parc@entreprise.fr", "", "device_admin")
	// Alice's own console account (linked) may approve, but not her request.
	self := e.approver(t, "c.martin.adm", "camille.adm@entreprise.fr", strings.ToUpper(aliceID), "global_admin")
	e.approver(t, "lecteur", "lecteur@entreprise.fr", "", "read_only")

	if rs, err := e.s.Eligible(e.ctx, bob); err != nil || len(rs) != 0 {
		t.Fatalf("bob eligible: %+v %v", rs, err)
	}
	if _, err := e.s.Ask(e.ctx, bob, NewRequest{RuleID: rule.ID, Hours: 1, Reason: "mise à jour"}); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("bob asks: %v", err)
	}
	var fe FieldErrors
	if _, err := e.s.Ask(e.ctx, alice, NewRequest{RuleID: rule.ID, Hours: 3, Reason: "x"}); !errors.As(err, &fe) || fe["hours"] != "too_long" {
		t.Fatalf("too long: %v", err)
	}
	if _, err := e.s.Ask(e.ctx, alice, NewRequest{RuleID: rule.ID, Hours: 0, Reason: "a\x07"}); !errors.As(err, &fe) ||
		fe["hours"] != "invalid" || fe["reason"] != "invalid" {
		t.Fatalf("invalid request: %v", err)
	}
	ctx := audit.WithActor(e.ctx, audit.Actor{Name: "c.martin"})
	req, err := e.s.Ask(ctx, alice, NewRequest{RuleID: rule.ID, Hours: 2, Reason: "Mise à jour du noyau"})
	if err != nil {
		t.Fatal(err)
	}
	if req.Status != Pending || req.UserLogin != "c.martin" || req.UserName != "Camille Martin" || req.AnswerBy == nil ||
		!slices.Equal(req.Hosts, []string{"dev1"}) {
		t.Fatalf("request = %+v", req)
	}
	if _, err := e.s.Ask(ctx, alice, NewRequest{RuleID: rule.ID, Hours: 1, Reason: "encore"}); !errors.Is(err, ErrOpen) {
		t.Fatalf("second open request: %v", err)
	}
	e.s.WaitMail()
	sent := e.mail.take()
	if len(sent) != 1 || !slices.Equal(sent[0].To, []string{"parc@entreprise.fr"}) ||
		!strings.Contains(sent[0].Text, "Mise à jour du noyau") || !strings.Contains(sent[0].Text, "https://console.entreprise.lan/elevation") {
		t.Fatalf("approver mail = %+v", sent)
	}
	if gs, _ := e.s.ActiveGrants(e.ctx); len(gs) != 0 {
		t.Fatalf("pending granted: %+v", gs)
	}

	if _, err := e.s.Approve(e.ctx, req.ID, self, ""); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("linked account approves: %v", err)
	}
	if _, err := e.s.Approve(e.ctx, req.ID, Approver{ID: "svc:x", Name: "C.Martin"}, ""); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("same name approves: %v", err)
	}
	e.clock = e.clock.Add(30 * time.Minute)
	got, err := e.s.Approve(e.ctx, req.ID, admin, "ok pour ce soir")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != Active || got.DecidedBy != "admin.parc" || got.ExpiresAt == nil || !got.ExpiresAt.Equal(e.clock.Add(2*time.Hour)) {
		t.Fatalf("approved = %+v", got)
	}
	if _, err := e.s.Approve(e.ctx, req.ID, admin, ""); !errors.Is(err, ErrState) {
		t.Fatalf("approve twice: %v", err)
	}
	e.s.WaitMail()
	if sent := e.mail.take(); len(sent) != 1 || sent[0].To[0] != "camille.martin@entreprise.fr" || !strings.Contains(sent[0].Subject, "approuvée") {
		t.Fatalf("requester mail = %+v", sent)
	}
	gs, err := e.s.ActiveGrants(e.ctx)
	if err != nil || len(gs) != 1 || gs[0].User != "c.martin" || gs[0].AllHosts || !gs[0].Until.Equal(*got.ExpiresAt) {
		t.Fatalf("grants = %+v %v", gs, err)
	}

	// The time runs out: no grant, and the sweep records it.
	e.clock = e.clock.Add(2 * time.Hour)
	if gs, _ := e.s.ActiveGrants(e.ctx); len(gs) != 0 {
		t.Fatalf("expired granted: %+v", gs)
	}
	if r, _ := e.s.Get(e.ctx, req.ID); r.Status != Expired {
		t.Fatalf("shown as %s", r.Status)
	}
	if n, err := e.s.Sweep(e.ctx); err != nil || n != 1 {
		t.Fatalf("sweep = %d %v", n, err)
	}
	if n, _ := e.s.Sweep(e.ctx); n != 0 {
		t.Fatalf("sweep twice = %d", n)
	}

	// Refused, then cancelled by the requester, then left unanswered.
	r2, err := e.s.Ask(ctx, alice, NewRequest{RuleID: rule.ID, Hours: 1, Reason: "diagnostic"})
	if err != nil {
		t.Fatal(err)
	}
	if r2, err = e.s.Deny(e.ctx, r2.ID, admin, "pas en production"); err != nil || r2.Status != Denied || r2.Note != "pas en production" {
		t.Fatalf("deny = %+v %v", r2, err)
	}
	r3, err := e.s.Ask(ctx, alice, NewRequest{RuleID: rule.ID, Hours: 1, Reason: "diagnostic"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Cancel(e.ctx, bobID, r3.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("someone else cancels: %v", err)
	}
	if r3, err = e.s.Cancel(e.ctx, strings.ToUpper(aliceID), r3.ID); err != nil || r3.Status != Cancelled {
		t.Fatalf("cancel = %+v %v", r3, err)
	}
	r4, err := e.s.Ask(ctx, alice, NewRequest{RuleID: rule.ID, Hours: 1, Reason: "diagnostic"})
	if err != nil {
		t.Fatal(err)
	}
	e.clock = e.clock.Add(AnswerWithin)
	if _, err := e.s.Approve(e.ctx, r4.ID, admin, ""); !errors.Is(err, ErrState) {
		t.Fatalf("approve unanswered: %v", err)
	}
	// An unanswered request does not block a new one.
	r5, err := e.s.Ask(ctx, alice, NewRequest{RuleID: rule.ID, Hours: 1, Reason: "diagnostic"})
	if err != nil {
		t.Fatal(err)
	}
	// Left the group: not approved.
	e.dir.member[aliceID] = nil
	if _, err := e.s.Approve(e.ctx, r5.ID, admin, ""); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("approve after leaving the group: %v", err)
	}
	e.dir.member[aliceID] = []string{"Exploitation"}
	if r5, err = e.s.Approve(e.ctx, r5.ID, admin, ""); err != nil {
		t.Fatal(err)
	}
	if r5, err = e.s.Revoke(e.ctx, r5.ID, admin, "fin de l'intervention"); err != nil || r5.Status != Revoked || r5.EndedBy != "admin.parc" {
		t.Fatalf("revoke = %+v %v", r5, err)
	}
	e.s.WaitMail()

	want := []string{"elevation.request", "elevation.notify", "elevation.approve", "elevation.notify", "elevation.expire",
		"elevation.request", "elevation.deny", "elevation.request", "elevation.cancel", "elevation.request",
		"elevation.expire", "elevation.request", "elevation.approve", "elevation.revoke"}
	got2 := slices.DeleteFunc(e.actions(t, "elevation."), func(a string) bool { return a == "elevation.notify" })
	want = slices.DeleteFunc(want, func(a string) bool { return a == "elevation.notify" })
	if !slices.Equal(got2, want) {
		t.Fatalf("audit = %v\nwant    %v", got2, want)
	}
	open, err := e.s.Requests(e.ctx, Filter{Status: "open"})
	if err != nil || len(open) != 0 {
		t.Fatalf("open = %+v %v", open, err)
	}
	mine, err := e.s.Requests(e.ctx, Filter{UserID: strings.ToUpper(aliceID)})
	if err != nil || len(mine) != 5 || mine[0].ID != r5.ID {
		t.Fatalf("mine = %d %v", len(mine), err)
	}
	if _, err := e.s.Requests(e.ctx, Filter{Status: "x"}); err == nil {
		t.Fatal("bad status accepted")
	}
}

func TestEndWithRuleAndAccount(t *testing.T) {
	e := newEnv(t)
	alice := e.dir.users[aliceID]
	admin := e.approver(t, "admin.parc", "", "", "device_admin")
	rule, err := e.s.CreateRule(e.ctx, RuleInput{Name: "Postes", Groups: []string{"Exploitation"}, AllHosts: true, NoPassword: true})
	if err != nil {
		t.Fatal(err)
	}
	other, err := e.s.CreateRule(e.ctx, RuleInput{Name: "Base", Groups: []string{"Exploitation"}, Hosts: []string{"dev2"}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := e.s.Ask(e.ctx, alice, NewRequest{RuleID: rule.ID, Hours: 4, Reason: "installation"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Approve(e.ctx, a.ID, admin, ""); err != nil {
		t.Fatal(err)
	}
	b, err := e.s.Ask(e.ctx, alice, NewRequest{RuleID: other.ID, Hours: 1, Reason: "requête"})
	if err != nil {
		t.Fatal(err)
	}
	gs, _ := e.s.ActiveGrants(e.ctx)
	if len(gs) != 1 || !gs[0].AllHosts || !gs[0].NoPassword {
		t.Fatalf("grants = %+v", gs)
	}
	// Disabling the rule ends its elevation, not the other request.
	off := false
	if _, err := e.s.UpdateRule(e.ctx, rule.ID, RuleInput{Name: "Postes", Groups: []string{"Exploitation"}, AllHosts: true, Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.s.Get(e.ctx, a.ID); r.Status != Revoked {
		t.Fatalf("after disable: %s", r.Status)
	}
	if r, _ := e.s.Get(e.ctx, b.ID); r.Status != Pending {
		t.Fatalf("other rule: %s", r.Status)
	}
	// A disabled account loses its requests; a reset changes nothing.
	if n, err := e.s.RevokeCertificates(e.ctx, alice, "reset"); err != nil || n != 0 {
		t.Fatalf("reset = %d %v", n, err)
	}
	if n, err := e.s.RevokeCertificates(e.ctx, alice, "disabled"); err != nil || n != 1 {
		t.Fatalf("disabled = %d %v", n, err)
	}
	if r, _ := e.s.Get(e.ctx, b.ID); r.Status != Cancelled {
		t.Fatalf("after disable account: %s", r.Status)
	}
	// Deleting a rule keeps the history.
	c, err := e.s.Ask(e.ctx, alice, NewRequest{RuleID: other.ID, Hours: 1, Reason: "requête"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.DeleteRule(e.ctx, other.ID); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.s.Get(e.ctx, c.ID); r.Status != Cancelled || r.RuleID != "" || r.RuleName != "Base" {
		t.Fatalf("after delete rule: %+v", r)
	}
	// A disabled account is eligible for nothing.
	alice.Enabled = false
	if rs, _ := e.s.Eligible(e.ctx, alice); len(rs) != 0 {
		t.Fatalf("disabled eligible: %+v", rs)
	}
	if n := len(e.actions(t, "elevation.end")); n != 3 {
		t.Fatalf("end events = %d", n)
	}
	if !SafeLogin("C.Martin") || SafeLogin("a b") || SafeLogin("-x") || SafeLogin("x$") {
		t.Fatal("SafeLogin")
	}
}
