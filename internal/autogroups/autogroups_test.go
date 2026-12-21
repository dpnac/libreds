package autogroups

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/dirsvc"
	"github.com/dpnac/libreds/internal/testdb"
)

const base = "DC=entreprise,DC=lan"

func user(guid, login, ou string, f func(*directory.User)) directory.User {
	u := directory.User{GUID: guid, Login: login, DN: "CN=" + login + "," + ou, Enabled: true}
	if f != nil {
		f(&u)
	}
	return u
}

func TestCleanConditions(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []Condition
		want map[string]string
		out  []Condition
	}{
		{"trimmed, deduplicated", []Condition{{Attribute: AttrDepartment, Operator: OpIn, Values: []string{" Finance ", "finance", "", "RH"}}}, nil,
			[]Condition{{Attribute: AttrDepartment, Operator: OpIn, Values: []string{"Finance", "RH"}}}},
		{"mail domain", []Condition{{Attribute: AttrMailDomain, Operator: OpEquals, Values: []string{"@Entreprise.FR"}}}, nil,
			[]Condition{{Attribute: AttrMailDomain, Operator: OpEquals, Values: []string{"entreprise.fr"}}}},
		{"empty drops values", []Condition{{Attribute: AttrCity, Operator: OpEmpty, Values: []string{"x"}}}, nil,
			[]Condition{{Attribute: AttrCity, Operator: OpEmpty, Values: []string{}}}},
		{"state", []Condition{{Attribute: AttrState, Operator: OpEquals, Values: []string{"Disabled"}}}, nil,
			[]Condition{{Attribute: AttrState, Operator: OpEquals, Values: []string{StateDisabled}}}},
		{"unknown attribute", []Condition{{Attribute: "manager", Operator: OpEquals, Values: []string{"x"}}},
			map[string]string{"conditions.0.attribute": "invalid"}, nil},
		{"operator of another attribute", []Condition{{Attribute: AttrOU, Operator: OpEquals, Values: []string{"x"}}},
			map[string]string{"conditions.0.operator": "invalid"}, nil},
		{"one value", []Condition{{Attribute: AttrTitle, Operator: OpStartsWith, Values: []string{"a", "b"}}},
			map[string]string{"conditions.0.values": "required"}, nil},
		{"list needs values", []Condition{{Attribute: AttrOU, Operator: OpUnder}},
			map[string]string{"conditions.0.values": "required"}, nil},
		{"control character", []Condition{{Attribute: AttrTitle, Operator: OpEquals, Values: []string{"a\x00b"}}},
			map[string]string{"conditions.0.values": "invalid"}, nil},
		{"too long", []Condition{{Attribute: AttrTitle, Operator: OpEquals, Values: []string{strings.Repeat("é", maxValueLen+1)}}},
			map[string]string{"conditions.0.values": "invalid"}, nil},
		{"bad state", []Condition{{Attribute: AttrState, Operator: OpEquals, Values: []string{"actif"}}},
			map[string]string{"conditions.0.values": "invalid"}, nil},
		{"too many", slices.Repeat([]Condition{{Attribute: AttrCity, Operator: OpNotEmpty}}, maxConditions+1),
			map[string]string{"conditions": "too_many"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fe := dirsvc.FieldErrors{}
			out := cleanConditions(tc.in, fe)
			if len(tc.want) > 0 || len(fe) > 0 {
				for k, v := range tc.want {
					if fe[k] != v {
						t.Fatalf("errors = %v, want %v", fe, tc.want)
					}
				}
				if len(fe) != len(tc.want) {
					t.Fatalf("errors = %v, want %v", fe, tc.want)
				}
				return
			}
			if len(out) != len(tc.out) {
				t.Fatalf("out = %v", out)
			}
			for i := range out {
				if out[i].Attribute != tc.out[i].Attribute || out[i].Operator != tc.out[i].Operator || !slices.Equal(out[i].Values, tc.out[i].Values) {
					t.Fatalf("out = %v, want %v", out, tc.out)
				}
			}
		})
	}
}

func TestMatches(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	ventes := "OU=Ventes," + base
	snap := snapshot{now: now, ous: map[string]string{"ou-ventes": ventes, "ou-lyon": "OU=Lyon," + ventes}}
	u := user("1", "a.dupont", "OU=Lyon,"+ventes, func(u *directory.User) {
		u.Department, u.Title, u.Mail, u.City = "Ventes", "Chef de secteur commercial", "a.dupont@Entreprise.FR", "Lyon"
	})
	for _, tc := range []struct {
		c    Condition
		u    directory.User
		want bool
	}{
		{Condition{AttrDepartment, OpEquals, []string{"ventes"}}, u, true},
		{Condition{AttrDepartment, OpNotEquals, []string{"VENTES"}}, u, false},
		{Condition{AttrTitle, OpStartsWith, []string{"chef"}}, u, true},
		{Condition{AttrTitle, OpContains, []string{"COMMERCIAL"}}, u, true},
		{Condition{AttrCity, OpIn, []string{"Paris", "lyon"}}, u, true},
		{Condition{AttrCity, OpNotIn, []string{"Paris", "lyon"}}, u, false},
		{Condition{AttrCompany, OpEmpty, nil}, u, true},
		{Condition{AttrCompany, OpNotEmpty, nil}, u, false},
		{Condition{AttrMailDomain, OpEquals, []string{"entreprise.fr"}}, u, true},
		{Condition{AttrMailDomain, OpEmpty, nil}, user("2", "b", base, nil), true},
		{Condition{AttrOU, OpUnder, []string{"ou-ventes"}}, u, true},
		{Condition{AttrOU, OpUnder, []string{"ou-lyon"}}, u, true},
		{Condition{AttrOU, OpNotUnder, []string{"ou-ventes"}}, u, false},
		// The OU itself is not inside the OU; a look-alike name neither.
		{Condition{AttrOU, OpUnder, []string{"ou-ventes"}}, user("3", "x", "OU=Ventes2,"+base, nil), false},
		{Condition{AttrState, OpEquals, []string{StateEnabled}}, u, true},
		{Condition{AttrState, OpEquals, []string{StateDisabled}}, user("4", "d", base, func(u *directory.User) { u.Enabled = false }), true},
		{Condition{AttrState, OpEquals, []string{StateEnabled}}, user("5", "e", base, func(u *directory.User) { u.Expires = &past }), false},
		{Condition{AttrState, OpEquals, []string{StateEnabled}}, user("6", "f", base, func(u *directory.User) { u.Expires = &future }), true},
	} {
		got, err := snap.matches(tc.u, tc.c)
		if err != nil || got != tc.want {
			t.Errorf("%v on %s = %v, %v; want %v", tc.c, tc.u.Login, got, err, tc.want)
		}
	}
	if _, err := snap.matches(u, Condition{AttrOU, OpUnder, []string{"gone"}}); err == nil || err.Error() != errUnknownOU {
		t.Fatalf("unknown OU: %v", err)
	}
}

func TestPlan(t *testing.T) {
	snap := snapshot{now: time.Now(), users: []directory.User{
		user("1", "a.dupont", base, func(u *directory.User) { u.Department = "RH" }),
		user("2", "b.martin", base, func(u *directory.User) { u.Department = "rh" }),
		user("3", "c.petit", base, func(u *directory.User) { u.Department = "Finance" }),
	}}
	g := directory.Group{GUID: "G1", Name: "RH", Members: []string{
		"cn=b.martin," + strings.ToLower(base), // same DN, other case
		"CN=c.petit," + base,
		"CN=Groupe imbriqué," + base,
	}}
	cs := []Condition{{AttrDepartment, OpEquals, []string{"RH"}}}
	res, add, remove, err := snap.plan(g, MatchAll, cs)
	if err != nil {
		t.Fatal(err)
	}
	if res.Matching != 2 || !slices.Equal(add, []string{"CN=a.dupont," + base}) || len(remove) != 2 || res.GroupID != "g1" {
		t.Fatalf("plan = %+v add %v remove %v", res, add, remove)
	}
	if res.Removed[0].Name != "c.petit" || res.Removed[0].Kind != "user" || res.Removed[1].Name != "Groupe imbriqué" || res.Removed[1].Kind != "other" {
		t.Fatalf("removed = %+v", res.Removed)
	}
	// Any: one condition is enough.
	cs = append(cs, Condition{AttrDepartment, OpEquals, []string{"Finance"}})
	if res, _, _, _ := snap.plan(g, MatchAny, cs); res.Matching != 3 {
		t.Fatalf("any = %+v", res)
	}
	if res, _, _, _ := snap.plan(g, MatchAll, cs); res.Matching != 0 {
		t.Fatalf("all = %+v", res)
	}
}

// fakeDir is an in-memory directory.
type fakeDir struct {
	mu      sync.Mutex
	users   []directory.User
	groups  map[string]*directory.Group
	parents map[string][]directory.Group
	ous     []directory.OU
	fail    error
	applied int
	onApply func() // called after each change of members
}

func (d *fakeDir) Users(context.Context) ([]directory.User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.users), d.fail
}

func (d *fakeDir) Groups(context.Context) ([]directory.Group, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []directory.Group
	for _, g := range d.groups {
		out = append(out, *g)
	}
	return out, nil
}

func (d *fakeDir) Group(_ context.Context, id string) (directory.Group, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	g, ok := d.groups[strings.ToLower(id)]
	if !ok {
		return directory.Group{}, directory.ErrNotFound
	}
	c := *g
	c.Members = slices.Clone(g.Members)
	return c, nil
}

func (d *fakeDir) GroupParents(_ context.Context, g directory.Group) ([]directory.Group, error) {
	return d.parents[strings.ToLower(g.GUID)], nil
}

func (d *fakeDir) OUs(context.Context) ([]directory.OU, error) { return d.ous, nil }

func (d *fakeDir) ApplyManagedMembers(_ context.Context, id string, add, remove []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.applied++
	g := d.groups[strings.ToLower(id)]
	g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return slices.Contains(remove, m) })
	g.Members = append(g.Members, add...)
	if d.onApply != nil {
		d.onApply()
	}
	return nil
}

func (d *fakeDir) members(id string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Sorted(slices.Values(d.groups[id].Members))
}

func auditActions(t *testing.T, s *Service) []string {
	t.Helper()
	rows, err := s.pool.Query(context.Background(), `SELECT action || ':' || outcome || ':' || COALESCE(details->>'reason', '') FROM audit_events ORDER BY id`)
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

func TestService(t *testing.T) {
	ctx := audit.WithActor(context.Background(), audit.Actor{Name: "admin"})
	ventes := "OU=Ventes," + base
	dir := &fakeDir{
		users: []directory.User{
			user("u1", "a.dupont", ventes, nil),
			user("u2", "b.martin", ventes, nil),
			user("u3", "c.petit", base, nil),
			user("adm", "Administrator", ventes, func(u *directory.User) { u.Builtin = true }),
			user("box", "contact", ventes, func(u *directory.User) { u.SharedMailbox = true }),
		},
		groups: map[string]*directory.Group{
			"g1":  {GUID: "G1", Name: "Ventes", DN: "CN=Ventes,OU=Groupes," + base, Members: []string{"CN=c.petit," + base}},
			"g2":  {GUID: "g2", Name: "Domain Users", Builtin: true},
			"g3":  {GUID: "g3", Name: "Opérateurs"},
			"g4":  {GUID: "g4", Name: "dnsadmins"},
			"g5":  {GUID: "g5", Name: "Vide"},
			"g66": {GUID: "g66", Name: "Disparaîtra"},
		},
		parents: map[string][]directory.Group{"g3": {{Name: "Account Operators", Builtin: true}}},
		ous:     []directory.OU{{GUID: "OU-V", DN: ventes}},
	}
	s := New(testdb.New(t), dir)
	under := []Condition{{Attribute: AttrOU, Operator: OpUnder, Values: []string{"OU-V"}}}
	ptr := func(v string) *string { return &v }

	for id, code := range map[string]string{"g2": "builtin", "g3": "privileged", "g4": "privileged", "nope": "not_found"} {
		_, _, err := s.Create(ctx, Input{GroupID: ptr(id), Conditions: &under})
		if fe, ok := dirsvc.IsValidation(err); !ok || fe["group_id"] != code {
			t.Fatalf("group %s: %v, want %s", id, err, code)
		}
	}
	r, res, err := s.Create(ctx, Input{GroupID: ptr("G1"), Conditions: &under, Description: ptr(" Équipe commerciale ")})
	if err != nil {
		t.Fatal(err)
	}
	// Built-in accounts and shared mailboxes are never members.
	if r.Description != "Équipe commerciale" || res.AddedCount != 2 || res.RemovedCount != 1 || r.LastAdded != 2 || r.LastRunAt == nil {
		t.Fatalf("rule = %+v, result = %+v", r, res)
	}
	if got := dir.members("g1"); !slices.Equal(got, []string{"CN=a.dupont," + ventes, "CN=b.martin," + ventes}) {
		t.Fatalf("members = %v", got)
	}
	m, err := s.ManagedGroups(ctx)
	if err != nil || !m["g1"] || len(m) != 1 {
		t.Fatalf("managed = %v, %v", m, err)
	}

	// Errors keep the members; recorded once.
	disabled := false
	if _, _, err := s.Create(ctx, Input{GroupID: ptr("g66"), Conditions: &under, Enabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Create(ctx, Input{GroupID: ptr("g5"), Conditions: &under}); err != nil {
		t.Fatal(err)
	}
	dir.mu.Lock()
	delete(dir.groups, "g66")
	dir.ous = nil
	dir.mu.Unlock()
	if _, _, err := s.Update(ctx, "g66", Input{Enabled: ptr2(true)}); err == nil {
		t.Fatal("update with an unknown OU accepted")
	}
	dir.mu.Lock()
	dir.ous = []directory.OU{{GUID: "OU-V", DN: ventes}}
	dir.mu.Unlock()
	if _, _, err := s.Update(ctx, "g66", Input{Enabled: ptr2(true)}); err != nil {
		t.Fatal(err)
	}
	dir.mu.Lock()
	dir.ous = nil
	dir.mu.Unlock()
	for range 2 {
		results, err := s.Reconcile(ctx)
		if err != nil {
			t.Fatal(err)
		}
		errs := map[string]string{}
		for _, r := range results {
			errs[r.GroupName] = r.Error
		}
		if errs["Ventes"] != errUnknownOU || errs["Disparaîtra"] != errGroupMissing || errs["Vide"] != errUnknownOU {
			t.Fatalf("errors = %v", errs)
		}
	}
	if got := dir.members("g1"); len(got) != 2 {
		t.Fatalf("members changed on error: %v", got)
	}
	r, _ = s.Get(ctx, "g1")
	if r.LastError != errUnknownOU || r.LastAdded != 0 {
		t.Fatalf("rule = %+v", r)
	}
	// An empty answer from the directory never empties a group.
	dir.mu.Lock()
	dir.ous = []directory.OU{{GUID: "OU-V", DN: ventes}}
	saved := dir.users
	dir.users = nil
	dir.mu.Unlock()
	if res, err := s.SyncGroup(ctx, "g1"); err != nil || res.Error != errNoAccounts {
		t.Fatalf("no accounts: %+v, %v", res, err)
	}
	dir.mu.Lock()
	dir.users = saved
	dir.fail = errors.New("ldap down")
	dir.mu.Unlock()
	if _, err := s.Reconcile(ctx); err == nil {
		t.Fatal("directory failure hidden")
	}
	dir.mu.Lock()
	dir.fail = nil
	dir.mu.Unlock()

	// The loop runs at start and after a change.
	dir.mu.Lock()
	dir.users = append(dir.users, user("u4", "d.roux", ventes, nil))
	applied := dir.applied
	dir.mu.Unlock()
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.Run(runCtx, time.Hour, t.Logf) }()
	waitFor(t, func() bool { return len(dir.members("g1")) == 3 })
	dir.mu.Lock()
	dir.users = append(dir.users, user("u5", "e.blanc", ventes, nil))
	dir.mu.Unlock()
	s.Changed()
	s.Changed()
	waitFor(t, func() bool { return len(dir.members("g1")) == 4 })
	cancel()
	<-done
	dir.mu.Lock()
	if dir.applied-applied != 4 { // g1 and g5 at start, both again after the change
		t.Errorf("applied %d times", dir.applied-applied)
	}
	dir.mu.Unlock()

	if err := s.ForgetGroup(ctx, "G5"); err != nil {
		t.Fatal(err)
	}
	if err := s.ForgetGroup(ctx, "g5"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "g1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "g1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	if got := dir.members("g1"); len(got) != 4 {
		t.Fatalf("delete changed the members: %v", got)
	}

	want := []string{
		"auto_group.create:success:", "auto_group.sync:success:",
		"auto_group.create:success:",
		"auto_group.create:success:", "auto_group.sync:success:",
		"auto_group.update:success:", "auto_group.sync:failure:group_missing",
		"auto_group.sync:failure:unknown_ou", "auto_group.sync:failure:unknown_ou",
		"auto_group.sync:failure:no_accounts",
		"auto_group.sync:success:", "auto_group.sync:success:", "auto_group.sync:success:", "auto_group.sync:success:",
		"auto_group.delete:success:group_deleted", "auto_group.delete:success:",
	}
	if got := auditActions(t, s); !slices.Equal(got, want) {
		t.Fatalf("audit =\n%v\nwant\n%v", got, want)
	}
}

func ptr2(b bool) *bool { return &b }

// A run whose context ends while the members change still records its
// state and audit entry: the change has been made.
func TestSyncRecordsAfterCancel(t *testing.T) {
	ventes := "OU=Ventes," + base
	dir := &fakeDir{
		users: []directory.User{user("u1", "a.dupont", ventes, nil)},
		groups: map[string]*directory.Group{
			"g1": {GUID: "g1", Name: "Ventes", DN: "CN=Ventes,OU=Groupes," + base},
		},
		ous: []directory.OU{{GUID: "OU-V", DN: ventes}},
	}
	s := New(testdb.New(t), dir)
	actor := audit.WithActor(context.Background(), audit.Actor{Name: "admin"})
	under := []Condition{{Attribute: AttrOU, Operator: OpUnder, Values: []string{"OU-V"}}}
	disabled := false
	gid := "g1"
	if _, _, err := s.Create(actor, Input{GroupID: &gid, Conditions: &under, Enabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(actor)
	defer cancel()
	dir.onApply = cancel
	res, err := s.SyncGroup(ctx, "g1")
	if err != nil || res.AddedCount != 1 {
		t.Fatalf("result = %+v, %v", res, err)
	}
	r, err := s.Get(context.Background(), "g1")
	if err != nil || r.LastRunAt == nil || r.LastAdded != 1 {
		t.Fatalf("rule = %+v, %v", r, err)
	}
	if got := auditActions(t, s); !slices.Contains(got, "auto_group.sync:success:") {
		t.Fatalf("audit = %v", got)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 100 {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out")
}
