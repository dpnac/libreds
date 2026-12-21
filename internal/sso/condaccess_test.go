package sso

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/testdb"
)

func TestAddressKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":                   "192.0.2.7",
		"::ffff:192.0.2.7":            "192.0.2.7",
		"2001:db8:1:2:aaaa::1":        "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb:cccc::9":   "2001:db8:1:2::/64",
		"2001:db8:1:3::1":             "2001:db8:1:3::/64",
		"not an address":              "not an address",
		"fe80::1%eth0":                "fe80::/64",
		"2001:db8:1:2:aaaa::1%ignore": "2001:db8:1:2::/64",
	} {
		if got := addressKey(in); got != want {
			t.Errorf("addressKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCleanRanges(t *testing.T) {
	fe := FieldErrors{}
	got := cleanRanges([]string{" 198.51.100.7 ", "198.51.100.0/24", "198.51.100.9/24", "2001:db8::/32", "::ffff:192.0.2.0/120"}, fe)
	want := []string{"198.51.100.7/32", "198.51.100.0/24", "2001:db8::/32", "192.0.2.0/24"}
	if len(fe) != 0 || !slices.Equal(got, want) {
		t.Fatalf("cleanRanges = %v %v", got, fe)
	}
	fe = FieldErrors{}
	cleanRanges([]string{"198.51.100.0/24", "nope", "198.51.100.0/33", "fe80::1%eth0/64"}, fe)
	if fe["cidrs.1"] != "invalid" || fe["cidrs.2"] != "invalid" || fe["cidrs.3"] != "invalid" || fe["cidrs.0"] != "" {
		t.Fatalf("field errors = %v", fe)
	}
	fe = FieldErrors{}
	cleanRanges(nil, fe)
	if fe["cidrs"] != "required" {
		t.Fatalf("empty = %v", fe)
	}
}

func ipCtx(ip string) context.Context {
	return audit.WithActor(context.Background(), audit.Actor{Name: "anonymous", IP: ip})
}

func TestConditionalAccessStore(t *testing.T) {
	pool := testdb.New(t)
	s := newService(t, pool, nil, newFakeDir())
	ctx := adminCtx()

	if _, err := s.CreateCANetwork(ctx, CANetworkInput{Name: ptr("Siège"), CIDRs: &[]string{"198.51.100.0/24", "bad"}}); !isField(err, "cidrs.1", "invalid") {
		t.Fatalf("bad range: %v", err)
	}
	n, err := s.CreateCANetwork(ctx, CANetworkInput{Name: ptr(" Siège "), Description: ptr("Bureaux"), CIDRs: &[]string{"198.51.100.4/24"}})
	if err != nil || n.Name != "Siège" || !slices.Equal(n.CIDRs, []string{"198.51.100.0/24"}) {
		t.Fatalf("create network = %+v, %v", n, err)
	}
	if _, err := s.CreateCANetwork(ctx, CANetworkInput{Name: ptr("SIÈGE"), CIDRs: &[]string{"203.0.113.0/24"}}); !isField(err, "name", "taken") {
		t.Fatalf("duplicate name: %v", err)
	}
	n, err = s.UpdateCANetwork(ctx, n.ID, CANetworkInput{CIDRs: &[]string{"198.51.100.0/24", "2001:db8:10::/48"}})
	if err != nil || len(n.CIDRs) != 2 || n.Description != "Bureaux" {
		t.Fatalf("update network = %+v, %v", n, err)
	}

	for _, tc := range []struct {
		in    CARuleInput
		field string
		code  string
	}{
		{CARuleInput{Condition: ptr(CAAlways), Action: ptr(CAMFA)}, "name", "required"},
		{CARuleInput{Name: ptr("x"), Action: ptr(CAMFA)}, "condition", "required"},
		{CARuleInput{Name: ptr("x"), Condition: ptr("sometimes"), Action: ptr(CAMFA)}, "condition", "invalid"},
		{CARuleInput{Name: ptr("x"), Condition: ptr(CAAlways)}, "action", "required"},
		{CARuleInput{Name: ptr("x"), Condition: ptr(CAAlways), Action: ptr("passkey")}, "action", "invalid"},
		{CARuleInput{Name: ptr("x"), Condition: ptr(CAAlways), Action: ptr(CAMFA), State: ptr("maybe")}, "state", "invalid"},
		{CARuleInput{Name: ptr("x"), Condition: ptr(CAOutsideNetworks), Action: ptr(CABlock)}, "networks", "required"},
		{CARuleInput{Name: ptr("x"), Condition: ptr(CAOutsideNetworks), Action: ptr(CABlock), Networks: &[]string{"00000000-0000-0000-0000-000000000001"}}, "networks", "unknown"},
		{CARuleInput{Name: ptr("x"), Condition: ptr(CAAlways), Action: ptr(CABlock), Apps: &[]string{"nope"}}, "apps", "unknown"},
		{CARuleInput{Name: ptr("x"), Condition: ptr(CAAlways), Action: ptr(CABlock), IncludeGroups: &[]string{"not-a-guid"}}, "include_groups", "invalid"},
		{CARuleInput{
			Name: ptr("x"), Condition: ptr(CAAlways), Action: ptr(CABlock),
			IncludeGroups: &[]string{"00000000-0000-0000-0000-00000000000a"}, ExcludeGroups: &[]string{"00000000-0000-0000-0000-00000000000A"},
		}, "exclude_groups", "overlap"},
	} {
		if _, err := s.CreateCARule(ctx, tc.in); !isField(err, tc.field, tc.code) {
			t.Errorf("%+v: %v, want %s=%s", tc.in, err, tc.field, tc.code)
		}
	}
	r, err := s.CreateCARule(ctx, CARuleInput{
		Name: ptr("Hors du siège"), Condition: ptr(CAOutsideNetworks), Networks: &[]string{n.ID}, Action: ptr(CAMFA), Apps: &[]string{AppAccount},
	})
	if err != nil || r.State != CAStateReport || !slices.Equal(r.Networks, []string{n.ID}) {
		t.Fatalf("create rule = %+v, %v", r, err)
	}
	if err := s.DeleteCANetwork(ctx, n.ID); !errors.Is(err, ErrNetworkInUse) {
		t.Fatalf("delete used network: %v", err)
	}
	// A condition without networks forgets them.
	r, err = s.UpdateCARule(ctx, r.ID, CARuleInput{Condition: ptr(CANewIP), State: ptr(CAStateOn)})
	if err != nil || len(r.Networks) != 0 || r.State != CAStateOn || r.Action != CAMFA {
		t.Fatalf("update rule = %+v, %v", r, err)
	}
	if err := s.DeleteCANetwork(ctx, n.ID); err != nil {
		t.Fatalf("delete network: %v", err)
	}
	if err := s.DeleteCARule(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCARule(ctx, r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
	var actions []string
	if err := pool.QueryRow(context.Background(), `SELECT array_agg(action ORDER BY id) FROM audit_events WHERE action LIKE 'ca_%'`).Scan(&actions); err != nil {
		t.Fatal(err)
	}
	want := []string{"ca_network.create", "ca_network.update", "ca_rule.create", "ca_rule.update", "ca_network.delete", "ca_rule.delete"}
	if !slices.Equal(actions, want) {
		t.Fatalf("audit = %v", actions)
	}
}

func isField(err error, field, code string) bool {
	var fe FieldErrors
	return errors.As(err, &fe) && fe[field] == code
}

// lastSignIn returns the details of the last sso.sign_in of an account.
func lastSignIn(t *testing.T, s *Service, userID string) (string, map[string]any) {
	t.Helper()
	var (
		outcome string
		raw     []byte
	)
	if err := s.pool.QueryRow(context.Background(), `SELECT outcome, coalesce(details, '{}') FROM audit_events
WHERE action = 'sso.sign_in' AND target_id = $1 ORDER BY id DESC LIMIT 1`, userID).Scan(&outcome, &raw); err != nil {
		t.Fatal(err)
	}
	d := map[string]any{}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return outcome, d
}

func caOutcomes(d map[string]any) []string {
	var out []string
	list, _ := d["ca"].([]any)
	for _, e := range list {
		m, _ := e.(map[string]any)
		o, _ := m["outcome"].(string)
		if r, _ := m["report"].(bool); r {
			o = "report:" + o
		}
		out = append(out, o)
	}
	return out
}

func TestConditionalAccessSignIn(t *testing.T) {
	pool := testdb.New(t)
	dir := newFakeDir()
	s := newService(t, pool, nil, dir)
	enable(t, s, false)
	admin := adminCtx()
	staff := directory.Group{GUID: "0b1c2d3e-0000-4000-8000-000000000001", Name: "Personnel"}
	urgent := directory.Group{GUID: "0b1c2d3e-0000-4000-8000-000000000002", Name: "Urgence"}
	u := dir.add("c.petit", "Mot-de-passe-3", staff)
	dir.add("d.leroy", "Mot-de-passe-4", staff, urgent)

	inside, outside := ipCtx("198.51.100.20"), ipCtx("203.0.113.9")
	n, err := s.CreateCANetwork(admin, CANetworkInput{Name: ptr("Siège"), CIDRs: &[]string{"198.51.100.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	block, err := s.CreateCARule(admin, CARuleInput{
		Name: ptr("Bloquer hors du siège"), Condition: ptr(CAOutsideNetworks), Networks: &[]string{n.ID}, Action: ptr(CABlock),
		IncludeGroups: &[]string{staff.GUID}, ExcludeGroups: &[]string{urgent.GUID}, Apps: &[]string{AppAccount},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Report mode: logged, not applied.
	if _, sess, err := s.SignIn(outside, "c.petit", "Mot-de-passe-3", "203.0.113.9", "test"); err != nil || sess.Stage != StageFull {
		t.Fatalf("report mode = %v, %v", sess.Stage, err)
	}
	if o, d := lastSignIn(t, s, u.GUID); o != "success" || !slices.Equal(caOutcomes(d), []string{"report:blocked"}) {
		t.Fatalf("report record = %s %v", o, d)
	}

	// In force: refused outside, allowed inside, the excluded group passes.
	if _, err := s.UpdateCARule(admin, block.ID, CARuleInput{State: ptr(CAStateOn)}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SignIn(outside, "c.petit", "Mot-de-passe-3", "203.0.113.9", "test"); !errors.Is(err, ErrCABlocked) {
		t.Fatalf("blocked: %v", err)
	}
	if o, d := lastSignIn(t, s, u.GUID); o != "failure" || d["reason"] != "conditional_access" || !slices.Equal(caOutcomes(d), []string{"blocked"}) {
		t.Fatalf("block record = %s %v", o, d)
	}
	if _, sess, err := s.SignIn(inside, "c.petit", "Mot-de-passe-3", "198.51.100.20", "test"); err != nil || sess.Stage != StageFull {
		t.Fatalf("inside = %v, %v", sess.Stage, err)
	}
	if o, d := lastSignIn(t, s, u.GUID); o != "success" || d["ca"] != nil {
		t.Fatalf("inside record = %s %v", o, d)
	}
	if _, sess, err := s.SignIn(outside, "d.leroy", "Mot-de-passe-4", "203.0.113.9", "test"); err != nil || sess.Stage != StageFull {
		t.Fatalf("excluded = %v, %v", sess.Stage, err)
	}
	// A rule for an application only does not concern the session.
	if _, err := pool.Exec(context.Background(), `UPDATE ca_rules SET apps = '{some-app}'`); err != nil {
		t.Fatal(err)
	}
	if _, sess, err := s.SignIn(outside, "c.petit", "Mot-de-passe-3", "203.0.113.9", "test"); err != nil || sess.Stage != StageFull {
		t.Fatalf("other target = %v, %v", sess.Stage, err)
	}
	if err := s.DeleteCARule(admin, block.ID); err != nil {
		t.Fatal(err)
	}

	// A new address asks for a second factor: set up (no app yet), then
	// the code. Known addresses: the successful sign-ins before.
	newIP, err := s.CreateCARule(admin, CARuleInput{Name: ptr("Nouvelle adresse"), Condition: ptr(CANewIP), Action: ptr(CAMFA), State: ptr(CAStateOn)})
	if err != nil {
		t.Fatal(err)
	}
	if _, sess, err := s.SignIn(inside, "c.petit", "Mot-de-passe-3", "198.51.100.20", "test"); err != nil || sess.Stage != StageFull {
		t.Fatalf("known address = %v, %v", sess.Stage, err)
	}
	fresh := ipCtx("2001:db8:5:6::10")
	_, sess, err := s.SignIn(fresh, "c.petit", "Mot-de-passe-3", "2001:db8:5:6::10", "test")
	if err != nil || sess.Stage != StageEnroll {
		t.Fatalf("new address = %v, %v", sess.Stage, err)
	}
	// Another address of the same /64, after a successful sign-in from it,
	// is known.
	if _, err := s.UpdateCARule(admin, newIP.ID, CARuleInput{State: ptr(CAStateOff)}); err != nil {
		t.Fatal(err)
	}
	if _, sess, err := s.SignIn(fresh, "c.petit", "Mot-de-passe-3", "2001:db8:5:6::10", "test"); err != nil || sess.Stage != StageFull {
		t.Fatalf("rule off = %v, %v", sess.Stage, err)
	}
	if _, err := s.UpdateCARule(admin, newIP.ID, CARuleInput{State: ptr(CAStateOn)}); err != nil {
		t.Fatal(err)
	}
	if _, sess, err := s.SignIn(ipCtx("2001:db8:5:6::99"), "c.petit", "Mot-de-passe-3", "2001:db8:5:6::99", "test"); err != nil || sess.Stage != StageFull {
		t.Fatalf("same /64 = %v, %v", sess.Stage, err)
	}

	// A smart card is asked for: refused with the password, before any
	// session; recorded.
	if err := s.DeleteCARule(admin, newIP.ID); err != nil {
		t.Fatal(err)
	}
	card, err := s.CreateCARule(admin, CARuleInput{Name: ptr("Carte hors domaine"), Condition: ptr(CANotDomainDevice), Action: ptr(CASmartCard), State: ptr(CAStateOn)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SignIn(inside, "c.petit", "Mot-de-passe-3", "198.51.100.20", "test"); !errors.Is(err, ErrCertificateRequired) {
		t.Fatalf("card required: %v", err)
	}
	if o, d := lastSignIn(t, s, u.GUID); o != "failure" || d["reason"] != "ca_certificate_required" {
		t.Fatalf("card record = %s %v", o, d)
	}
	// The conditions, for other methods.
	req := caRequest{user: u, app: AppAccount, ip: "198.51.100.20", since: s.now()}
	for methods, want := range map[string]string{
		MethodCertificate:                        CASatisfied,
		MethodKerberos:                           "",
		MethodPassword + "," + MethodOTP:         CARequired,
		MethodSoftwareKey:                        CARequired,
		MethodKerberos + "," + MethodOTP:         "",
		MethodPassword + "," + MethodCertificate: CASatisfied,
	} {
		req.methods = strings.Split(methods, ",")
		d, err := s.evaluateCA(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if len(d.results) == 1 {
			got = d.results[0].Outcome
		}
		if got != want || d.needCard != (want == CARequired) {
			t.Errorf("%s: %q (card %v), want %q", methods, got, d.needCard, want)
		}
	}
	// The MFA action is satisfied by any second factor.
	if _, err := s.UpdateCARule(admin, card.ID, CARuleInput{Action: ptr(CAMFA), Condition: ptr(CAAlways)}); err != nil {
		t.Fatal(err)
	}
	for methods, want := range map[string]bool{MethodPassword: true, MethodKerberos: true, MethodSoftwareKey: true, "pwd,otp": false, "pwd,recovery": false, MethodCertificate: false} {
		req.methods = strings.Split(methods, ",")
		d, err := s.evaluateCA(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if d.needMFA != want {
			t.Errorf("mfa %s: %v", methods, d.needMFA)
		}
	}
	// Another target: not concerned.
	req.app = "other"
	if _, err := s.UpdateCARule(admin, card.ID, CARuleInput{Apps: &[]string{AppAccount}}); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.evaluateCA(context.Background(), req); len(d.results) != 0 {
		t.Fatalf("other target = %+v", d)
	}
}
