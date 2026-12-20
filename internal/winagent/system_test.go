package winagent

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/selftls"
)

var testPolicy = agentproto.Policy{
	Revision: "r1",
	Domain: agentproto.Domain{Name: "example.test", Realm: "EXAMPLE.TEST", NetBIOS: "EXAMPLE",
		Controllers: []agentproto.Controller{{Hostname: "dc1.example.test", Address: "192.0.2.10"}, {Hostname: "dc2.example.test", Address: "198.51.100.20"}}},
	LoginGroups: []string{"domain admins", "équipe web"},
	Sudo:        []agentproto.SudoGrant{{Group: "domain admins"}, {Group: "équipe web", NoPassword: true}},
}

var testSIDs = map[string]string{
	`EXAMPLE\domain admins`: "S-1-5-21-1-2-3-512",
	`EXAMPLE\équipe web`:    "S-1-5-21-1-2-3-1105",
	`EXAMPLE\ops`:           "S-1-5-21-1-2-3-1106",
	`EXAMPLE\c.martin`:      "S-1-5-21-1-2-3-1201",
	`EXAMPLE\l.bernard`:     "S-1-5-21-1-2-3-1202",
}

// fakeHost is a Windows computer: local groups, a boot time, the join.
type fakeHost struct {
	name    string
	boot    time.Time
	joined  []string
	joinErr map[string]error
	groups  map[string][]string
	lookErr error
	roots   map[string]bool   // SHA-256 of LocalMachine\Root certificates
	ntauth  map[string]bool   // SHA-256 of the enterprise NTAuth certificates
	reg     map[string]string // HKLM key\\name → string value
	adminPW string            // password of the built-in Administrator
}

func (h *fakeHost) SetBuiltinAdminPassword(pw string) (string, error) {
	h.adminPW = pw
	return "Administrateur", nil
}

func (h *fakeHost) ComputerName() (string, error) { return h.name, nil }
func (h *fakeHost) OSInfo() OSInfo {
	return OSInfo{Product: "Windows 11 Pro", Release: "24H2", Version: "10.0.26100", Build: "26100.2605"}
}
func (h *fakeHost) BootTime() time.Time { return h.boot }
func (h *fakeHost) Join(domain, password string) error {
	if err := h.joinErr[domain]; err != nil {
		return err
	}
	h.joined = append(h.joined, domain+" "+password)
	return nil
}
func (h *fakeHost) LookupSID(account string) (string, error) {
	if h.lookErr != nil {
		return "", h.lookErr
	}
	if s, ok := testSIDs[account]; ok {
		return s, nil
	}
	return "", errors.New("not found")
}
func (h *fakeHost) AddMember(group, member string) (bool, error) {
	if slices.Contains(h.groups[group], member) {
		return false, nil
	}
	h.groups[group] = append(h.groups[group], member)
	return true, nil
}
func (h *fakeHost) RemoveMember(group, member string) error {
	h.groups[group] = slices.DeleteFunc(h.groups[group], func(m string) bool { return m == member })
	return nil
}

func (h *fakeHost) store(s CertStore) map[string]bool {
	if s == StoreNTAuth {
		if h.ntauth == nil {
			h.ntauth = map[string]bool{}
		}
		return h.ntauth
	}
	return h.roots
}

func (h *fakeHost) AddCertificate(s CertStore, der []byte) (bool, error) {
	sum := sha256.Sum256(der)
	k := hex.EncodeToString(sum[:])
	if h.store(s)[k] {
		return false, nil
	}
	h.store(s)[k] = true
	return true, nil
}
func (h *fakeHost) RemoveCertificate(s CertStore, sum string) error {
	delete(h.store(s), sum)
	return nil
}

func (h *fakeHost) PolicyString(key, name string) (string, bool, error) {
	v, ok := h.reg[key+`\`+name]
	return v, ok, nil
}

func (h *fakeHost) SetPolicyString(key, name, value string) error {
	if h.reg == nil {
		h.reg = map[string]string{}
	}
	h.reg[key+`\`+name] = value
	return nil
}

func (h *fakeHost) DeletePolicyValue(key, name string) error {
	delete(h.reg, key+`\`+name)
	return nil
}

// fakeRun records commands and plays secedit with rights.
type fakeRun struct {
	calls  []string
	rights map[string][]string
	fail   string
}

func (f *fakeRun) run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	if name == "powershell.exe" {
		b, _ := base64.StdEncoding.DecodeString(args[len(args)-1])
		line = "powershell " + DecodeINF(append([]byte{0xff, 0xfe}, b...))
	}
	f.calls = append(f.calls, line)
	if f.fail != "" && strings.HasPrefix(line, f.fail) {
		return []byte("boom"), errors.New(name + " failed")
	}
	if name == "secedit" {
		cfg := args[slices.Index(args, "/cfg")+1]
		switch args[0] {
		case "/export":
			inf := RightsINF(f.rights)
			// Exports carry other rights too.
			inf += "SeNetworkLogonRight = *S-1-1-0,*S-1-5-32-545\r\n"
			return nil, os.WriteFile(cfg, EncodeINF(inf), 0o600)
		case "/configure":
			data, err := os.ReadFile(cfg)
			if err != nil {
				return nil, err
			}
			f.rights[logonRight] = ParseRight(DecodeINF(data), logonRight)
		}
	}
	if strings.HasPrefix(line, "powershell $ErrorActionPreference") && strings.Contains(line, "NrptRule") {
		return []byte("changed\r\n"), nil
	}
	return nil, nil
}

func (f *fakeRun) has(prefix string) bool {
	return slices.ContainsFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

func newTest(t *testing.T) (*Windows, *fakeHost, *fakeRun) {
	t.Helper()
	h := &fakeHost{name: "PC-COMPTA1", boot: time.Now().Add(-time.Hour), roots: map[string]bool{}, groups: map[string][]string{
		SIDAdministrators: {"S-1-5-21-9-9-9-500", "S-1-5-21-1-2-3-512"}, // local admin, and Domain Admins added by the join
	}}
	r := &fakeRun{rights: map[string][]string{logonRight: {SIDAdministrators, SIDBackupOperators, "S-1-5-32-545", "S-1-5-32-546"}}}
	return &Windows{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Run: r.run, Host: h, TempDir: t.TempDir()}, h, r
}

func TestFacts(t *testing.T) {
	w, _, _ := newTest(t)
	f := w.Facts(&agent.State{Policy: testPolicy})
	if f.Platform != "windows" || f.Hostname != "pc-compta1" || f.FQDN != "pc-compta1.example.test" || f.OS != "Windows 11 Pro 24H2" ||
		f.OSVersion != "10.0.26100" || f.Kernel != "26100.2605" || f.OSID != "windows" {
		t.Fatalf("facts = %+v", f)
	}
}

func TestJoin(t *testing.T) {
	ctx := context.Background()
	w, h, r := newTest(t)
	st := &agent.State{Computer: "PC-COMPTA1", OneTimePassword: "otp-123", Policy: testPolicy}
	h.joinErr = map[string]error{`example.test\dc1.example.test`: errors.New("contrôleur injoignable")}
	if err := w.Join(ctx, st, agent.JoinOptions{}); err != nil {
		t.Fatal(err)
	}
	if len(h.joined) != 1 || h.joined[0] != `example.test\dc2.example.test otp-123` {
		t.Fatalf("joined = %v", h.joined)
	}
	if !st.ManageDNS || !st.ManageNTP {
		t.Fatalf("state = %+v", st)
	}
	for _, want := range []string{
		"powershell $ErrorActionPreference = 'Stop'\n$ns = @('.example.test', 'example.test')\n$srv = @('192.0.2.10', '198.51.100.20')",
		"powershell Set-Service w32time -StartupType Automatic",
		"w32tm /config /manualpeerlist:192.0.2.10,0x8 198.51.100.20,0x8 /syncfromflags:manual /update",
		"w32tm /resync /force",
	} {
		if !r.has(want) {
			t.Errorf("missing %q in %q", want, r.calls)
		}
	}
	// The one-time password never goes on a command line.
	for _, c := range r.calls {
		if strings.Contains(c, "otp-123") {
			t.Fatalf("password in %q", c)
		}
	}

	// --no-dns --no-ntp; a renamed computer is refused.
	w, h, r = newTest(t)
	st = &agent.State{Computer: "PC-COMPTA1", OneTimePassword: "otp", Policy: testPolicy}
	if err := w.Join(ctx, st, agent.JoinOptions{NoDNS: true, NoNTP: true}); err != nil || len(r.calls) != 0 || st.ManageDNS || st.ManageNTP {
		t.Fatalf("err %v, calls %v, state %+v", err, r.calls, st)
	}
	h.name = "AUTRE"
	if err := w.Join(ctx, st, agent.JoinOptions{}); err == nil || !strings.Contains(err.Error(), "renommez") {
		t.Fatalf("err = %v", err)
	}
	h.name = "PC-COMPTA1"
	h.joinErr = map[string]error{`example.test\dc1.example.test`: errors.New("refus 1"), `example.test\dc2.example.test`: errors.New("refus 2")}
	if err := w.Join(ctx, st, agent.JoinOptions{NoDNS: true, NoNTP: true}); err == nil || !strings.Contains(err.Error(), "refus 2") {
		t.Fatalf("err = %v", err)
	}
}

func TestApply(t *testing.T) {
	ctx := context.Background()
	w, h, r := newTest(t)
	st := &agent.State{Joined: true, JoinedAt: time.Now(), ManageDNS: true, ManageNTP: true, Policy: testPolicy}

	// Right after the join: the clock follows the domain, nothing else.
	h.boot = time.Now().Add(-time.Hour)
	if err := w.Apply(ctx, st, testPolicy, true); err != nil || len(r.calls) != 1 || r.calls[0] != "w32tm /config /syncfromflags:domhier /update" {
		t.Fatalf("first: %v %v", err, r.calls)
	}
	// Not restarted yet.
	if err := w.Apply(ctx, st, testPolicy, false); !errors.Is(err, ErrRestartRequired) {
		t.Fatalf("err = %v", err)
	}

	// Restarted: everything applies.
	h.boot = time.Now().Add(time.Minute)
	if err := w.Apply(ctx, st, testPolicy, false); err != nil {
		t.Fatal(err)
	}
	if !st.PasswordRotated || !r.has("powershell Reset-ComputerMachinePassword") {
		t.Fatalf("password not rotated: %v", r.calls)
	}
	if !r.has("powershell $ErrorActionPreference") {
		t.Fatal("NRPT not kept")
	}
	// Domain Admins was there already (the join adds it): not the agent's.
	if got := h.groups[SIDAdministrators]; !slices.Equal(got, []string{"S-1-5-21-9-9-9-500", "S-1-5-21-1-2-3-512", "S-1-5-21-1-2-3-1105"}) {
		t.Fatalf("administrators = %v", got)
	}
	if got := st.Managed[SIDAdministrators]; !slices.Equal(got, []string{"S-1-5-21-1-2-3-1105"}) {
		t.Fatalf("managed = %v", st.Managed)
	}
	if got := h.groups[SIDRemoteDesktopUsers]; len(got) != 2 {
		t.Fatalf("remote desktop users = %v", got)
	}
	want := []string{"S-1-5-113", "S-1-5-21-1-2-3-1105", "S-1-5-21-1-2-3-512", SIDBackupOperators, SIDAdministrators}
	slices.Sort(want)
	if !slices.Equal(r.rights[logonRight], want) {
		t.Fatalf("logon right = %v, want %v", r.rights[logonRight], want)
	}
	// Unchanged: no new secedit configure, no password reset.
	n := len(r.calls)
	if err := w.Apply(ctx, st, testPolicy, false); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.calls[n:] {
		if strings.Contains(c, "/configure") || strings.Contains(c, "Reset-ComputerMachinePassword") {
			t.Fatalf("redone: %q", c)
		}
	}

	// A group leaves the rules: only what the agent added goes.
	p := testPolicy
	p.Sudo = []agentproto.SudoGrant{{Group: "ops"}}
	p.LoginGroups = []string{"ops"}
	if err := w.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	if got := h.groups[SIDAdministrators]; !slices.Equal(got, []string{"S-1-5-21-9-9-9-500", "S-1-5-21-1-2-3-512", "S-1-5-21-1-2-3-1106"}) {
		t.Fatalf("administrators = %v", got)
	}
	if got := h.groups[SIDRemoteDesktopUsers]; !slices.Equal(got, []string{"S-1-5-21-1-2-3-1106"}) {
		t.Fatalf("remote desktop users = %v", got)
	}
	if slices.Contains(r.rights[logonRight], "S-1-5-21-1-2-3-1105") || !slices.Contains(r.rights[logonRight], "S-1-5-21-1-2-3-1106") {
		t.Fatalf("logon right = %v", r.rights[logonRight])
	}

	// A controller out of reach: nothing is taken away.
	h.lookErr = errors.New("RPC server unavailable")
	before := slices.Clone(h.groups[SIDAdministrators])
	if err := w.Apply(ctx, st, testPolicy, false); err == nil || !strings.Contains(err.Error(), "introuvable") {
		t.Fatalf("err = %v", err)
	}
	if !slices.Equal(h.groups[SIDAdministrators], before) {
		t.Fatal("groups changed")
	}

	// No rule at all: administrators and local accounts only.
	h.lookErr = nil
	p.Sudo, p.LoginGroups = nil, nil
	if err := w.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	if len(st.Managed) != 0 || !slices.Equal(r.rights[logonRight], LogonSIDs(nil)) {
		t.Fatalf("managed %v, right %v", st.Managed, r.rights[logonRight])
	}
	if _, err := os.Stat(w.TempDir + "/rights.inf"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("secedit file left behind")
	}
}

func TestNRPTScript(t *testing.T) {
	for _, d := range []agentproto.Domain{
		{Name: "example.test'; Remove-Item C:\\", Controllers: testPolicy.Domain.Controllers},
		{Name: "Example.test", Controllers: testPolicy.Domain.Controllers},
		{Name: "example.test", Controllers: []agentproto.Controller{{Address: "192.0.2.1'"}}},
		{Name: "example.test"},
	} {
		if _, err := NRPTScript(d); err == nil {
			t.Errorf("accepted %+v", d)
		}
	}
}

func TestINF(t *testing.T) {
	inf := RightsINF(map[string][]string{logonRight: {SIDAdministrators, SIDLocalAccount}})
	if !strings.Contains(inf, "[Privilege Rights]\r\nSeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-113\r\n") || !strings.HasPrefix(inf, "[Unicode]\r\nUnicode=yes") {
		t.Fatalf("inf:\n%s", inf)
	}
	enc := EncodeINF(inf)
	if enc[0] != 0xff || enc[1] != 0xfe || DecodeINF(enc) != inf {
		t.Fatal("UTF-16 round trip")
	}
	got := ParseRight(DecodeINF(enc), "seinteractivelogonright")
	if !slices.Equal(got, []string{SIDLocalAccount, SIDAdministrators}) {
		t.Fatalf("parsed %v", got)
	}
	if got := ParseRight("SeInteractiveLogonRight = Invité,*S-1-5-32-544\n", logonRight); !slices.Equal(got, []string{"Invité", "S-1-5-32-544"}) {
		t.Fatalf("parsed %v", got)
	}
	if got := ParseRight("[Privilege Rights]\n", logonRight); got == nil || len(got) != 0 {
		t.Fatalf("parsed %v", got)
	}
	if EncodePowerShell("é") != base64.StdEncoding.EncodeToString([]byte{0xe9, 0}) {
		t.Fatal("encoded command")
	}
}

func testCA(t *testing.T) (string, string) {
	t.Helper()
	f, err := selftls.Ensure(t.TempDir(), []string{"libreds.example.test"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.CACert)
	if err != nil {
		t.Fatal(err)
	}
	cas, err := agent.ParseTrustedCAs([]string{string(b)})
	if err != nil {
		t.Fatal(err)
	}
	return string(b), cas[0].SHA256
}

func TestApplyTrust(t *testing.T) {
	ctx := context.Background()
	w, h, _ := newTest(t)
	ca, sum := testCA(t)
	other, otherSum := testCA(t)
	h.roots[otherSum] = true // installed by the administrator
	st := &agent.State{Joined: true, JoinedAt: time.Now().Add(-2 * time.Hour), PasswordRotated: true}
	p := testPolicy
	p.TrustedCAs = []string{ca, other}
	if err := w.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	if !h.roots[sum] || !slices.Equal(st.Managed[managedCAs], []string{sum}) {
		t.Fatalf("roots %v, managed %v", h.roots, st.Managed)
	}
	// Out of the policy: only the agent's goes.
	p.TrustedCAs = nil
	if err := w.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	if h.roots[sum] || !h.roots[otherSum] || st.Managed[managedCAs] != nil {
		t.Fatalf("roots %v, managed %v", h.roots, st.Managed)
	}
	// A bad certificate: refused, nothing removed.
	p.TrustedCAs = []string{ca}
	if err := w.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	p.TrustedCAs = []string{"x"}
	if err := w.Apply(ctx, st, p, false); err == nil || !h.roots[sum] {
		t.Fatalf("err %v, roots %v", err, h.roots)
	}
}

func TestApplySmartCard(t *testing.T) {
	ctx := context.Background()
	w, h, _ := newTest(t)
	ca, sum := testCA(t)
	console, consoleSum := testCA(t)
	st := &agent.State{Joined: true, JoinedAt: time.Now().Add(-2 * time.Hour), PasswordRotated: true}
	p := testPolicy
	p.TrustedCAs = []string{console}
	p.SmartCard = &agentproto.SmartCardPolicy{CA: ca}
	if err := w.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	if !h.roots[sum] || !h.ntauth[sum] || h.ntauth[consoleSum] || !h.roots[consoleSum] {
		t.Fatalf("roots %v, ntauth %v", h.roots, h.ntauth)
	}
	if !slices.Equal(st.Managed[managedSmartCardRoot], []string{sum}) || !slices.Equal(st.Managed[managedSmartCardNTAuth], []string{sum}) {
		t.Fatalf("managed %v", st.Managed)
	}
	// Smart cards off: the authority leaves both stores, the console's
	// stays.
	p.SmartCard = nil
	if err := w.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	if h.roots[sum] || h.ntauth[sum] || !h.roots[consoleSum] || st.Managed[managedSmartCardRoot] != nil || st.Managed[managedSmartCardNTAuth] != nil {
		t.Fatalf("roots %v, ntauth %v, managed %v", h.roots, h.ntauth, st.Managed)
	}
}

func TestApplyBrowsers(t *testing.T) {
	ctx := context.Background()
	w, h, _ := newTest(t)
	const edge = `SOFTWARE\Policies\Microsoft\Edge\AuthServerAllowlist`
	const chrome = `SOFTWARE\Policies\Google\Chrome\AuthServerAllowlist`
	h.reg = map[string]string{chrome: "intranet.example.test"} // set by a GPO
	st := &agent.State{Joined: true, JoinedAt: time.Now().Add(-2 * time.Hour), PasswordRotated: true}
	p := testPolicy
	p.IntegratedAuthHosts = []string{"sso.example.test"}
	if err := w.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	if h.reg[edge] != "sso.example.test" || h.reg[chrome] != "intranet.example.test,sso.example.test" ||
		!slices.Equal(st.Managed["allowlist:Edge"], []string{"sso.example.test"}) {
		t.Fatalf("registry %v, managed %v", h.reg, st.Managed)
	}
	// Off: only the agent's names go.
	p.IntegratedAuthHosts = nil
	if err := w.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.reg[edge]; ok || h.reg[chrome] != "intranet.example.test" || st.Managed["allowlist:Chrome"] != nil {
		t.Fatalf("registry %v, managed %v", h.reg, st.Managed)
	}
}

var _ agent.AdminPasswordSetter = (*Windows)(nil)

func TestSetAdminPassword(t *testing.T) {
	w, h, _ := newTest(t)
	name, err := w.SetAdminPassword(context.Background(), "Fictif-Mdp-0001")
	if err != nil || name != "Administrateur" || h.adminPW != "Fictif-Mdp-0001" {
		t.Fatalf("SetAdminPassword = %q, %v (host %q)", name, err, h.adminPW)
	}
}

func TestElevations(t *testing.T) {
	ctx := context.Background()
	w, h, _ := newTest(t)
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	w.Now = func() time.Time { return now }
	st := &agent.State{Joined: true, JoinedAt: now.Add(-2 * time.Hour), PasswordRotated: true}
	h.boot = now.Add(-time.Hour)
	p := testPolicy
	p.Elevations = []agentproto.Elevation{
		{User: "c.martin", Until: "2026-12-20T10:00:00Z"},
		{User: "c.martin", Until: "2026-12-20T11:00:00Z"},
		{User: "l.bernard", Until: "2026-12-20T09:30:00Z"},
		{User: "ancien", Until: "2026-12-20T08:00:00Z"}, // ended: not even looked up
		{User: "bad user", Until: "2026-12-20T11:00:00Z"},
	}
	if err := w.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	admins := h.groups[SIDAdministrators]
	if !slices.Contains(admins, "S-1-5-21-1-2-3-1201") || !slices.Contains(admins, "S-1-5-21-1-2-3-1202") {
		t.Fatalf("administrators = %v", admins)
	}
	if got := st.Managed[elevationsKey]; !slices.Equal(got, []string{"S-1-5-21-1-2-3-1201 2026-12-20T11:00:00Z", "S-1-5-21-1-2-3-1202 2026-12-20T09:30:00Z"}) {
		t.Fatalf("record = %v", got)
	}
	// The console is out of reach: the ended elevation goes on time.
	if changed, err := w.ExpireElevations(ctx, st, now.Add(10*time.Minute)); err != nil || changed {
		t.Fatalf("early expire: %v %v", changed, err)
	}
	h.lookErr = errors.New("controller unreachable")
	if changed, err := w.ExpireElevations(ctx, st, now.Add(45*time.Minute)); err != nil || !changed {
		t.Fatalf("expire: %v %v", changed, err)
	}
	if admins := h.groups[SIDAdministrators]; slices.Contains(admins, "S-1-5-21-1-2-3-1202") || !slices.Contains(admins, "S-1-5-21-1-2-3-1201") {
		t.Fatalf("after expire = %v", admins)
	}
	if slices.Contains(st.Managed[SIDAdministrators], "S-1-5-21-1-2-3-1202") || len(st.Managed[elevationsKey]) != 1 {
		t.Fatalf("managed after expire = %v", st.Managed)
	}
	// Nothing reachable: Apply changes nothing (not even the elevations).
	now = now.Add(3 * time.Hour)
	if err := w.Apply(ctx, st, p, false); err == nil {
		t.Fatal("applied without the controllers")
	}
	if changed, err := w.ExpireElevations(ctx, st, now); err != nil || !changed {
		t.Fatalf("last expire: %v %v", changed, err)
	}
	if slices.Contains(h.groups[SIDAdministrators], "S-1-5-21-1-2-3-1201") || st.Managed[elevationsKey] != nil {
		t.Fatalf("after last expire = %v %v", h.groups[SIDAdministrators], st.Managed)
	}
	// Back online with a stale policy: the ended elevations stay out.
	h.lookErr = nil
	if err := w.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(h.groups[SIDAdministrators], "S-1-5-21-1-2-3-1201") || st.Managed[elevationsKey] != nil {
		t.Fatalf("stale policy = %v %v", h.groups[SIDAdministrators], st.Managed)
	}
	// The sudo groups stay managed throughout.
	if !slices.Contains(st.Managed[SIDAdministrators], "S-1-5-21-1-2-3-1105") {
		t.Fatalf("sudo group lost: %v", st.Managed)
	}
}
