package linuxagent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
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
	ShortNames:  true,
	LoginGroups: []string{"domain admins", "équipe web"},
	Sudo:        []agentproto.SudoGrant{{Group: "domain admins"}, {Group: "equipe web", NoPassword: true}},
}

// fakeRunner records commands; fail makes a command fail.
type fakeRunner struct {
	calls [][]string
	fail  func(name string, args []string) bool
	// real lets some commands run for real.
	real []string
}

func (f *fakeRunner) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if f.fail != nil && f.fail(name, args) {
		return nil, errors.New(name + " failed")
	}
	if slices.Contains(f.real, name) {
		return ExecRunner(ctx, name, args...)
	}
	return nil, nil
}

func (f *fakeRunner) ran(cmd string) bool {
	return slices.ContainsFunc(f.calls, func(c []string) bool { return strings.Join(c, " ") == cmd })
}

func newTestAgent(t *testing.T, r *fakeRunner) *Linux {
	t.Helper()
	return &Linux{
		Root: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Run: r.run,
		Hostname: func() (string, error) { return "srv-web1.local", nil },
	}
}

func TestSSSDConf(t *testing.T) {
	c := SSSDConf(testPolicy, "srv-web1")
	for _, want := range []string{
		"[domain/example.test]", "ad_hostname = srv-web1.example.test", "ad_server = dc1.example.test, dc2.example.test",
		"use_fully_qualified_names = false", "fallback_homedir = /home/%u",
		"access_provider = simple", "simple_allow_groups = domain admins, équipe web", "ad_gpo_access_control = disabled",
		"sudo_provider = none",
	} {
		if !strings.Contains(c, want+"\n") {
			t.Errorf("sssd.conf lacks %q:\n%s", want, c)
		}
	}
	p := testPolicy
	p.ShortNames, p.LoginGroups = false, []string{}
	c = SSSDConf(p, "srv-web1")
	if !strings.Contains(c, "use_fully_qualified_names = true\nfallback_homedir = /home/%d/%u\n") || !strings.Contains(c, "access_provider = deny\n") ||
		strings.Contains(c, "simple_allow_groups") {
		t.Errorf("sssd.conf:\n%s", c)
	}
}

func TestSudoers(t *testing.T) {
	want := header + "%domain\\ admins ALL=(ALL:ALL) ALL\n%equipe\\ web ALL=(ALL:ALL) NOPASSWD: ALL\n"
	if got := Sudoers(testPolicy, time.Now(), true); got != want {
		t.Errorf("sudoers:\n%s\nwant:\n%s", got, want)
	}
	p := testPolicy
	p.ShortNames = false
	if got := Sudoers(p, time.Now(), true); !strings.Contains(got, "%domain\\ admins@example.test ALL=(ALL:ALL) ALL\n") {
		t.Errorf("sudoers:\n%s", got)
	}
	p.Sudo = nil
	if Sudoers(p, time.Now(), true) != "" {
		t.Error("sudoers without grants")
	}
	// Temporary elevations: per account, until their end.
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	p.Elevations = []agentproto.Elevation{
		{User: "c.martin", Until: "2026-12-20T10:30:00Z"},
		{User: "a.durand", NoPassword: true, Until: "2026-12-20T09:00:00Z"}, // ended
		{User: "l.bernard", NoPassword: true, Until: "2026-12-20T12:00:00+01:00"},
		{User: "bad user", Until: "2026-12-20T10:30:00Z"},
		{User: "x", Until: "demain"},
	}
	elev := Sudoers(p, now, true)
	if !strings.Contains(elev, "c.martin@example.test ALL=(ALL:ALL) NOTAFTER=20261220103000Z ALL\n") ||
		!strings.Contains(elev, "l.bernard@example.test ALL=(ALL:ALL) NOTAFTER=20261220110000Z NOPASSWD: ALL\n") ||
		strings.Contains(elev, "a.durand") || strings.Contains(elev, "bad") || strings.Contains(elev, "x@") {
		t.Errorf("elevations:\n%s", elev)
	}
	if Sudoers(p, now.Add(3*time.Hour), true) != "" {
		t.Error("ended elevations still written")
	}
	short := p
	short.ShortNames = true
	if !strings.Contains(Sudoers(short, now, true), "\nc.martin ALL=(ALL:ALL) NOTAFTER=") {
		t.Errorf("short names:\n%s", Sudoers(short, now, true))
	}
	// Without NOTAFTER (sudo-rs): the end time in a comment line.
	plain := Sudoers(p, now, false)
	if strings.Contains(plain, "NOTAFTER") || !strings.Contains(plain, "# until 2026-12-20T10:30:00Z, removed by libreds-agent\nc.martin@example.test ALL=(ALL:ALL) ALL\n") {
		t.Errorf("plain elevations:\n%s", plain)
	}
	// The real visudo accepts the files; sudo-rs refuses NOTAFTER.
	if _, err := exec.LookPath("visudo"); err == nil {
		check := func(conf string) ([]byte, error) {
			f := filepath.Join(t.TempDir(), "s")
			if err := os.WriteFile(f, []byte(conf), 0o440); err != nil {
				t.Fatal(err)
			}
			return exec.Command("visudo", "-cf", f).CombinedOutput()
		}
		groups := Sudoers(testPolicy, time.Now(), true) + Sudoers(func() agentproto.Policy { q := testPolicy; q.ShortNames = false; return q }(), time.Now(), true)
		if out, err := check(groups + plain + Sudoers(short, now, false)); err != nil {
			t.Errorf("visudo: %v %s", err, out)
		}
		if out, err := check(groups + elev + Sudoers(short, now, true)); err != nil {
			if strings.Contains(string(out), "NOTAFTER is not supported") {
				t.Logf("sudo-rs: %s", out)
			} else {
				t.Errorf("visudo: %v %s", err, out)
			}
		}
	}
}

// TestApplySudoRS: visudo refuses NOTAFTER, the agent writes elevations
// without it and removes them at their end.
func TestApplySudoRS(t *testing.T) {
	r := &fakeRunner{fail: func(name string, args []string) bool {
		if name != "visudo" {
			return false
		}
		b, _ := os.ReadFile(args[len(args)-1])
		return strings.Contains(string(b), "NOTAFTER")
	}}
	a := newTestAgent(t, r)
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	a.Now = func() time.Time { return now }
	p := testPolicy
	p.Elevations = []agentproto.Elevation{{User: "c.martin", Until: "2026-12-20T10:30:00Z"}}
	ctx := context.Background()
	if err := a.applySudo(ctx, p); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(a.path(sudoersFile))
	if !a.plainSudo || strings.Contains(string(b), "NOTAFTER") || !strings.Contains(string(b), "\nc.martin ALL=(ALL:ALL) ALL\n") {
		t.Fatalf("plain=%v sudoers:\n%s", a.plainSudo, b)
	}
	// Unchanged: visudo is not run again.
	r.calls = nil
	if err := a.applySudo(ctx, p); err != nil || len(r.calls) != 0 {
		t.Errorf("err=%v calls=%v", err, r.calls)
	}
	// Ended, console unreachable: the agent removes the line.
	now = now.Add(2 * time.Hour)
	st := &agent.State{Policy: p}
	if _, err := a.ExpireElevations(ctx, st, now); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(a.path(sudoersFile)); strings.Contains(string(b), "c.martin") {
		t.Errorf("ended elevation kept:\n%s", b)
	}
}

func TestKrb5Conf(t *testing.T) {
	c := Krb5Conf(testPolicy.Domain)
	for _, want := range []string{"default_realm = EXAMPLE.TEST", "kdc = dc1.example.test", "kdc = dc2.example.test",
		"admin_server = dc1.example.test", ".example.test = EXAMPLE.TEST", "rdns = false"} {
		if !strings.Contains(c, want) {
			t.Errorf("krb5.conf lacks %q", want)
		}
	}
}

func TestApply(t *testing.T) {
	r := &fakeRunner{}
	a := newTestAgent(t, r)
	if err := os.MkdirAll(a.path("/etc/sssd"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.path(krb5Conf), []byte("[libdefaults]\n# distribution file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	st := &agent.State{}
	r.fail = func(name string, args []string) bool {
		return name == "systemctl" && slices.Contains(args, "is-enabled")
	}
	if err := a.Apply(ctx, st, testPolicy, true); err != nil {
		t.Fatal(err)
	}
	if !r.ran("systemctl enable sssd") {
		t.Errorf("SSSD not enabled: %v", r.calls)
	}
	r.fail = nil
	if orig, _ := os.ReadFile(a.path(krb5Conf + origSuffix)); !strings.Contains(string(orig), "distribution file") {
		t.Error("original krb5.conf not kept")
	}
	if st, err := os.Stat(a.path(sssdConf)); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("sssd.conf: %v %v", st, err)
	}
	if st, err := os.Stat(a.path(sudoersFile)); err != nil || st.Mode().Perm() != 0o440 {
		t.Errorf("sudoers: %v %v", st, err)
	}
	if !r.ran("systemctl restart sssd") || !slices.ContainsFunc(r.calls, func(c []string) bool { return c[0] == "visudo" }) {
		t.Errorf("calls = %v", r.calls)
	}
	// Nothing changed: nothing restarted.
	r.calls = nil
	if err := a.Apply(ctx, st, testPolicy, false); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 0 {
		t.Errorf("calls = %v", r.calls)
	}
	// SSSD 2.10 adds group read at each start: not a drift, no restart.
	if err := os.Chmod(a.path(sssdConf), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx, st, testPolicy, false); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 0 {
		t.Errorf("restarted for SSSD's own mode: %v", r.calls)
	}
	// Readable by others: repaired.
	if err := os.Chmod(a.path(sssdConf), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx, st, testPolicy, false); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(a.path(sssdConf)); err != nil || st.Mode().Perm() != 0o600 || !r.ran("systemctl restart sssd") {
		t.Errorf("mode not repaired: %v %v %v", st, err, r.calls)
	}
	r.calls = nil
	// Drift: a local edit is overwritten and SSSD restarted.
	if err := os.WriteFile(a.path(sssdConf), []byte("[sssd]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx, st, testPolicy, false); err != nil {
		t.Fatal(err)
	}
	if !r.ran("systemctl restart sssd") || r.ran("sss_cache -E") || r.ran("systemctl enable sssd") {
		t.Errorf("calls = %v", r.calls)
	}
	// Names change form: the cache is cleared.
	r.calls = nil
	p := testPolicy
	p.ShortNames = false
	p.Sudo = nil
	if err := a.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	if !r.ran("sss_cache -E") || !r.ran("systemctl restart sssd") {
		t.Errorf("calls = %v", r.calls)
	}
	if _, err := os.Stat(a.path(sudoersFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("sudoers kept without grants")
	}
	// SSSD does not restart: sudo is applied all the same, the error is
	// reported, and the restart tried again at the next run.
	r.calls = nil
	r.fail = func(name string, args []string) bool { return name == "systemctl" && slices.Contains(args, "restart") }
	if err := a.Apply(ctx, st, testPolicy, false); err == nil || !strings.Contains(err.Error(), "SSSD") {
		t.Fatalf("err = %v", err)
	}
	if st, err := os.Stat(a.path(sudoersFile)); err != nil || st.Mode().Perm() != 0o440 {
		t.Errorf("sudoers not applied after SSSD failed: %v %v", st, err)
	}
	r.fail, r.calls = nil, nil
	if err := a.Apply(ctx, st, testPolicy, false); err != nil || !r.ran("systemctl restart sssd") {
		t.Fatalf("retry: %v, %v", err, r.calls)
	}
	r.calls = nil
	if err := a.Apply(ctx, st, testPolicy, false); err != nil || r.ran("systemctl restart sssd") {
		t.Fatalf("after retry: %v, %v", err, r.calls)
	}
	p.Sudo = nil
	if err := a.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	// visudo refuses: the file in place stays.
	r.fail = func(name string, _ []string) bool { return name == "visudo" }
	if err := a.Apply(ctx, st, testPolicy, false); err == nil || !strings.Contains(err.Error(), "visudo") {
		t.Errorf("err = %v", err)
	}
	if _, err := os.Stat(a.path(sudoersFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("refused sudoers written")
	}
}

func TestApplyDNSAndNTP(t *testing.T) {
	ctx := context.Background()
	st := &agent.State{}
	// With systemd-resolved: a routing-only drop-in.
	r := &fakeRunner{}
	a := newTestAgent(t, r)
	if err := a.applyDNS(ctx, st, testPolicy.Domain); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(a.path(resolvedDropIn))
	if string(got) != header+"[Resolve]\nDNS=192.0.2.10 198.51.100.20\nDomains=~example.test\n" || !r.ran("systemctl restart systemd-resolved") {
		t.Errorf("drop-in %q, calls %v", got, r.calls)
	}
	if st, _ := os.Stat(filepath.Dir(a.path(resolvedDropIn))); st.Mode().Perm() != 0o755 {
		t.Errorf("drop-in dir mode %v", st.Mode())
	}
	// Without: resolv.conf, the original kept.
	r = &fakeRunner{fail: func(name string, args []string) bool { return name == "systemctl" && args[0] == "is-active" }}
	a = newTestAgent(t, r)
	if err := os.MkdirAll(a.path("/etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.path(resolvConf), []byte("nameserver 203.0.113.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.applyDNS(ctx, st, testPolicy.Domain); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(a.path(resolvConf))
	// The former server stays as a fallback after the controllers.
	if string(got) != header+"search example.test\nnameserver 192.0.2.10\nnameserver 198.51.100.20\nnameserver 203.0.113.53\noptions timeout:1 attempts:2\n" {
		t.Errorf("resolv.conf %q", got)
	}
	if orig, _ := os.ReadFile(a.path(resolvConf + origSuffix)); string(orig) != "nameserver 203.0.113.53\n" {
		t.Errorf("orig %q", orig)
	}
	// Next run: the fallback comes from the kept original, not from the
	// agent's own file.
	if err := a.applyDNS(ctx, st, testPolicy.Domain); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(a.path(resolvConf)); string(again) != string(got) {
		t.Errorf("resolv.conf %q", again)
	}
	// A 0.8.1 server: resolv.conf already the agent's, controllers only.
	if err := os.WriteFile(a.path(resolvConf), []byte(header+"search example.test\nnameserver 192.0.2.10\nnameserver 198.51.100.20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.applyDNS(ctx, st, testPolicy.Domain); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(a.path(resolvConf)); string(again) != string(got) {
		t.Errorf("0.8.1 resolv.conf not repaired: %q", again)
	}
	// A symlinked resolv.conf belongs to another service.
	a = newTestAgent(t, r)
	_ = os.MkdirAll(a.path("/etc"), 0o755)
	_ = os.Symlink("/run/somewhere/resolv.conf", a.path(resolvConf))
	if err := a.applyDNS(ctx, st, testPolicy.Domain); err == nil || !strings.Contains(err.Error(), "--no-dns") {
		t.Errorf("err = %v", err)
	}

	// NTP: chrony sources on the controllers.
	r = &fakeRunner{}
	a = newTestAgent(t, r)
	if err := a.applyNTP(ctx, st, testPolicy.Domain); err != nil || st.ManageNTP {
		t.Fatalf("without chrony: %v %v", err, st.ManageNTP)
	}
	_ = os.MkdirAll(a.path(chronyDir), 0o755)
	if err := a.applyNTP(ctx, st, testPolicy.Domain); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(a.path(chronyFile))
	if string(got) != header+"server 192.0.2.10 iburst prefer\nserver 198.51.100.20 iburst prefer\n" || !r.ran("systemctl restart chrony") {
		t.Errorf("chrony %q, calls %v", got, r.calls)
	}
}

func TestResolvConf(t *testing.T) {
	dcs := []string{"192.0.2.10", "198.51.100.20", "192.0.2.11"}
	h := header + "search example.test\n"
	opts := "options timeout:1 attempts:2\n"
	for _, tc := range []struct {
		name, orig, want string
	}{
		{"fallback after two controllers", "search lan\nnameserver 203.0.113.53\nnameserver 203.0.113.54\n",
			h + "nameserver 192.0.2.10\nnameserver 198.51.100.20\nnameserver 203.0.113.53\n" + opts},
		{"no former server", "", h + "nameserver 192.0.2.10\nnameserver 198.51.100.20\nnameserver 192.0.2.11\n" + opts},
		{"former server is a controller", "nameserver 192.0.2.10\nnameserver 203.0.113.53\n",
			h + "nameserver 192.0.2.10\nnameserver 198.51.100.20\nnameserver 203.0.113.53\n" + opts},
		{"resolved stub skipped", "nameserver 127.0.0.53\noptions edns0\n",
			h + "nameserver 192.0.2.10\nnameserver 198.51.100.20\nnameserver 192.0.2.11\n" + opts},
		{"local cache kept", "# dnsmasq\nnameserver 127.0.0.1\n",
			h + "nameserver 192.0.2.10\nnameserver 198.51.100.20\nnameserver 127.0.0.1\n" + opts},
		{"IPv6", "nameserver 2001:db8::53\n", h + "nameserver 192.0.2.10\nnameserver 198.51.100.20\nnameserver 2001:db8::53\n" + opts},
		{"agent's own file", header + "nameserver 203.0.113.53\n", h + "nameserver 192.0.2.10\nnameserver 198.51.100.20\nnameserver 192.0.2.11\n" + opts},
		{"garbage", "nameserver\nnameserver not-an-ip\nnameserver 0.0.0.0\n", h + "nameserver 192.0.2.10\nnameserver 198.51.100.20\nnameserver 192.0.2.11\n" + opts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolvConf("example.test", dcs, tc.orig); got != tc.want {
				t.Errorf("got\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

func testCA(t *testing.T) string {
	t.Helper()
	f, err := selftls.Ensure(t.TempDir(), []string{"libreds.example.test"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.CACert)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestApplyTrust(t *testing.T) {
	ctx := context.Background()
	r := &fakeRunner{}
	a := newTestAgent(t, r)
	ca := testCA(t)
	cas, err := agent.ParseTrustedCAs([]string{ca})
	if err != nil {
		t.Fatal(err)
	}
	file := a.path(filepath.Join(debianCADir, "libreds-"+cas[0].SHA256[:16]+".crt"))
	// The administrator's own certificate stays.
	if err := os.MkdirAll(a.path(debianCADir), 0o755); err != nil {
		t.Fatal(err)
	}
	own := a.path(filepath.Join(debianCADir, "entreprise-proxy.crt"))
	if err := os.WriteFile(own, []byte(ca), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.applyTrust(ctx, []string{ca}); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != ca || !r.ran("update-ca-certificates") {
		t.Fatalf("file %q %v, calls %v", b, err, r.calls)
	}
	// Unchanged: the store is not rebuilt.
	r.calls = nil
	if err := a.applyTrust(ctx, []string{ca}); err != nil || len(r.calls) != 0 {
		t.Fatalf("%v %v", err, r.calls)
	}
	// A bad certificate changes nothing.
	if err := a.applyTrust(ctx, []string{"x"}); err == nil {
		t.Fatal("bad certificate accepted")
	}
	// Out of the policy: removed, the administrator's file kept.
	if err := a.applyTrust(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) || !r.ran("update-ca-certificates") {
		t.Fatalf("not removed: %v %v", err, r.calls)
	}
	if _, err := os.Stat(own); err != nil {
		t.Fatal("administrator's certificate removed")
	}
	// Red Hat family.
	if err := os.MkdirAll(a.path(rhelCADir), 0o755); err != nil {
		t.Fatal(err)
	}
	r.calls = nil
	if err := a.applyTrust(ctx, []string{ca}); err != nil || !r.ran("update-ca-trust extract") {
		t.Fatalf("%v %v", err, r.calls)
	}
	if _, err := os.Stat(a.path(filepath.Join(rhelCADir, filepath.Base(file)))); err != nil {
		t.Fatal(err)
	}
}

func TestSSSDConfModeOK(t *testing.T) {
	for m, want := range map[os.FileMode]bool{0o600: true, 0o640: true, 0o644: false, 0o660: false, 0o400: false, 0o700: false, 0o604: false} {
		if got := sssdConfModeOK(m); got != want {
			t.Errorf("%04o: %v, want %v", m, got, want)
		}
	}
}
