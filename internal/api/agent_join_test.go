package api

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/linuxagent"
)

// TestAgentJoin runs libreds-agent join against this API and the Samba
// test DC: enrollment, configuration files, domain join (with the real
// adcli when LIBREDS_TEST_ADCLI=1), policy updates from the console.
// System services are not touched: the agent writes under a temporary
// root and its commands are recorded.
func TestAgentJoin(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	token := admin.must(201, "POST", "/devices/tokens", map[string]any{"name": "Agent"})["value"].(string)

	root := t.TempDir()
	for _, d := range []string{"etc/chrony/conf.d", "etc/sssd"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	realADCLI := os.Getenv("LIBREDS_TEST_ADCLI") == "1"
	var calls []string
	var otpInput string
	runInput := func(ctx context.Context, input []byte, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		otpInput = string(input)
		if name == "adcli" && realADCLI {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Stdin = strings.NewReader(string(input))
			cmd.Env = append(os.Environ(), "KRB5_CONFIG="+filepath.Join(root, "etc/krb5.conf"), "LDAPSASL_NOCANON=on")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Logf("adcli: %s", out)
			}
			return out, err //nolint:wrapcheck // test runner.
		}
		return nil, nil
	}
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "visudo" {
			return linuxagent.ExecRunner(ctx, name, args...)
		}
		return nil, nil
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := &agent.Agent{
		StateDir: filepath.Join(root, "var/lib/libreds-agent"), Version: "test", Log: log,
		System: &linuxagent.Linux{
			Root: root, Log: log, Run: run, RunInput: runInput,
			Hostname: func() (string, error) { return "srvapi2", nil },
		},
	}
	if _, err := exec.LookPath("visudo"); err != nil {
		t.Skip("visudo not installed")
	}
	ctx := context.Background()
	if err := a.Join(ctx, agent.JoinOptions{URL: env.srv.URL, Token: "lds_enr_bad"}); err == nil || !strings.Contains(err.Error(), "jeton") {
		t.Fatalf("bad token: %v", err)
	}
	_ = os.RemoveAll(a.StateDir)
	if err := a.Join(ctx, agent.JoinOptions{URL: env.srv.URL, Token: token}); err != nil {
		t.Fatal(err)
	}
	st := a.State()
	if !st.Joined || st.Computer != "SRVAPI2" || st.Secret != "" || st.OneTimePassword != "" {
		t.Fatalf("state = %+v", st)
	}
	raw, _ := os.ReadFile(filepath.Join(a.StateDir, "state.json"))
	if strings.Contains(string(raw), `"one_time_password"`) {
		t.Error("one-time password kept after the join")
	}
	adcli := calls[slices.IndexFunc(calls, func(c string) bool { return strings.HasPrefix(c, "adcli join") })]
	if !strings.Contains(adcli, "--computer-name=SRVAPI2") || !strings.Contains(adcli, "--login-type=computer --stdin-password") || len(otpInput) < 20 {
		t.Errorf("adcli = %s", adcli)
	}
	if strings.Contains(adcli, otpInput) {
		t.Error("one-time password on the command line")
	}
	if realADCLI {
		if _, err := os.Stat(filepath.Join(root, "etc/krb5.keytab")); err != nil {
			t.Errorf("keytab: %v", err)
		}
	}
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(root, p))
		return string(b)
	}
	if s := read("etc/sssd/sssd.conf"); !strings.Contains(s, "simple_allow_groups = domain admins\n") || !strings.Contains(s, "use_fully_qualified_names = false") {
		t.Errorf("sssd.conf:\n%s", s)
	}
	if s := read("etc/sudoers.d/libreds"); !strings.Contains(s, "%domain\\ admins ALL=(ALL:ALL) ALL\n") {
		t.Errorf("sudoers:\n%s", s)
	}
	for _, c := range []string{"pam-auth-update --enable mkhomedir", "systemctl restart sssd", "systemctl restart chrony"} {
		if !slices.Contains(calls, c) {
			t.Errorf("not run: %s (calls %v)", c, calls)
		}
	}
	devs := admin.must(200, "GET", "/devices", nil)["devices"].([]any)
	if len(devs) != 1 || devs[0].(map[string]any)["up_to_date"] != true {
		t.Fatalf("devices = %v", devs)
	}
	devID := devs[0].(map[string]any)["id"].(string)

	// The console changes the rules: the next sync applies them.
	admin.must(201, "POST", "/policies/sudo", map[string]any{"name": "Admins sans mot de passe", "groups": []string{"Domain Admins"}, "hosts": []string{devID}, "no_password": true})
	admin.must(200, "PUT", "/devices/settings", map[string]any{"short_names": false})
	if _, err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if s := read("etc/sudoers.d/libreds"); !strings.Contains(s, "%domain\\ admins@") || !strings.Contains(s, "NOPASSWD: ALL") {
		t.Errorf("sudoers:\n%s", s)
	}
	if s := read("etc/sssd/sssd.conf"); !strings.Contains(s, "use_fully_qualified_names = true") {
		t.Errorf("sssd.conf:\n%s", s)
	}
	if _, err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if d := admin.must(200, "GET", "/devices", nil)["devices"].([]any)[0].(map[string]any); d["up_to_date"] != true || d["last_error"] != nil {
		t.Errorf("device = %v", d)
	}
	// Local administrator password: asked, set with chpasswd, reported
	// at once and shown in the console.
	admin.must(200, "PUT", "/devices/settings", map[string]any{"laps_linux": true})
	if _, err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	pw, ok := strings.CutPrefix(strings.TrimSuffix(otpInput, "\n"), "root:")
	if !ok || len(pw) != 24 || !slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "chpasswd") && !strings.Contains(c, pw) }) {
		t.Fatalf("chpasswd input %q, calls %v", otpInput, calls)
	}
	if sec := admin.must(200, "POST", "/devices/"+devID+"/laps/reveal", nil); sec["password"] != pw || sec["account"] != "root" {
		t.Fatalf("reveal = %v", sec)
	}
	raw, _ = os.ReadFile(filepath.Join(a.StateDir, "state.json"))
	if strings.Contains(string(raw), pw) {
		t.Error("password kept by the agent after the acknowledgement")
	}
	// Removed in the console: the agent is refused, the computer goes.
	admin.must(204, "DELETE", "/devices/"+devID, nil)
	if _, err := a.Sync(ctx); err == nil {
		t.Error("sync after removal")
	}
}
