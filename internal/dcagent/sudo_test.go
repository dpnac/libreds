package dcagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
)

func TestSudoers(t *testing.T) {
	got, err := Sudoers(dcproto.Policy{NetBIOS: "ENTREPRISE", Sudo: []dcproto.SudoGrant{
		{Group: "domain admins", NoPassword: true}, {Group: "Équipe Ops"}, {Group: "dev.web_1"},
	}})
	must(t, err)
	want := sudoersHeader + "# Sudo rules of the LibreDS console for all servers.\n" +
		`%ENTREPRISE\\domain\ admins ALL=(ALL:ALL) NOPASSWD: ALL` + "\n" +
		`%ENTREPRISE\\équipe\ ops ALL=(ALL:ALL) ALL` + "\n" +
		`%ENTREPRISE\\dev.web_1 ALL=(ALL:ALL) ALL` + "\n"
	if got != want {
		t.Fatalf("sudoers:\n%s\nwant:\n%s", got, want)
	}
	// The real visudo, when installed, accepts it.
	if visudo, err := exec.LookPath("visudo"); err == nil {
		f := filepath.Join(t.TempDir(), "sudoers")
		must(t, os.WriteFile(f, []byte(got), 0o440))
		if out, err := exec.Command(visudo, "-cf", f).CombinedOutput(); err != nil {
			t.Fatalf("visudo: %v\n%s", err, out)
		}
	}
	for _, p := range []dcproto.Policy{
		{NetBIOS: "ENTRE PRISE", Sudo: []dcproto.SudoGrant{{Group: "admins"}}},
		{NetBIOS: "", Sudo: []dcproto.SudoGrant{{Group: "admins"}}},
		{NetBIOS: "ENTREPRISE", Sudo: []dcproto.SudoGrant{{Group: "O'Neil"}}},
		{NetBIOS: "ENTREPRISE", Sudo: []dcproto.SudoGrant{{Group: "admins ALL=(ALL) ALL\n%x"}}},
		{NetBIOS: "ENTREPRISE", Sudo: []dcproto.SudoGrant{{Group: "-x"}}},
		{NetBIOS: "ENTREPRISE", Sudo: []dcproto.SudoGrant{{Group: " "}}},
	} {
		if _, err := Sudoers(p); err == nil {
			t.Errorf("Sudoers(%+v) accepted", p)
		}
	}
}

func TestSyncPolicy(t *testing.T) {
	a, f := testAgent(t, "dc1", "ENTREPRISE.LAN")
	a.Paths.SudoersD = filepath.Join(t.TempDir(), "sudoers.d")
	must(t, os.MkdirAll(a.Paths.SudoersD, 0o750))
	file := filepath.Join(a.Paths.SudoersD, sudoersFile)
	ctx := context.Background()

	policy := dcproto.Policy{NetBIOS: "ENTREPRISE", Sudo: []dcproto.SudoGrant{{Group: "domain admins", NoPassword: true}}}
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/dc/policy" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer s3" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		_ = json.NewEncoder(w).Encode(policy)
	}))
	t.Cleanup(srv.Close)
	a.state = State{URL: srv.URL, Secret: "s3"}
	a.client = srv.Client()

	// Applied, checked by visudo on a file sudo ignores.
	must(t, a.syncPolicy(ctx))
	if got := read(t, file); !strings.Contains(got, `%ENTREPRISE\\domain\ admins ALL=(ALL:ALL) NOPASSWD: ALL`) {
		t.Fatalf("sudoers = %q", got)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o440 {
		t.Fatalf("mode = %v", st.Mode())
	}
	if !f.has("visudo -cf " + filepath.Join(a.Paths.SudoersD, ".libreds-dc.check")) {
		t.Fatalf("visudo not run: %v", f.calls)
	}
	// Unchanged: not rewritten.
	n := len(f.calls)
	must(t, a.syncPolicy(ctx))
	if len(f.calls) != n {
		t.Fatalf("rewritten: %v", f.calls[n:])
	}

	// Refused by visudo: the previous file stays, the error is reported.
	policy.Sudo = append(policy.Sudo, dcproto.SudoGrant{Group: "ops"})
	f.fail["visudo"] = "syntax error near line 3"
	err := a.syncPolicy(ctx)
	if err == nil || !strings.Contains(err.Error(), "visudo") {
		t.Fatalf("err = %v", err)
	}
	a.notePolicy(err)
	if h := a.policyError(); !strings.Contains(h, "syntax error") {
		t.Fatalf("policy error = %q", h)
	}
	if strings.Contains(read(t, file), "ops") {
		t.Fatal("refused rules applied")
	}
	if _, err := os.Stat(filepath.Join(a.Paths.SudoersD, ".libreds-dc.check")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("check file left behind")
	}
	delete(f.fail, "visudo")
	must(t, a.syncPolicy(ctx))
	a.notePolicy(nil)
	if a.policyError() != "" || !strings.Contains(read(t, file), `%ENTREPRISE\\ops ALL=(ALL:ALL) ALL`) {
		t.Fatalf("not applied: %q", read(t, file))
	}

	// No rule left: the file goes.
	policy.Sudo = nil
	must(t, a.syncPolicy(ctx))
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("sudoers file kept")
	}
	must(t, a.syncPolicy(ctx))

	// An older console: nothing applied, nothing reported.
	status = http.StatusNotFound
	err = a.syncPolicy(ctx)
	if !errors.Is(err, errNoPolicy) {
		t.Fatalf("err = %v", err)
	}
	a.notePolicy(err)
	if a.policyError() != "" {
		t.Fatalf("policy error = %q", a.policyError())
	}

	// sudo not installed: reported when there is something to apply.
	status = http.StatusOK
	policy.Sudo = []dcproto.SudoGrant{{Group: "domain admins"}}
	a.Paths.SudoersD = filepath.Join(t.TempDir(), "missing")
	if err := a.syncPolicy(ctx); err == nil || !strings.Contains(err.Error(), "sudo non installé") {
		t.Fatalf("err = %v", err)
	}
}

func TestPolicyConsoleUnreachable(t *testing.T) {
	a, _ := testAgent(t, "dc1", "ENTREPRISE.LAN")
	ctx := context.Background()
	clock := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return clock }
	// A console restarting during an upgrade: nothing listens.
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	a.state = State{URL: srv.URL, Secret: "s3"}
	a.client = &http.Client{}

	err := a.syncPolicy(ctx)
	if err == nil {
		t.Fatal("no error")
	}
	if a.notePolicy(err) || a.policyError() != "" {
		t.Fatalf("reported at once: %q", a.policyError())
	}
	clock = clock.Add(2 * time.Minute)
	if a.notePolicy(a.syncPolicy(ctx)); a.policyError() != "" {
		t.Fatalf("reported within the grace: %q", a.policyError())
	}
	clock = clock.Add(time.Minute)
	if a.notePolicy(a.syncPolicy(ctx)); !strings.Contains(a.policyError(), "/dc/policy") {
		t.Fatalf("not reported after the grace: %q", a.policyError())
	}
	// Back: the error goes and the caller reports the health now.
	if !a.notePolicy(nil) || a.policyError() != "" {
		t.Fatalf("not cleared: %q", a.policyError())
	}
	// Down again: a new grace starts.
	clock = clock.Add(time.Minute)
	if a.notePolicy(a.syncPolicy(ctx)); a.policyError() != "" {
		t.Fatalf("grace not restarted: %q", a.policyError())
	}
	// Other errors are reported at once.
	if a.notePolicy(errors.New("sudo : visudo refused")); a.policyError() == "" {
		t.Fatal("other error not reported")
	}
}
