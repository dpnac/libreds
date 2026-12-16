package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The account of the tests: signs in with the login, the address or an
// alias address; the mail server knows it by its address (default).
const (
	acctLogin = "c.martin"
	acctMail  = "claire.martin@entreprise.fr"
	acctAlias = "contact@entreprise.fr"
	testToken = "lds_svc_AbCdEf12_0123456789abcdefghijKLMN"
	goodApp   = "lds_app_Xy12Ab34_abcdefghijklmnopqrstuvwx"
)

// fakeConsole answers /api/v1/auth/check like LibreDS: the test account
// (any of its names) with goodApp for imap and smtp only; the password
// "slow-down" gets rate_limited.
func fakeConsole(t *testing.T, seen *[]credCheck) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/auth/check" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var c credCheck
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if seen != nil {
			*seen = append(*seen, c)
		}
		res := map[string]any{"ok": false, "reason": "invalid_credentials"}
		known := c.Username == acctLogin || c.Username == acctMail || c.Username == acctAlias
		switch {
		case c.Password == "slow-down":
			res["reason"] = "rate_limited"
		case known && c.Password == goodApp && c.Usage == "pop3":
			res["reason"] = "usage_not_allowed"
		case known && c.Password == goodApp:
			res = map[string]any{"ok": true, "method": "app_password",
				"user": map[string]string{"id": "00000000-0000-0000-0000-000000000001", "login": acctLogin, "upn": acctLogin + "@entreprise.lan", "mail": acctMail}}
		}
		_ = json.NewEncoder(w).Encode(res)
	}))
}

// writeAuthCheckConfig writes a configuration that trusts srv's
// certificate, and returns its path.
func writeAuthCheckConfig(t *testing.T, srv *httptest.Server, token string, tokenMode os.FileMode, extra ...string) string {
	t.Helper()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte(token+"\n"), tokenMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tok, tokenMode); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "auth-check.conf")
	body := "# test\nurl = " + srv.URL + "/\ntoken_file = " + tok + "\nca_file = " + ca + "\ntimeout = 3s\n" + strings.Join(extra, "\n") + "\n"
	if err := os.WriteFile(conf, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return conf
}

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestServiceUsage(t *testing.T) {
	for in, want := range map[string]string{"imap": "imap", "IMAP": "imap", "pop3": "pop3", "smtp": "smtp", "submission": "smtp", "libreds-imap": "imap"} {
		if got, ok := serviceUsage(defaultServices, in); !ok || got != want {
			t.Errorf("serviceUsage(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "lmtp", "sieve", "dovecot", "dav"} {
		if _, ok := serviceUsage(defaultServices, in); ok {
			t.Errorf("serviceUsage(%q) accepted", in)
		}
	}
	m, err := parseServices("imap:imap,  libreds-Submission:SMTP\tvsftpd:ftp")
	if err != nil || len(m) != 3 || m["submission"] != "smtp" || m["vsftpd"] != "ftp" {
		t.Fatalf("parseServices: %v, %v", m, err)
	}
	for _, bad := range []string{"", " , ", "imap", "imap:", ":imap", "im ap:imap:x", "imap:IM@P", "a:" + strings.Repeat("x", 33)} {
		if _, err := parseServices(bad); err == nil {
			t.Errorf("parseServices(%q) accepted", bad)
		}
	}
}

func TestAuthCheckConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "c.conf")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, body := range map[string]string{
		"plain http":    "url = http://console.example.org\ntoken_file = /x\n",
		"no url":        "token_file = /x\n",
		"no token":      "url = https://console.example.org\n",
		"unknown key":   "url = https://console.example.org\ntoken_file = /x\npassword = y\n",
		"no equal sign": "url https://console.example.org\n",
		"bad timeout":   "url = https://console.example.org\ntoken_file = /x\ntimeout = 2h\n",
		"bad services":  "url = https://console.example.org\ntoken_file = /x\nservices = imap\n",
		"bad username":  "url = https://console.example.org\ntoken_file = /x\nusername = uid\n",
	} {
		if _, err := loadAuthCheckConfig(write(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	cfg, err := loadAuthCheckConfig(write("url = http://127.0.0.1:8080/\ntoken_file = /x\n"))
	if err != nil || cfg.URL != "http://127.0.0.1:8080" || cfg.Timeout.Seconds() != 5 || cfg.Services["submission"] != "smtp" {
		t.Fatalf("loopback http: %+v, %v", cfg, err)
	}
	cfg, err = loadAuthCheckConfig(write("url = https://console.example.org\ntoken_file = /x\nservices = vsftpd:ftp\n"))
	if err != nil || len(cfg.Services) != 1 || cfg.Services["vsftpd"] != "ftp" {
		t.Fatalf("services: %+v, %v", cfg, err)
	}
}

func TestAuthCheckPAM(t *testing.T) {
	var seen []credCheck
	srv := fakeConsole(t, &seen)
	defer srv.Close()
	conf := writeAuthCheckConfig(t, srv, testToken, 0o640)
	byLogin := writeAuthCheckConfig(t, srv, testToken, 0o640, "username = login")
	// Another PAM service: only the services listed are checked.
	ftp := writeAuthCheckConfig(t, srv, testToken, 0o640, "username = login", "services = vsftpd:ftp")
	pamUser := func(user, svc string) func(string) string {
		return envOf(map[string]string{"PAM_TYPE": "auth", "PAM_USER": user, "PAM_SERVICE": svc, "PAM_RHOST": "192.0.2.10"})
	}
	pamEnv := func(svc string) func(string) string { return pamUser(acctMail, svc) }
	cases := []struct {
		name  string
		conf  string
		args  []string
		env   func(string) string
		stdin string
		want  int
	}{
		{"accepted", conf, nil, pamEnv("libreds-imap"), goodApp + "\x00", 0},
		{"usage from flag", conf, []string{"-usage", "smtp"}, pamEnv("dovecot"), goodApp + "\x00", 0},
		{"wrong password", conf, nil, pamEnv("imap"), "nope\x00", exitDenied},
		{"usage refused", conf, nil, pamEnv("pop3"), goodApp + "\x00", exitDenied},
		{"unknown service", conf, nil, pamEnv("dovecot"), goodApp + "\x00", exitDenied},
		{"account stack", conf, nil, envOf(map[string]string{"PAM_TYPE": "account", "PAM_USER": acctMail, "PAM_SERVICE": "imap"}), "", exitDenied},
		// PAM cannot rename the user: an alias would open another mailbox.
		{"alias refused", conf, nil, pamUser(acctAlias, "imap"), goodApp + "\x00", exitDenied},
		{"login refused when known by address", conf, nil, pamUser(acctLogin, "imap"), goodApp + "\x00", exitDenied},
		{"login accepted when known by login", byLogin, nil, pamUser(acctLogin, "imap"), goodApp + "\x00", 0},
		{"rate limited is temporary", conf, nil, pamEnv("imap"), "slow-down\x00", exitTemporary},
		{"other service", ftp, nil, pamUser(acctLogin, "vsftpd"), goodApp + "\x00", 0},
		{"service not listed", ftp, nil, pamUser(acctLogin, "libreds-imap"), goodApp + "\x00", exitDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			args := append([]string{"-config", tc.conf}, tc.args...)
			code, reply, _ := runAuthCheck(context.Background(), args, tc.env, strings.NewReader(tc.stdin), nil, &stderr)
			if code != tc.want || reply != nil {
				t.Fatalf("code %d reply %v, want %d; stderr: %s", code, reply, tc.want, stderr.String())
			}
			if strings.Contains(stderr.String(), goodApp) {
				t.Fatal("password written to stderr")
			}
		})
	}
	if len(seen) == 0 || seen[0].RemoteIP != "192.0.2.10" || seen[0].Usage != "imap" || seen[1].Usage != "smtp" {
		t.Fatalf("requests sent: %+v", seen)
	}
	if last := seen[len(seen)-1]; last.Usage != "ftp" || last.Username != acctLogin {
		t.Fatalf("other service sent %+v", last)
	}
}

func TestAuthCheckCheckpassword(t *testing.T) {
	srv := fakeConsole(t, nil)
	defer srv.Close()
	conf := writeAuthCheckConfig(t, srv, testToken, 0o640)
	env := envOf(map[string]string{"SERVICE": "imap", "TCPREMOTEIP": "192.0.2.10"})
	run := func(args []string, env func(string) string, fd3 string) (int, []string, string) {
		var stderr bytes.Buffer
		code, reply, user := runAuthCheck(context.Background(), append([]string{"-config", conf}, args...), env, nil, strings.NewReader(fd3), &stderr)
		if strings.Contains(stderr.String(), goodApp) {
			t.Fatal("password written to stderr")
		}
		return code, reply, user
	}
	// Whatever name is used to sign in, Dovecot gets the account's own.
	for _, name := range []string{acctLogin, acctMail, acctAlias} {
		code, reply, user := run([]string{"/usr/lib/dovecot/checkpassword-reply"}, env, name+"\x00"+goodApp+"\x001700000000\x00")
		if code != 0 || len(reply) != 1 || user != acctMail {
			t.Fatalf("accepted as %s: %d %v %q", name, code, reply, user)
		}
	}
	if code, _, _ := run([]string{"reply"}, env, "c.martin\x00wrong\x00\x00"); code != exitDenied {
		t.Fatalf("wrong password: %d", code)
	}
	if code, _, _ := run(nil, env, "c.martin\x00"+goodApp+"\x00"); code != exitTemporary {
		t.Fatalf("no reply program: %d", code)
	}
	lookup := envOf(map[string]string{"SERVICE": "imap", "AUTHORIZED": "1"})
	if code, _, _ := run([]string{"reply"}, lookup, "c.martin\x00\x00"); code != exitTemporary {
		t.Fatalf("userdb lookup: %d", code)
	}
}

func TestAuthCheckTemporaryFailures(t *testing.T) {
	srv := fakeConsole(t, nil)
	defer srv.Close()
	pam := envOf(map[string]string{"PAM_TYPE": "auth", "PAM_USER": acctMail, "PAM_SERVICE": "imap"})
	try := func(conf string) int {
		code, _, _ := runAuthCheck(context.Background(), []string{"-config", conf}, pam, strings.NewReader(goodApp), nil, &bytes.Buffer{})
		return code
	}
	if code := try(writeAuthCheckConfig(t, srv, "lds_svc_Revoked1_0123456789abcdefghijKLMN", 0o640)); code != exitTemporary {
		t.Errorf("token refused: %d", code)
	}
	if code := try(writeAuthCheckConfig(t, srv, testToken, 0o644)); code != exitTemporary {
		t.Errorf("world-readable token: %d", code)
	}
	if code := try(filepath.Join(t.TempDir(), "missing.conf")); code != exitTemporary {
		t.Errorf("missing configuration: %d", code)
	}
	conf := writeAuthCheckConfig(t, srv, testToken, 0o640)
	// A configuration other users can change could send the passwords
	// anywhere.
	if err := os.Chmod(conf, 0o666); err != nil {
		t.Fatal(err)
	}
	if code := try(conf); code != exitTemporary {
		t.Errorf("world-writable configuration: %d", code)
	}
	if err := os.Chmod(conf, 0o644); err != nil {
		t.Fatal(err)
	}
	// A redirection is not followed (the password would go with it).
	followed := false
	mux := http.NewServeMux()
	mux.Handle("/api/v1/auth/check", http.RedirectHandler("/elsewhere", http.StatusTemporaryRedirect))
	mux.HandleFunc("/elsewhere", func(w http.ResponseWriter, _ *http.Request) {
		followed = true
		_, _ = w.Write([]byte(`{"ok":true,"user":{"mail":"` + acctMail + `"}}`))
	})
	moved := httptest.NewTLSServer(mux)
	defer moved.Close()
	if code := try(writeAuthCheckConfig(t, moved, testToken, 0o640)); code != exitTemporary || followed {
		t.Errorf("redirect: code %d, followed %v", code, followed)
	}
	srv.Close()
	if code := try(conf); code != exitTemporary {
		t.Errorf("console down: %d", code)
	}
}

// TestAuthCheckExecReply runs the command as Dovecot would: credentials on
// fd 3, then the reply program replaces it with USER set.
func TestAuthCheckExecReply(t *testing.T) {
	if os.Getenv("LIBREDS_AUTHCHECK_CHILD") == "1" {
		for i, a := range os.Args {
			if a == "--" {
				authCheckMain(context.Background(), os.Args[i+1:])
			}
		}
		t.Fatal("no -- in the arguments")
	}
	srv := fakeConsole(t, nil)
	defer srv.Close()
	conf := writeAuthCheckConfig(t, srv, testToken, 0o640)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString("c.martin\x00" + goodApp + "\x00\x00"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	script := filepath.Join(t.TempDir(), "reply.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf 'user=%s' \"$USER\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestAuthCheckExecReply$", "--", "-config", conf, script)
	cmd.Env = append(os.Environ(), "LIBREDS_AUTHCHECK_CHILD=1", "SERVICE=imap", "TCPREMOTEIP=192.0.2.10", "USER=dovecot")
	cmd.ExtraFiles = []*os.File{r}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v: %s", err, out)
	}
	// USER=dovecot from the environment is replaced, not duplicated.
	if strings.TrimSpace(string(out)) != "user="+acctMail {
		t.Fatalf("reply program output: %q", out)
	}
}
