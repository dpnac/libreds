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

const (
	testToken = "lds_svc_AbCdEf12_0123456789abcdefghijKLMN"
	goodApp   = "lds_app_Xy12Ab34_abcdefghijklmnopqrstuvwx"
)

// fakeConsole answers /api/v1/auth/check like LibreDS: c.martin with
// goodApp for imap and smtp only.
func fakeConsole(t *testing.T, seen *[]mailCheck) *httptest.Server {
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
		var c mailCheck
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if seen != nil {
			*seen = append(*seen, c)
		}
		res := mailCheckResult{Reason: "invalid_credentials"}
		if c.Username == "c.martin" && c.Password == goodApp {
			res = mailCheckResult{OK: true, Method: "app_password"}
			if c.Usage == "pop3" {
				res = mailCheckResult{Reason: "usage_not_allowed"}
			}
		}
		_ = json.NewEncoder(w).Encode(res)
	}))
}

// writeMailAuthConfig writes a configuration that trusts srv's
// certificate, and returns its path.
func writeMailAuthConfig(t *testing.T, srv *httptest.Server, token string, tokenMode os.FileMode) string {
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
	conf := filepath.Join(dir, "mail-auth.conf")
	body := "# test\nurl = " + srv.URL + "/\ntoken_file = " + tok + "\nca_file = " + ca + "\ntimeout = 3s\n"
	if err := os.WriteFile(conf, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return conf
}

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestMailUsage(t *testing.T) {
	for in, want := range map[string]string{"imap": "imap", "IMAP": "imap", "pop3": "pop3", "smtp": "smtp", "submission": "smtp", "libreds-imap": "imap"} {
		if got, ok := mailUsage(in); !ok || got != want {
			t.Errorf("mailUsage(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "lmtp", "sieve", "dovecot", "dav"} {
		if _, ok := mailUsage(in); ok {
			t.Errorf("mailUsage(%q) accepted", in)
		}
	}
}

func TestMailAuthConfig(t *testing.T) {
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
	} {
		if _, err := loadMailAuthConfig(write(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	cfg, err := loadMailAuthConfig(write("url = http://127.0.0.1:8080/\ntoken_file = /x\n"))
	if err != nil || cfg.URL != "http://127.0.0.1:8080" || cfg.Timeout.Seconds() != 5 {
		t.Fatalf("loopback http: %+v, %v", cfg, err)
	}
}

func TestMailAuthPAM(t *testing.T) {
	var seen []mailCheck
	srv := fakeConsole(t, &seen)
	defer srv.Close()
	conf := writeMailAuthConfig(t, srv, testToken, 0o640)
	pamEnv := func(svc string) func(string) string {
		return envOf(map[string]string{"PAM_TYPE": "auth", "PAM_USER": "c.martin", "PAM_SERVICE": svc, "PAM_RHOST": "192.0.2.10"})
	}
	cases := []struct {
		name  string
		args  []string
		env   func(string) string
		stdin string
		want  int
	}{
		{"accepted", nil, pamEnv("libreds-imap"), goodApp + "\x00", 0},
		{"usage from flag", []string{"-usage", "smtp"}, pamEnv("dovecot"), goodApp + "\x00", 0},
		{"wrong password", nil, pamEnv("imap"), "nope\x00", exitDenied},
		{"usage refused", nil, pamEnv("pop3"), goodApp + "\x00", exitDenied},
		{"unknown service", nil, pamEnv("dovecot"), goodApp + "\x00", exitDenied},
		{"account stack", nil, envOf(map[string]string{"PAM_TYPE": "account", "PAM_USER": "c.martin", "PAM_SERVICE": "imap"}), "", exitDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			args := append([]string{"-config", conf}, tc.args...)
			code, reply, _ := runMailAuth(context.Background(), args, tc.env, strings.NewReader(tc.stdin), nil, &stderr)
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
}

func TestMailAuthCheckpassword(t *testing.T) {
	srv := fakeConsole(t, nil)
	defer srv.Close()
	conf := writeMailAuthConfig(t, srv, testToken, 0o640)
	env := envOf(map[string]string{"SERVICE": "imap", "TCPREMOTEIP": "192.0.2.10"})
	run := func(args []string, env func(string) string, fd3 string) (int, []string, string) {
		var stderr bytes.Buffer
		code, reply, user := runMailAuth(context.Background(), append([]string{"-config", conf}, args...), env, nil, strings.NewReader(fd3), &stderr)
		if strings.Contains(stderr.String(), goodApp) {
			t.Fatal("password written to stderr")
		}
		return code, reply, user
	}
	code, reply, user := run([]string{"/usr/lib/dovecot/checkpassword-reply"}, env, "c.martin\x00"+goodApp+"\x001700000000\x00")
	if code != 0 || len(reply) != 1 || user != "c.martin" {
		t.Fatalf("accepted: %d %v %q", code, reply, user)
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

func TestMailAuthTemporaryFailures(t *testing.T) {
	srv := fakeConsole(t, nil)
	defer srv.Close()
	pam := envOf(map[string]string{"PAM_TYPE": "auth", "PAM_USER": "c.martin", "PAM_SERVICE": "imap"})
	try := func(conf string) int {
		code, _, _ := runMailAuth(context.Background(), []string{"-config", conf}, pam, strings.NewReader(goodApp), nil, &bytes.Buffer{})
		return code
	}
	if code := try(writeMailAuthConfig(t, srv, "lds_svc_Revoked1_0123456789abcdefghijKLMN", 0o640)); code != exitTemporary {
		t.Errorf("token refused: %d", code)
	}
	if code := try(writeMailAuthConfig(t, srv, testToken, 0o644)); code != exitTemporary {
		t.Errorf("world-readable token: %d", code)
	}
	if code := try(filepath.Join(t.TempDir(), "missing.conf")); code != exitTemporary {
		t.Errorf("missing configuration: %d", code)
	}
	conf := writeMailAuthConfig(t, srv, testToken, 0o640)
	srv.Close()
	if code := try(conf); code != exitTemporary {
		t.Errorf("console down: %d", code)
	}
}

// TestMailAuthExecReply runs the command as Dovecot would: credentials on
// fd 3, then the reply program replaces it with USER set.
func TestMailAuthExecReply(t *testing.T) {
	if os.Getenv("LIBREDS_MAILAUTH_CHILD") == "1" {
		for i, a := range os.Args {
			if a == "--" {
				mailAuthMain(context.Background(), os.Args[i+1:])
			}
		}
		t.Fatal("no -- in the arguments")
	}
	srv := fakeConsole(t, nil)
	defer srv.Close()
	conf := writeMailAuthConfig(t, srv, testToken, 0o640)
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
	cmd := exec.Command(os.Args[0], "-test.run=^TestMailAuthExecReply$", "--", "-config", conf, script)
	cmd.Env = append(os.Environ(), "LIBREDS_MAILAUTH_CHILD=1", "SERVICE=imap", "TCPREMOTEIP=192.0.2.10", "USER=dovecot")
	cmd.ExtraFiles = []*os.File{r}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v: %s", err, out)
	}
	if !strings.Contains(string(out), "user=c.martin") {
		t.Fatalf("reply program output: %q", out)
	}
}
