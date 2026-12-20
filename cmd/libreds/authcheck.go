package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/syslog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
)

// auth-check lets a server check a user's password with LibreDS:
// application passwords, and the directory password when the auth client
// allows it. Mail first (Dovecot, and Postfix through Dovecot SASL), and
// any PAM service whose name maps to a usage (key services). It asks the
// console (POST /api/v1/auth/check) with an auth client token and never
// reads the database or the directory itself.
//
// Two ways to plug it in:
//   - Dovecot 2.3 checkpassword (passdb driver = checkpassword): the
//     credentials come on fd 3, the service in SERVICE, the client address
//     in TCPREMOTEIP; on success the reply program given as the last
//     arguments is executed (exit 1: refused, 111: temporary failure).
//   - PAM pam_exec with expose_authtok (Dovecot 2.4 passdb pam, or any PAM
//     service): the password comes on stdin, the user in PAM_USER, the
//     service in PAM_SERVICE, the client address in PAM_RHOST (exit 0:
//     accepted, anything else: refused).

// Exit codes of the checkpassword protocol.
const (
	exitDenied    = 1
	exitTemporary = 111
)

// DefaultAuthCheckConfig is the configuration file read by default.
const DefaultAuthCheckConfig = "/etc/libreds/auth-check.conf"

// maxCredentials bounds the credentials read from Dovecot or PAM
// (Dovecot sends at most 512 bytes).
const maxCredentials = 4096

// defaultServices maps the Dovecot and PAM service names to LibreDS
// usages unless the configuration sets services.
var defaultServices = map[string]string{"imap": "imap", "pop3": "pop3", "smtp": "smtp", "submission": "smtp"}

// authCheckConfig is the auth-check configuration file: "key = value"
// lines, "#" comments.
type authCheckConfig struct {
	URL       string        // console URL, https://
	TokenFile string        // file holding the auth client token
	CAFile    string        // internal CA to trust (optional)
	Timeout   time.Duration // per check
	// Username is the name the mail server knows the account by (its
	// mailboxes): mail (default), login or upn. People may sign in with
	// any of the three; see canonicalUser.
	Username string
	// Services maps a service name (lower case, without the "libreds-"
	// prefix of the PAM files) to the LibreDS usage it checks.
	Services map[string]string

	// mail-sync only (see mailsync.go).
	Doveadm    []string // doveadm command and its first arguments
	SendersMap string   // Postfix smtpd_sender_login_maps source file; "" = not written
	Postmap    string   // postmap command
	StateFile  string   // shared mailboxes handled by the last run
}

func loadAuthCheckConfig(path string) (authCheckConfig, error) {
	cfg := authCheckConfig{Timeout: 5 * time.Second, Username: "mail", Services: defaultServices,
		Doveadm: []string{"doveadm"}, Postmap: "postmap", StateFile: defaultMailSyncState}
	if err := checkPrivate(path, false); err != nil {
		return cfg, err
	}
	f, err := os.Open(path) //nolint:gosec // path chosen by the administrator.
	if err != nil {
		return cfg, fmt.Errorf("configuration: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return cfg, fmt.Errorf("%s:%d: key = value expected", path, n)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch key {
		case "url":
			cfg.URL = strings.TrimRight(value, "/")
		case "token_file":
			cfg.TokenFile = value
		case "ca_file":
			cfg.CAFile = value
		case "username":
			if value != "mail" && value != "login" && value != "upn" {
				return cfg, fmt.Errorf("%s:%d: username: mail, login or upn expected", path, n)
			}
			cfg.Username = value
		case "services":
			m, err := parseServices(value)
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: services: %w", path, n, err)
			}
			cfg.Services = m
		case "timeout":
			d, err := time.ParseDuration(value)
			if err != nil || d <= 0 || d > time.Minute {
				return cfg, fmt.Errorf("%s:%d: timeout: duration between 1s and 1m expected", path, n)
			}
			cfg.Timeout = d
		case "doveadm":
			cfg.Doveadm = strings.Fields(value)
			if len(cfg.Doveadm) == 0 {
				return cfg, fmt.Errorf("%s:%d: doveadm: command expected", path, n)
			}
		case "senders_map", "state_file":
			if !filepath.IsAbs(value) {
				return cfg, fmt.Errorf("%s:%d: %s: absolute path expected", path, n, key)
			}
			if key == "senders_map" {
				cfg.SendersMap = value
			} else {
				cfg.StateFile = value
			}
		case "postmap":
			if value == "" {
				return cfg, fmt.Errorf("%s:%d: postmap: command expected", path, n)
			}
			cfg.Postmap = value
		default:
			return cfg, fmt.Errorf("%s:%d: unknown key %q", path, n, key)
		}
	}
	if err := sc.Err(); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !isLoopbackHost(u.Hostname()))) {
		return cfg, fmt.Errorf("%s: url: https:// URL of the console expected (http:// only on the loopback)", path)
	}
	if cfg.TokenFile == "" {
		return cfg, fmt.Errorf("%s: token_file is required", path)
	}
	if cfg.CAFile != "" {
		if err := checkPrivate(cfg.CAFile, false); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

// parseServices reads "service:usage" pairs separated by commas or
// spaces, such as "imap:imap, submission:smtp, vsftpd:ftp". The console
// refuses a usage it does not know (reason unknown_usage).
func parseServices(v string) (map[string]string, error) {
	m := map[string]string{}
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		svc, usage, ok := strings.Cut(f, ":")
		svc, usage = strings.ToLower(svc), strings.ToLower(usage)
		if !ok || !validName(svc) || !validName(usage) {
			return nil, fmt.Errorf("%q: service:usage expected (letters, digits, - and _)", f)
		}
		m[strings.TrimPrefix(svc, "libreds-")] = usage
	}
	if len(m) == 0 {
		return nil, errors.New("at least one service:usage pair expected")
	}
	return m, nil
}

func validName(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func isLoopbackHost(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// readToken reads the auth client token, refusing a file other users can
// read.
func readToken(path string) (string, error) {
	if err := checkPrivate(path, true); err != nil {
		return "", err
	}
	data, err := os.ReadFile(path) //nolint:gosec // path chosen by the administrator.
	if err != nil {
		return "", fmt.Errorf("token: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if !strings.HasPrefix(token, "lds_svc_") {
		return "", fmt.Errorf("%s: auth client token (lds_svc_…) expected", path)
	}
	return token, nil
}

// checkPrivate refuses a file that other users could change (whoever
// edits the configuration chooses where every password is sent) and, for
// a secret, read.
func checkPrivate(path string, secret bool) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	perm := st.Mode().Perm()
	switch {
	case !st.Mode().IsRegular():
		return fmt.Errorf("%s: regular file expected", path)
	case perm&0o022 != 0:
		return fmt.Errorf("%s: writable by other users (chmod go-w)", path)
	case secret && perm&0o007 != 0:
		return fmt.Errorf("%s: readable by other users (chmod 640)", path)
	}
	return nil
}

// serviceUsage maps a Dovecot or PAM service name to a LibreDS usage
// ("libreds-imap", the PAM file of the imap service, is imap).
func serviceUsage(services map[string]string, service string) (string, bool) {
	u, ok := services[strings.TrimPrefix(strings.ToLower(service), "libreds-")]
	return u, ok
}

// credCheck is one credential check.
type credCheck struct {
	Username string `json:"username"`
	Password string `json:"password"` //nolint:gosec // G117: sent to the console, never logged.
	Usage    string `json:"usage"`
	RemoteIP string `json:"remote_ip,omitempty"`
}

type credCheckResult struct {
	OK     bool   `json:"ok"`
	Method string `json:"method"`
	Reason string `json:"reason"`
	User   *struct {
		Login string `json:"login"`
		UPN   string `json:"upn"`
		Mail  string `json:"mail"`
	} `json:"user"`
}

// canonicalUser is the name of the account for the server: a person may
// sign in with an alias (another address, the login), but the mailbox (or
// home) opened must be the account's own, never the one the alias names.
func canonicalUser(cfg authCheckConfig, res credCheckResult) string {
	if res.User == nil {
		return ""
	}
	switch cfg.Username {
	case "login":
		return res.User.Login
	case "upn":
		return res.User.UPN
	}
	return res.User.Mail
}

// errTemporary marks a failure that is not a refusal (network, server,
// configuration): the server answers "try again later".
var errTemporary = errors.New("temporary failure")

func newAuthCheckClient(cfg authCheckConfig) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no PEM certificate", cfg.CAFile)
		}
		tlsCfg.RootCAs = pool
		// Ask for the internal certificate even if the console's name
		// also has a public one.
		tlsCfg.NextProtos = []string{dcproto.PinnedALPN, "http/1.1"}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	return &http.Client{
		Transport: tr,
		Timeout:   cfg.Timeout,
		// A redirection would send the password somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// checkCredentials asks the console. A refusal is a result with OK false; an
// error wraps errTemporary.
func checkCredentials(ctx context.Context, hc *http.Client, cfg authCheckConfig, token string, c credCheck) (credCheckResult, error) {
	var res credCheckResult
	body, err := json.Marshal(c) //nolint:gosec // G117: the password goes to the console, never to a log.
	if err != nil {
		return res, fmt.Errorf("%w: %w", errTemporary, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL+"/api/v1/auth/check", bytes.NewReader(body))
	if err != nil {
		return res, fmt.Errorf("%w: %w", errTemporary, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "libreds-auth-check/"+version)
	resp, err := hc.Do(req)
	if err != nil {
		return res, fmt.Errorf("%w: console: %w", errTemporary, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return res, fmt.Errorf("%w: the console refused the auth client token (revoked or rotated?)", errTemporary)
	case resp.StatusCode != http.StatusOK:
		return res, fmt.Errorf("%w: console: HTTP %d", errTemporary, resp.StatusCode)
	}
	if err := json.Unmarshal(data, &res); err != nil {
		return res, fmt.Errorf("%w: console: unexpected answer", errTemporary)
	}
	return res, nil
}

// splitNul returns the NUL-separated fields of b.
func splitNul(b []byte) []string {
	return strings.Split(string(b), "\x00")
}

// authCheckInput is what Dovecot or PAM gives: credentials and context.
type authCheckInput struct {
	pam      bool
	check    credCheck
	service  string
	replyCmd []string // checkpassword: the reply program and its arguments
}

// readAuthCheckInput reads the request in the mode the environment shows.
func readAuthCheckInput(getenv func(string) string, stdin, fd3 io.Reader, args []string) (authCheckInput, error) {
	var in authCheckInput
	if t := getenv("PAM_TYPE"); t != "" {
		in.pam = true
		if t != "auth" {
			return in, fmt.Errorf("PAM %q is not supported: use pam_exec in the auth stack only", t)
		}
		data, err := io.ReadAll(io.LimitReader(stdin, maxCredentials))
		if err != nil {
			return in, fmt.Errorf("%w: read password: %w", errTemporary, err)
		}
		pw, _, _ := strings.Cut(string(data), "\x00")
		in.check = credCheck{Username: getenv("PAM_USER"), Password: pw, RemoteIP: getenv("PAM_RHOST")}
		in.service = getenv("PAM_SERVICE")
	} else {
		if getenv("AUTHORIZED") != "" {
			// userdb or credentials lookup: no password to check.
			return in, fmt.Errorf("%w: only plaintext password checks are supported (use passdb checkpassword with a separate userdb, and plaintext mechanisms)", errTemporary)
		}
		if fd3 == nil {
			return in, fmt.Errorf("%w: no credentials on fd 3 (run by Dovecot checkpassword or PAM pam_exec)", errTemporary)
		}
		data, err := io.ReadAll(io.LimitReader(fd3, maxCredentials))
		if err != nil {
			return in, fmt.Errorf("%w: read fd 3: %w", errTemporary, err)
		}
		f := splitNul(data)
		if len(f) < 2 {
			return in, fmt.Errorf("%w: malformed checkpassword input", errTemporary)
		}
		in.check = credCheck{Username: f[0], Password: f[1], RemoteIP: getenv("TCPREMOTEIP")}
		in.service = getenv("SERVICE")
		in.replyCmd = args
		if len(in.replyCmd) == 0 {
			return in, fmt.Errorf("%w: no checkpassword reply program given", errTemporary)
		}
	}
	if in.check.Username == "" || in.check.Password == "" {
		return in, errors.New("empty user name or password")
	}
	return in, nil
}

// runAuthCheck decides; it returns the exit code, or 0 with the reply
// program to execute and the user name (checkpassword success).
func runAuthCheck(ctx context.Context, args []string, getenv func(string) string, stdin, fd3 io.Reader, stderr io.Writer) (int, []string, string) {
	fs := flag.NewFlagSet("auth-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", DefaultAuthCheckConfig, "configuration file (url, token_file, ca_file, username, services, timeout)")
	usageFlag := fs.String("usage", "", "LibreDS usage to check, such as imap or smtp (default: from the Dovecot or PAM service name, see services)")
	if err := fs.Parse(args); err != nil {
		return 2, nil, ""
	}
	fail := func(err error) (int, []string, string) {
		fmt.Fprintln(stderr, "libreds auth-check:", err)
		if errors.Is(err, errTemporary) {
			return exitTemporary, nil, ""
		}
		return exitDenied, nil, ""
	}
	in, err := readAuthCheckInput(getenv, stdin, fd3, fs.Args())
	if err != nil {
		return fail(err)
	}
	cfg, err := loadAuthCheckConfig(*configPath)
	if err != nil {
		return fail(fmt.Errorf("%w: %w", errTemporary, err))
	}
	if *usageFlag != "" {
		in.check.Usage = strings.ToLower(*usageFlag)
	} else if u, ok := serviceUsage(cfg.Services, in.service); ok {
		in.check.Usage = u
	} else {
		return fail(fmt.Errorf("service %q has no usage (configuration: services)", in.service))
	}
	token, err := readToken(cfg.TokenFile)
	if err != nil {
		return fail(fmt.Errorf("%w: %w", errTemporary, err))
	}
	hc, err := newAuthCheckClient(cfg)
	if err != nil {
		return fail(fmt.Errorf("%w: %w", errTemporary, err))
	}
	res, err := checkCredentials(ctx, hc, cfg, token, in.check)
	if err != nil {
		return fail(err)
	}
	if !res.OK {
		// The reason helps the administrator; never the password.
		fmt.Fprintf(stderr, "libreds auth-check: refused user=%q usage=%s reason=%s\n", in.check.Username, in.check.Usage, res.Reason)
		if res.Reason == "rate_limited" {
			// Not a wrong password: the client should try again later.
			return exitTemporary, nil, ""
		}
		return exitDenied, nil, ""
	}
	user := canonicalUser(cfg, res)
	if user == "" {
		fmt.Fprintf(stderr, "libreds auth-check: refused user=%q: the account has no %s (configuration: username)\n", in.check.Username, cfg.Username)
		return exitDenied, nil, ""
	}
	if in.pam {
		// PAM cannot rename the user: only the name the server knows the
		// account by is accepted.
		if !strings.EqualFold(user, strings.TrimSpace(in.check.Username)) {
			fmt.Fprintf(stderr, "libreds auth-check: refused user=%q: sign in as %q (configuration: username = %s)\n", in.check.Username, user, cfg.Username)
			return exitDenied, nil, ""
		}
		return 0, nil, user
	}
	return 0, in.replyCmd, user
}

// authCheckMain is the auth-check command: it never returns on a
// checkpassword success (the reply program replaces it).
func authCheckMain(ctx context.Context, args []string) {
	var fd3 io.Reader
	if os.Getenv("PAM_TYPE") == "" {
		if f := os.NewFile(3, "credentials"); f != nil {
			fd3 = f
		}
	}
	// pam_exec discards the output of the program: under PAM, messages go
	// to the system journal (tag libreds-auth-check); Dovecot logs the
	// output of a checkpassword program itself.
	var stderr io.Writer = os.Stderr
	if os.Getenv("PAM_TYPE") != "" {
		if w, err := syslog.New(syslog.LOG_AUTHPRIV|syslog.LOG_NOTICE, "libreds-auth-check"); err == nil {
			stderr = w
		}
	}
	code, reply, user := runAuthCheck(ctx, args, os.Getenv, os.Stdin, fd3, stderr)
	if w, ok := stderr.(*syslog.Writer); ok {
		_ = w.Close()
	}
	if code != 0 || reply == nil {
		os.Exit(code)
	}
	// checkpassword: the reply program tells Dovecot the user (USER is
	// the name Dovecot sent).
	prog, err := exec.LookPath(reply[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "libreds auth-check: reply program:", err)
		os.Exit(exitTemporary)
	}
	// USER is the account's name for Dovecot (replacing any USER already
	// set: the reply program reads the first one).
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "USER=") })
	env = append(env, "USER="+user)
	if err := syscall.Exec(prog, reply, env); err != nil { //nolint:gosec // program given by Dovecot.
		fmt.Fprintln(os.Stderr, "libreds auth-check: exec reply program:", err)
		os.Exit(exitTemporary)
	}
}
