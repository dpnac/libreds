package sso

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"
)

// DefaultBinary is where the libreds-hydra package installs Hydra.
const DefaultBinary = "/usr/lib/libreds-hydra/hydra"

// RunConfig is what Hydra is started with.
type RunConfig struct {
	// Issuer is the public base URL of the console (https://host), which
	// serves Hydra's public endpoints and the sign-in pages.
	Issuer string
	// Secrets: the first one signs and encrypts; older ones still open.
	SystemSecrets []string
	CookieSecrets []string
}

// Paths of the sign-in pages of the console, relative to the issuer.
const (
	LoginPath   = "/connexion"
	ConsentPath = "/connexion/consentement"
	LogoutPath  = "/connexion/deconnexion"
	ErrorPath   = "/connexion/erreur"
	AccountPath = "/compte"
)

// Runner runs Hydra as a child process of libreds, with a configuration
// LibreDS writes, and restarts it when it stops or the configuration
// changes. Its APIs listen on unix sockets in Dir: the admin one is only
// reachable by libreds, the public one through the console's proxy.
type Runner struct {
	Binary string
	Dir    string
	// DSN is Hydra's database: the LibreDS database, schema Schema.
	DSN string
	// Schema is the PostgreSQL schema of the DSN's search_path, created
	// before Hydra's migrations (default: Schema).
	Schema string
	Log    *slog.Logger
	// OnReady runs each time Hydra (re)starts and answers.
	OnReady func(ctx context.Context)

	mu      sync.Mutex
	cfg     *RunConfig
	changed chan struct{}
	ready   atomic.Bool
	admin   *Admin
}

// AdminSocket is the path of the admin API socket.
func (r *Runner) AdminSocket() string { return filepath.Join(r.Dir, "admin.sock") }

// PublicSocket is the path of the public API socket.
func (r *Runner) PublicSocket() string { return filepath.Join(r.Dir, "public.sock") }

// Installed reports whether the Hydra binary is present.
func (r *Runner) Installed() bool {
	st, err := os.Stat(r.Binary)
	return err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0
}

// Ready reports whether Hydra runs and answers.
func (r *Runner) Ready() bool { return r.ready.Load() }

// Admin returns the client of Hydra's admin API.
func (r *Runner) Admin() *Admin {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.admin == nil {
		r.admin = NewAdmin(r.AdminSocket())
	}
	return r.admin
}

// Apply sets the configuration Hydra runs with; nil stops it. Hydra is
// restarted only when the configuration changes.
func (r *Runner) Apply(cfg *RunConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if equalConfig(r.cfg, cfg) {
		return
	}
	r.cfg = cfg
	if r.changed == nil {
		r.changed = make(chan struct{}, 1)
	}
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

func equalConfig(a, b *RunConfig) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Issuer == b.Issuer && strings.Join(a.SystemSecrets, "\n") == strings.Join(b.SystemSecrets, "\n") &&
		strings.Join(a.CookieSecrets, "\n") == strings.Join(b.CookieSecrets, "\n")
}

func (r *Runner) current() (*RunConfig, chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.changed == nil {
		r.changed = make(chan struct{}, 1)
	}
	return r.cfg, r.changed
}

// Run keeps Hydra running with the current configuration until ctx ends.
func (r *Runner) Run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		cfg, changed := r.current()
		if cfg == nil || !r.Installed() {
			select {
			case <-ctx.Done():
				return
			case <-changed:
				continue
			case <-time.After(time.Minute): // the package may be installed meanwhile
				continue
			}
		}
		started := time.Now()
		err := r.runOnce(ctx, cfg, changed)
		r.ready.Store(false)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errRestart) {
			backoff = time.Second
			continue
		}
		if time.Since(started) > 5*time.Minute {
			backoff = time.Second
		}
		r.Log.Error("Hydra stopped; restarting", "err", err, "in", backoff)
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

var errRestart = errors.New("configuration changed")

func (r *Runner) runOnce(ctx context.Context, cfg *RunConfig, changed <-chan struct{}) error {
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return fmt.Errorf("hydra dir: %w", err)
	}
	conf := filepath.Join(r.Dir, "hydra.yaml")
	data, err := hydraConfig(cfg, r.AdminSocket(), r.PublicSocket())
	if err != nil {
		return err
	}
	if err := writeFileAtomic(conf, data, 0o600); err != nil {
		return err
	}
	env := append(os.Environ(), "DSN="+r.DSN)

	mctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	mig := exec.CommandContext(mctx, r.Binary, "migrate", "sql", "up", "-e", "--yes", "--config", conf) //nolint:gosec // the binary comes from the configuration.
	mig.Env = env
	out, err := mig.CombinedOutput()
	cancel()
	if err != nil {
		return fmt.Errorf("hydra migrations: %w: %s%s", err, lastLines(string(out), 5), seccompHint(err))
	}

	for _, s := range []string{r.AdminSocket(), r.PublicSocket()} {
		_ = os.Remove(s)
	}
	pctx, stop := context.WithCancel(ctx)
	defer stop()
	cmd := exec.CommandContext(pctx, r.Binary, "serve", "all", "--config", conf, "--sqa-opt-out") //nolint:gosec // the binary comes from the configuration.
	cmd.Env = env
	cmd.SysProcAttr = childAttr()
	cmd.Cancel = func() error { return terminate(cmd.Process) }
	cmd.WaitDelay = 15 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("hydra output: %w", err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start hydra: %w", err)
	}
	r.Log.Info("Hydra started", "pid", cmd.Process.Pid, "issuer", cfg.Issuer)
	tail := &lineTail{}
	logged := make(chan struct{})
	go func() { defer close(logged); relayLogs(stdout, r.Log, tail) }()

	done := make(chan error, 1)
	go func() {
		<-logged
		done <- cmd.Wait()
	}()
	go r.waitReady(pctx)

	select {
	case err := <-done:
		return fmt.Errorf("hydra exited: %w: %s%s", err, tail.String(), seccompHint(err))
	case <-changed:
		r.ready.Store(false)
		stop()
		if err := <-done; err != nil {
			r.Log.Debug("Hydra stopped", "err", err)
		}
		r.Log.Info("Hydra restarted with a new configuration")
		return errRestart
	case <-ctx.Done():
		if err := <-done; err != nil {
			r.Log.Debug("Hydra stopped", "err", err)
		}
		return ctx.Err() //nolint:wrapcheck // the caller's own context.
	}
}

func (r *Runner) waitReady(ctx context.Context) {
	a := r.Admin()
	for i := 0; ctx.Err() == nil; i++ {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := a.Ready(cctx)
		cancel()
		if err == nil {
			r.ready.Store(true)
			if r.OnReady != nil {
				r.OnReady(ctx)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(time.Duration(i+1)*200*time.Millisecond, 2*time.Second)):
		}
	}
}

// seccompHint explains a Hydra killed by the system call filter of the
// libreds service unit.
func seccompHint(err error) string {
	if !killedBySeccomp(err) {
		return ""
	}
	return " (a system call was blocked by SystemCallFilter in libreds.service: " +
		"check the unit file is the one of the libreds package, without an override)"
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

// lineTail keeps the last lines Hydra wrote (why it stopped).
type lineTail struct {
	mu    sync.Mutex
	lines []string
}

func (t *lineTail) add(l string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if strings.TrimSpace(l) == "" || strings.Contains(l, "ory.sh/l/sign-up") || strings.Contains(l, "Security Newsletter") {
		return
	}
	t.lines = append(t.lines, l)
	if len(t.lines) > 3 {
		t.lines = t.lines[1:]
	}
}

func (t *lineTail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.Join(t.lines, " | ")
}

// relayLogs copies Hydra's JSON log lines to the LibreDS log.
func relayLogs(rd io.Reader, log *slog.Logger, tail *lineTail) {
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		tail.add(line)
		var e struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
			Error any    `json:"error"`
			Req   struct {
				Method string `json:"method"`
				Path   string `json:"path"`
			} `json:"http_request"`
		}
		if json.Unmarshal([]byte(line), &e) != nil || e.Msg == "" {
			if strings.TrimSpace(line) != "" {
				log.Debug("hydra", "line", line)
			}
			continue
		}
		attrs := []any{"component", "hydra"}
		if e.Error != nil {
			attrs = append(attrs, "error", e.Error)
		}
		switch {
		case e.Msg == "access denied":
			// A refused request (bad client secret, wrong token endpoint
			// method, unknown grant…): the reason, never a secret.
			if e.Req.Path != "" {
				attrs = append(attrs, "request", e.Req.Method+" "+e.Req.Path)
			}
			log.Warn("SSO request refused", attrs...)
		case e.Level == "error" || e.Level == "fatal" || e.Level == "panic":
			log.Error(e.Msg, attrs...)
		case e.Level == "warning" || e.Level == "warn":
			log.Warn(e.Msg, attrs...)
		default:
			log.Debug(e.Msg, attrs...)
		}
	}
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// Scopes Hydra announces: OpenID Connect's, plus groups.
var supportedScopes = []string{"openid", "offline_access", "profile", "email", "groups"}

// Claims put in ID tokens (see Claims).
var supportedClaims = []string{
	"sub", "name", "given_name", "family_name", "preferred_username", "email", "email_verified", "groups", "upn",
}

// hydraConfig renders Hydra's configuration file.
func hydraConfig(cfg *RunConfig, adminSock, publicSock string) ([]byte, error) {
	iss, err := url.Parse(cfg.Issuer)
	if err != nil || iss.Scheme != "https" || iss.Host == "" {
		return nil, fmt.Errorf("sso: invalid issuer %q", cfg.Issuer)
	}
	base := "https://" + iss.Host
	socket := map[string]any{"mode": 0o600}
	c := map[string]any{
		"serve": map[string]any{
			"public":  map[string]any{"host": "unix:" + publicSock, "socket": socket},
			"admin":   map[string]any{"host": "unix:" + adminSock, "socket": socket},
			"cookies": map[string]any{"same_site_mode": "Lax"},
		},
		"urls": map[string]any{
			// The issuer is exactly the address shown in the console, without a
			// trailing slash: clients compare it character for character with
			// the "issuer" of the discovery document and the "iss" of tokens.
			"self":                 map[string]any{"issuer": base, "public": base + "/"},
			"login":                base + LoginPath,
			"consent":              base + ConsentPath,
			"logout":               base + LogoutPath,
			"error":                base + ErrorPath,
			"post_logout_redirect": base + AccountPath,
		},
		"secrets": map[string]any{"system": cfg.SystemSecrets, "cookie": cfg.CookieSecrets},
		"ttl": map[string]any{
			"login_consent_request": "30m",
			"auth_code":             "10m",
			"access_token":          "1h",
			"id_token":              "1h",
			"refresh_token":         "720h",
		},
		"oauth2": map[string]any{
			"expose_internal_errors": false,
			"pkce":                   map[string]any{"enforced_for_public_clients": true},
		},
		"oidc": map[string]any{
			"subject_identifiers":         map[string]any{"supported_types": []string{"public"}},
			"dynamic_client_registration": map[string]any{"enabled": false},
		},
		"webfinger": map[string]any{
			"oidc_discovery": map[string]any{"supported_scope": supportedScopes, "supported_claims": supportedClaims},
		},
		// info for the "access denied" lines (refused token requests),
		// relayed as warnings; the rest of info stays at debug.
		"log": map[string]any{"level": "info", "format": "json"},
		"sqa": map[string]any{"opt_out": true},
	}
	out, err := yaml.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("render hydra config: %w", err)
	}
	return append([]byte("# Generated by libreds: do not edit (changes are overwritten).\n"), out...), nil
}
