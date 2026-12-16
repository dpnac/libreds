// Package linuxagent is libreds-agent on a Linux server: it joins the
// server to the Active Directory domain with a token from the console
// (no administrator password on the server) and keeps applying the
// policy defined in LibreDS: who may log in, who may use sudo, how
// accounts are named.
//
// Every file it writes starts with a "managed by libreds-agent" line and
// is rewritten when it drifts from the policy.
package linuxagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/dcproto"
)

// State is kept in StateDir/state.json, readable by root only.
type State struct {
	URL      string `json:"url"`
	CAFile   string `json:"ca_file,omitempty"`
	DeviceID string `json:"device_id"`
	Secret   string `json:"secret"`
	// Computer and OneTimePassword are kept until the domain join
	// succeeds, so that a failed join can be retried.
	Computer        string `json:"computer"`
	OneTimePassword string `json:"one_time_password,omitempty"`
	Joined          bool   `json:"joined"`
	// ManageDNS and ManageNTP: the agent keeps resolution and time on the
	// controllers (unless join ran with --no-dns, --no-ntp).
	ManageDNS bool `json:"manage_dns"`
	ManageNTP bool `json:"manage_ntp"`
	// Policy is the last policy received.
	Policy agentproto.Policy `json:"policy"`
}

// Runner runs a command and returns its combined output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// InputRunner runs a command with data on its standard input.
type InputRunner func(ctx context.Context, input []byte, name string, args ...string) ([]byte, error)

// ExecRunner runs commands for real.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return ExecInputRunner(ctx, nil, name, args...)
}

// ExecInputRunner runs commands for real, with input on stdin.
func ExecInputRunner(ctx context.Context, input []byte, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: fixed system tools.
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(lastLines(string(out), 5)))
	}
	return out, nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// Agent is libreds-agent.
type Agent struct {
	// Root prefixes every system path (tests); empty in production.
	Root     string
	StateDir string
	Version  string
	Log      *slog.Logger
	Run      Runner
	// RunInput runs adcli with the one-time password on its standard
	// input, never on its command line (visible to every local user).
	RunInput InputRunner
	// Hostname returns the short host name (os.Hostname by default).
	Hostname func() (string, error)

	state  State
	client *http.Client
	// applied is the policy revision applied since the agent started,
	// lastError the last failure, both reported at the next sync.
	applied   string
	lastError string
}

// New returns an agent with the production paths.
func New(version string, log *slog.Logger) *Agent {
	return &Agent{StateDir: "/var/lib/libreds-agent", Version: version, Log: log, Run: ExecRunner, RunInput: ExecInputRunner, Hostname: os.Hostname}
}

func (a *Agent) path(p string) string { return filepath.Join(a.Root, p) }

func (a *Agent) statePath() string { return filepath.Join(a.StateDir, "state.json") }

// ErrNotEnrolled means the agent has no state yet.
var ErrNotEnrolled = errors.New("ce serveur n'est pas inscrit : lancez « libreds-agent join --url URL --token JETON »")

// LoadState reads the saved state.
func (a *Agent) LoadState() error {
	data, err := os.ReadFile(a.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotEnrolled
	}
	if err != nil {
		return fmt.Errorf("read state: %w", err)
	}
	if err := json.Unmarshal(data, &a.state); err != nil {
		return fmt.Errorf("parse state: %w", err)
	}
	return a.initClient()
}

// State returns the current state (without secrets).
func (a *Agent) State() State {
	s := a.state
	s.Secret, s.OneTimePassword = "", ""
	return s
}

func (a *Agent) saveState() error {
	// The secret is meant to be saved: state.json is root-only (0600).
	data, err := json.MarshalIndent(a.state, "", "  ") //nolint:gosec // G117, see above.
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	if err := os.MkdirAll(a.StateDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", a.StateDir, err)
	}
	return writeAtomic(a.statePath(), data, 0o600)
}

func (a *Agent) initClient() error {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if a.state.CAFile != "" {
		// Ask for the internal certificate even if the console's name
		// also has a public one.
		tlsCfg.NextProtos = []string{dcproto.PinnedALPN, "http/1.1"}
		pem, err := os.ReadFile(a.state.CAFile)
		if err != nil {
			return fmt.Errorf("read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return fmt.Errorf("%s: no PEM certificate", a.state.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	a.client = &http.Client{Transport: tr, Timeout: 60 * time.Second}
	return nil
}

// APIError is an error answered by the console.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message) }

func (a *Agent) call(ctx context.Context, path string, auth bool, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal request: %w", err)
	}
	u := strings.TrimSuffix(a.state.URL, "/") + "/api/v1" + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "libreds-agent/"+a.Version)
	if auth {
		req.Header.Set("Authorization", "Bearer "+a.state.Secret)
	}
	res, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s: %w", path, err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if res.StatusCode >= 300 {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		return &APIError{Status: res.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode %s response: %w", path, err)
	}
	return nil
}

// JoinOptions are the flags of "libreds-agent join".
type JoinOptions struct {
	URL      string
	Token    string
	CAFile   string
	CASHA256 string
	// NoDNS leaves name resolution alone (the DCs are already the
	// server's DNS servers, or the domain is delegated to them).
	NoDNS bool
	// NoNTP leaves time synchronisation alone.
	NoNTP bool
}

// Join enrolls the server with a token, joins it to the domain and
// applies the policy. When an earlier join enrolled but failed to join,
// it resumes without a token.
func (a *Agent) Join(ctx context.Context, o JoinOptions) error {
	err := a.LoadState()
	switch {
	case err == nil && a.state.Joined:
		return errors.New("ce serveur est déjà joint au domaine ; supprimez-le dans la console puis /var/lib/libreds-agent/state.json pour le réinscrire")
	case err == nil:
		a.Log.Info("reprise de la jonction", "ordinateur", a.state.Computer)
	case errors.Is(err, ErrNotEnrolled):
		if err := a.enroll(ctx, o); err != nil {
			return err
		}
	default:
		return err
	}
	p := a.state.Policy
	if !o.NoDNS {
		if err := a.applyDNS(ctx, p.Domain); err != nil {
			return a.report(ctx, fmt.Errorf("DNS : %w", err))
		}
	}
	if !o.NoNTP {
		if err := a.applyNTP(ctx, p.Domain); err != nil {
			return a.report(ctx, fmt.Errorf("NTP : %w", err))
		}
	}
	if _, err := a.applyKerberos(p.Domain); err != nil {
		return a.report(ctx, fmt.Errorf("kerberos : %w", err))
	}
	if err := a.joinDomain(ctx, p.Domain); err != nil {
		return a.report(ctx, err)
	}
	a.state.Joined, a.state.OneTimePassword = true, ""
	if err := a.saveState(); err != nil {
		return err
	}
	if err := a.enableMkhomedir(ctx); err != nil {
		return a.report(ctx, err)
	}
	if err := a.Apply(ctx, p, true); err != nil {
		return a.report(ctx, err)
	}
	a.applied = p.Revision
	if _, err := a.Sync(ctx); err != nil {
		a.Log.Warn("première synchronisation", "err", err)
	}
	return nil
}

func (a *Agent) enroll(ctx context.Context, o JoinOptions) error {
	url := strings.TrimSuffix(strings.TrimSpace(o.URL), "/")
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		return errors.New("--url doit commencer par https://")
	}
	if o.Token == "" {
		return errors.New("--token est requis")
	}
	if err := os.MkdirAll(a.StateDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", a.StateDir, err)
	}
	caFile := o.CAFile
	if o.CASHA256 != "" {
		if caFile != "" {
			return errors.New("--ca-file et --ca-sha256 ne peuvent pas être combinés")
		}
		pemCA, err := dcproto.FetchCA(ctx, url, o.CASHA256)
		if err != nil {
			return err //nolint:wrapcheck // already explicit.
		}
		caFile = filepath.Join(a.StateDir, "console-ca.crt")
		if err := writeAtomic(caFile, pemCA, 0o644); err != nil {
			return err
		}
	}
	a.state = State{URL: url, CAFile: caFile}
	if err := a.initClient(); err != nil {
		return err
	}
	var resp agentproto.EnrollResponse
	err := a.call(ctx, "/agent/enroll", false, agentproto.EnrollRequest{Token: o.Token, Facts: a.Facts()}, &resp)
	var ae *APIError
	if errors.As(err, &ae) {
		switch ae.Code {
		case "invalid_token":
			return errors.New("jeton d'enrôlement invalide, expiré ou déjà utilisé : créez-en un dans la console (Appareils)")
		case "device_exists":
			return errors.New("un serveur de ce nom est déjà inscrit : supprimez-le dans la console (Appareils) avant de le réinscrire")
		case "computer_exists":
			return errors.New("l'annuaire a déjà un compte d'ordinateur de ce nom : supprimez-le ou renommez ce serveur")
		case "validation_failed":
			return errors.New("nom d'hôte refusé : 1 à 15 lettres, chiffres ou tirets")
		}
	}
	if err != nil {
		return err
	}
	a.state.DeviceID, a.state.Secret = resp.DeviceID, resp.Secret
	a.state.Computer, a.state.OneTimePassword, a.state.Policy = resp.ComputerName, resp.OneTimePassword, resp.Policy
	if err := a.saveState(); err != nil {
		return err
	}
	a.Log.Info("serveur inscrit dans LibreDS", "ordinateur", resp.ComputerName, "domaine", resp.Policy.Domain.Name)
	return nil
}

// report sends a failure to the console, then returns it.
func (a *Agent) report(ctx context.Context, err error) error {
	a.lastError = err.Error()
	if a.state.Secret != "" {
		if _, serr := a.sync(ctx, false); serr != nil {
			a.Log.Warn("échec non transmis à la console", "err", serr)
		}
	}
	return err
}

// joinDomain joins with the one-time password, trying each controller.
func (a *Agent) joinDomain(ctx context.Context, d agentproto.Domain) error {
	if a.state.OneTimePassword == "" {
		return errors.New("mot de passe à usage unique absent : supprimez ce serveur dans la console et réinscrivez-le")
	}
	if len(d.Controllers) == 0 {
		return errors.New("aucun contrôleur de domaine actif")
	}
	host, err := a.shortHostname()
	if err != nil {
		return err
	}
	f := a.Facts()
	var last error
	for _, c := range d.Controllers {
		_, err := a.RunInput(ctx, []byte(a.state.OneTimePassword), "adcli", "join",
			"--domain="+d.Name, "--domain-realm="+d.Realm, "--domain-controller="+c.Hostname,
			"--computer-name="+a.state.Computer, "--host-fqdn="+host+"."+d.Name,
			"--host-keytab="+a.path("/etc/krb5.keytab"),
			"--os-name="+f.OSID, "--os-version="+f.OSVersion,
			// Signs in as the computer account, with the one-time
			// password, which adcli then replaces.
			"--login-type=computer", "--stdin-password")
		if err == nil {
			a.Log.Info("serveur joint au domaine", "domaine", d.Name, "contrôleur", c.Hostname)
			return nil
		}
		last = err
		a.Log.Warn("jonction refusée par un contrôleur", "contrôleur", c.Hostname, "err", err)
	}
	return fmt.Errorf("jonction au domaine : %w", last)
}

// Sync reports the server's state (the last policy applied and the last
// failure) and applies the policy received.
func (a *Agent) Sync(ctx context.Context) (int, error) { return a.sync(ctx, true) }

func (a *Agent) sync(ctx context.Context, apply bool) (int, error) {
	req := agentproto.SyncRequest{Facts: a.Facts(), AppliedRevision: a.applied, Error: a.lastError}
	var resp agentproto.SyncResponse
	if err := a.call(ctx, "/agent/sync", true, req, &resp); err != nil {
		return 0, err
	}
	if !apply || !a.state.Joined {
		return resp.Interval, nil
	}
	changed := resp.Policy.Revision != a.state.Policy.Revision
	a.state.Policy = resp.Policy
	if changed {
		if err := a.saveState(); err != nil {
			return resp.Interval, err
		}
	}
	if err := a.Apply(ctx, resp.Policy, false); err != nil {
		a.lastError = err.Error()
		a.Log.Error("politique non appliquée", "révision", resp.Policy.Revision, "err", err)
		return resp.Interval, nil
	}
	if changed || a.applied != resp.Policy.Revision {
		a.Log.Info("politique appliquée", "révision", resp.Policy.Revision,
			"connexion", strings.Join(resp.Policy.LoginGroups, ", "), "noms_courts", resp.Policy.ShortNames)
	}
	a.lastError, a.applied = "", resp.Policy.Revision
	return resp.Interval, nil
}

// RunLoop syncs until ctx ends.
func (a *Agent) RunLoop(ctx context.Context) {
	for {
		if err := a.LoadState(); err == nil && a.state.Joined {
			break
		} else if !errors.Is(err, ErrNotEnrolled) && err != nil {
			a.Log.Error("état illisible", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
	a.Log.Info("synchronisation avec LibreDS", "console", a.state.URL, "ordinateur", a.state.Computer)
	for {
		interval, err := a.Sync(ctx)
		var ae *APIError
		switch {
		case errors.As(err, &ae) && ae.Status == http.StatusUnauthorized:
			a.Log.Error("la console refuse ce serveur : a-t-il été supprimé dans Appareils ?")
			interval = 600
		case err != nil:
			a.Log.Warn("synchronisation impossible", "err", err)
		}
		if interval < 10 {
			interval = agentproto.SyncInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(interval) * time.Second):
		}
	}
}
