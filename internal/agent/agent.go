// Package agent is the platform-independent part of libreds-agent: it
// enrolls the computer with a token from the console, keeps its state and
// syncs the policy every minute. What touches the system (joining the
// domain, applying the policy) is a System: Linux (internal/linuxagent)
// or Windows (internal/winagent).
package agent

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
	"path/filepath"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/lapsclient"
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
	// ConsoleDNS resolves the console's name when the system cannot
	// (join --dns: a controller, before the agent sends the domain to them).
	ConsoleDNS string `json:"console_dns,omitempty"`
	// Policy is the last policy received.
	Policy agentproto.Policy `json:"policy"`
	// JoinedAt is when the domain join succeeded (Windows: a restart
	// after it completes the join).
	JoinedAt time.Time `json:"joined_at,omitzero"`
	// Managed lists, per local group, the members the agent added (it
	// removes only those).
	Managed map[string][]string `json:"managed,omitempty"`
	// PasswordRotated: the machine password set at the join was
	// replaced (Windows).
	PasswordRotated bool `json:"password_rotated,omitempty"`
	// LAPSPending is a local administrator password not acknowledged by
	// the console yet; LAPSDone the last change asked (its nonce).
	LAPSPending *LAPSPending `json:"laps_pending,omitempty"`
	LAPSDone    string       `json:"laps_done,omitempty"`
	// UpdateAcked is the last self-update report the console stored.
	UpdateAcked string `json:"update_acked,omitempty"`
}

// System is what differs between platforms.
type System interface {
	// Facts describe the computer (AgentVersion is set by the agent).
	Facts(st *State) agentproto.Facts
	// Join prepares the computer (DNS, time) and joins the domain with
	// st.Computer and st.OneTimePassword.
	Join(ctx context.Context, st *State, o JoinOptions) error
	// Apply applies a policy; first is the run right after the join.
	Apply(ctx context.Context, st *State, p agentproto.Policy, first bool) error
	// ProtectDir restricts the state directory to administrators.
	ProtectDir(dir string) error
}

// Agent is libreds-agent.
type Agent struct {
	StateDir string
	Version  string
	Log      *slog.Logger
	System   System

	state  State
	client *http.Client
	// applied is the policy revision applied since the agent started,
	// lastError the last failure, both reported at the next sync.
	applied   string
	lastError string
	// lapsClient answers the console's LAPS requests (see laps).
	lapsClient *lapsclient.Client
}

func (a *Agent) statePath() string { return filepath.Join(a.StateDir, "state.json") }

// ErrRestartRequired means the domain join completes at the next start
// (Windows). The console matches the start of its text.
var ErrRestartRequired = errors.New(agentproto.RestartRequired)

// ErrNotEnrolled means the agent has no state yet.
var ErrNotEnrolled = errors.New("cet ordinateur n'est pas inscrit : lancez « libreds-agent join --url URL --token JETON »")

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
	s.Secret, s.OneTimePassword, s.LAPSPending = "", "", nil
	return s
}

func (a *Agent) saveState() error {
	// The secret is meant to be saved: state.json is root-only (0600).
	data, err := json.MarshalIndent(a.state, "", "  ") //nolint:gosec // G117, see above.
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	if err := a.mkStateDir(); err != nil {
		return err
	}
	return WriteAtomic(a.statePath(), data, 0o600)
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
	if a.state.ConsoleDNS != "" {
		dial, err := dcproto.FallbackDial(a.state.ConsoleDNS)
		if err != nil {
			return err //nolint:wrapcheck // explicit.
		}
		tr.DialContext = dial
	}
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
	// DNS is a DNS server (a controller's address) that resolves the
	// console's name when the system does not yet.
	DNS string
}

// StateDirCreator is a System that creates the state directory itself,
// protected from the start (Windows: ProgramData lets any user create a
// folder there first).
type StateDirCreator interface {
	CreateStateDir(dir string) error
}

func (a *Agent) mkStateDir() error {
	if c, ok := a.System.(StateDirCreator); ok {
		return c.CreateStateDir(a.StateDir) //nolint:wrapcheck // wrapped by the system.
	}
	if err := os.MkdirAll(a.StateDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", a.StateDir, err)
	}
	return a.System.ProtectDir(a.StateDir)
}

// Join enrolls the computer with a token, joins it to the domain and
// applies the policy. When an earlier join enrolled but failed to join,
// it resumes without a token.
func (a *Agent) Join(ctx context.Context, o JoinOptions) error {
	err := a.LoadState()
	switch {
	case err == nil && a.state.Joined:
		return fmt.Errorf("cet ordinateur est déjà joint au domaine ; supprimez-le dans la console puis %s pour le réinscrire", a.statePath())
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
	if err := a.System.Join(ctx, &a.state, o); err != nil {
		return a.report(ctx, err)
	}
	a.state.Joined, a.state.OneTimePassword, a.state.JoinedAt = true, "", time.Now().UTC()
	if err := a.saveState(); err != nil {
		return err
	}
	if err := a.System.Apply(ctx, &a.state, p, true); err != nil {
		return a.report(ctx, err)
	}
	a.applied = p.Revision
	if _, err := a.Sync(ctx); err != nil {
		a.Log.Warn("première synchronisation", "err", err)
	}
	return nil
}

func (a *Agent) enroll(ctx context.Context, o JoinOptions) error {
	url, err := dcproto.ConsoleURL(o.URL)
	if err != nil {
		return err //nolint:wrapcheck // explicit.
	}
	if o.Token == "" {
		return errors.New("--token est requis")
	}
	if err := a.mkStateDir(); err != nil {
		return err
	}
	var dial dcproto.DialFunc
	if o.DNS != "" {
		var err error
		if dial, err = dcproto.FallbackDial(o.DNS); err != nil {
			return err //nolint:wrapcheck // explicit.
		}
	}
	caFile := o.CAFile
	if o.CASHA256 != "" {
		if caFile != "" {
			return errors.New("--ca-file et --ca-sha256 ne peuvent pas être combinés")
		}
		pemCA, err := dcproto.FetchCAWith(ctx, url, o.CASHA256, dial)
		if err != nil {
			return err //nolint:wrapcheck // already explicit.
		}
		caFile = filepath.Join(a.StateDir, "console-ca.crt")
		if err := WriteAtomic(caFile, pemCA, 0o644); err != nil {
			return err
		}
	}
	a.state = State{URL: url, CAFile: caFile, ConsoleDNS: o.DNS}
	if err := a.initClient(); err != nil {
		return err
	}
	var resp agentproto.EnrollResponse
	err = a.call(ctx, "/agent/enroll", false, agentproto.EnrollRequest{Token: o.Token, Facts: a.Facts()}, &resp)
	var ae *APIError
	if errors.As(err, &ae) {
		switch ae.Code {
		case "invalid_token":
			return errors.New("jeton d'enrôlement invalide, expiré ou déjà utilisé : créez-en un dans la console (Appareils)")
		case "device_exists":
			return errors.New("un ordinateur de ce nom est déjà inscrit : supprimez-le dans la console (Appareils) avant de le réinscrire")
		case "computer_exists":
			return errors.New("l'annuaire a déjà un compte d'ordinateur de ce nom : supprimez-le ou renommez cet ordinateur")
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
	a.Log.Info("ordinateur inscrit dans LibreDS", "ordinateur", resp.ComputerName, "domaine", resp.Policy.Domain.Name)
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

// Facts describe the computer.
func (a *Agent) Facts() agentproto.Facts {
	f := a.System.Facts(&a.state)
	f.AgentVersion = a.Version
	f.Features = a.laps().Features()
	if k, ok := a.System.(SSHKeysSystem); ok && k.WritesSSHKeys() {
		f.Features = append(f.Features, agentproto.FeatureSSHKeys)
	}
	if e, ok := a.System.(ElevationSystem); ok && e.AppliesElevations() {
		f.Features = append(f.Features, agentproto.FeatureElevation)
	}
	if _, ok := a.updateSystem(); ok {
		f.Features = append(f.Features, agentproto.FeatureSelfUpdate)
	}
	if f.Addresses == nil {
		f.Addresses = []string{}
	}
	return f
}

// Sync reports the computer's state (the last policy applied and the last
// failure) and applies the policy received.
func (a *Agent) Sync(ctx context.Context) (int, error) { return a.sync(ctx, true) }

func (a *Agent) sync(ctx context.Context, apply bool) (int, error) {
	req := agentproto.SyncRequest{Facts: a.Facts(), AppliedRevision: a.applied, Error: a.lastError}
	if a.state.Joined {
		req.LAPS = a.laps().Report(ctx)
	}
	req.SSHHost = a.sshHost()
	req.Update = a.updateReport()
	var resp agentproto.SyncResponse
	if err := a.call(ctx, "/agent/sync", true, req, &resp); err != nil {
		return 0, err
	}
	a.laps().Ack(resp.LAPSAck)
	a.ackUpdate(resp.UpdateAck)
	a.installSSHHostCertificate(ctx, resp.SSHHostCertificate)
	if !apply || !a.state.Joined {
		return resp.Interval, nil
	}
	// A new local administrator password is reported at once.
	if a.laps().Rotate(ctx, resp.LAPS) {
		if _, err := a.sync(ctx, false); err != nil {
			a.Log.Warn("nouveau mot de passe de l'administrateur local non transmis, nouvel essai à la prochaine synchronisation", "err", err)
		}
	}
	// A newer version of the agent, when the console asks.
	a.startUpdate(ctx, resp.Update)
	changed := resp.Policy.Revision != a.state.Policy.Revision
	a.state.Policy = resp.Policy
	managed := fmt.Sprint(a.state.Managed, a.state.PasswordRotated)
	defer func() {
		// Apply may have changed what the agent manages.
		if fmt.Sprint(a.state.Managed, a.state.PasswordRotated) != managed {
			if err := a.saveState(); err != nil {
				a.Log.Error("état non enregistré", "err", err)
			}
		}
	}()
	if changed {
		if err := a.saveState(); err != nil {
			return resp.Interval, err
		}
	}
	if err := a.System.Apply(ctx, &a.state, resp.Policy, false); err != nil {
		switch {
		case errors.Is(err, ErrRestartRequired):
			// Expected until the restart that completes the join: said once.
			if a.lastError != err.Error() {
				a.Log.Info("règles appliquées après le redémarrage de l'ordinateur", "révision", resp.Policy.Revision) //nolint:misspell // French.
			}
		default:
			a.Log.Error("politique non appliquée", "révision", resp.Policy.Revision, "err", err)
		}
		a.lastError = err.Error()
		return resp.Interval, nil
	}
	if changed || a.applied != resp.Policy.Revision {
		a.Log.Info("politique appliquée", "révision", resp.Policy.Revision,
			"connexion", strings.Join(resp.Policy.LoginGroups, ", "), "noms_courts", resp.Policy.ShortNames)
	}
	a.lastError, a.applied = "", resp.Policy.Revision
	// The SSH authority was just enabled: the host certificate at once.
	if req.SSHHost == nil && a.sshHost() != nil {
		if _, err := a.sync(ctx, false); err != nil {
			a.Log.Warn("certificat d'hôte SSH non demandé, nouvel essai à la prochaine synchronisation", "err", err)
		}
	}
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
			a.Log.Error("la console refuse cet ordinateur : a-t-il été supprimé dans Appareils ?")
			interval = 600
		case err != nil:
			a.Log.Warn("synchronisation impossible", "err", err)
		}
		if err != nil {
			// The elevations end on time without the console.
			a.expireElevations(ctx)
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

// WriteAtomic writes data to path through a temporary file.
func WriteAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	// WriteFile keeps the mode of an existing file and applies the umask.
	if err := os.Chmod(tmp, mode); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename %s: %w", path, err)
	}
	return nil
}
