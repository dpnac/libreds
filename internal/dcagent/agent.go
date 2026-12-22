package dcagent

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
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/lapsclient"
)

// State is what enrollment leaves on disk (state.json, mode 0600).
type State struct {
	URL          string `json:"url"`
	CAFile       string `json:"ca_file,omitempty"`
	ControllerID string `json:"controller_id"`
	Role         string `json:"role"`
	Secret       string `json:"secret"`
	// Sysvol is set on a replica once SYSVOL pulls are configured.
	Sysvol *SysvolConfig `json:"sysvol,omitempty"`
	// SysvolSource is set on the primary once it serves SYSVOL.
	SysvolSource *SysvolSourceConfig `json:"sysvol_source,omitempty"`
	// LAPSPending is a root password not acknowledged by the console yet;
	// LAPSDone the last change asked (its nonce).
	LAPSPending *lapsclient.Pending `json:"laps_pending,omitempty"`
	LAPSDone    string              `json:"laps_done,omitempty"`
	// RADIUSRemoved are the links of Debian's FreeRADIUS configuration the
	// companion removed (path in its directory → target), put back when
	// RADIUS is turned off.
	RADIUSRemoved map[string]string `json:"radius_removed,omitempty"`
}

// SysvolConfig drives the periodic SYSVOL pull on a replica.
type SysvolConfig struct {
	PrimaryAddress  string `json:"primary_address"`
	IntervalSeconds int    `json:"interval_seconds"`
	// TLS: through the primary companion's TLS tunnel (sysvoltls.go).
	TLS bool `json:"tls,omitempty"`
}

// SysvolSourceConfig is how the primary serves SYSVOL (the secret stays
// in rsyncd.secrets).
type SysvolSourceConfig struct {
	Replicas []string `json:"replicas"`
	TLS      bool     `json:"tls,omitempty"`
}

// Agent is the companion.
type Agent struct {
	Paths   Paths
	Version string
	Log     *slog.Logger

	runner Runner
	// lastUpdate is the update status last seen (updateChanged).
	lastUpdate string
	hostname   func() (string, error)
	addresses  func() []string
	prefixes   func() []netip.Prefix
	ldapsPort  string
	// sysvolRetry spaces the attempts of a replica's first SYSVOL copy,
	// sent while the primary may still be opening its share.
	sysvolRetry time.Duration
	// sysvolProxy serves SYSVOL through TLS on the primary; sysvolHelper
	// is this program, run by rsync on a replica (sysvol-connect), and
	// sysvolPort the port it connects to.
	sysvolProxy  *sysvolProxy
	sysvolHelper string
	sysvolPort   string
	// ctx is Run's: what outlives a job (the SYSVOL listener).
	ctx    context.Context //nolint:containedctx // see above.
	client *http.Client
	state  State

	mu     sync.Mutex
	sysvol *dcproto.SysvolStatus
	// policyErr is the last error applying the console's policy, reported
	// with the health.
	policyErr string
	// policyDown is when the console stopped answering the policy
	// requests (zero while it answers).
	policyDown time.Time
	now        func() time.Time

	// setRootPassword changes root's password (LAPS); lapsClient answers
	// the console's requests (see laps).
	setRootPassword lapsclient.Setter
	lapsClient      *lapsclient.Client

	// RADIUS (radius.go): state, ports of the virtual server, helper
	// binary; tests replace restarting and stopping FreeRADIUS and
	// ntlm_auth.
	radius        radiusRuntime
	radiusPorts   [2]int
	radiusHelper  string
	radiusRestart func(ctx context.Context) error
	radiusStop    func(ctx context.Context) error
	ntlmAuth      func(ctx context.Context, input string) (string, error)

	// TACACS+ (tacacs.go): server state and listen address (":49" when
	// empty).
	tacacs     tacacsRuntime
	tacacsAddr string

	// Smart card logon (smartcard.go); tests replace restarting Samba.
	pkinit       pkinitRuntime
	sambaRestart func(ctx context.Context) error

	// Directory backups (backup.go).
	backup backupRuntime
}

// New returns an Agent using the real system.
func New(paths Paths, version string, log *slog.Logger) *Agent {
	helper, err := os.Executable()
	if err != nil {
		helper = "/usr/bin/libreds-dc"
	}
	return &Agent{Paths: paths, Version: version, Log: log, runner: ExecRunner{}, hostname: os.Hostname, addresses: localAddresses, prefixes: localPrefixes, ldapsPort: "636", sysvolRetry: 15 * time.Second, now: time.Now, setRootPassword: chpasswdRoot, radiusPorts: [2]int{1812, 1813},
		sysvolProxy:  newSysvolProxy(fmt.Sprintf(":%d", dcproto.SysvolPort), fmt.Sprintf("127.0.0.1:%d", dcproto.SysvolLocalPort)),
		sysvolHelper: helper, sysvolPort: strconv.Itoa(dcproto.SysvolPort)}
}

func (a *Agent) statePath() string { return filepath.Join(a.Paths.StateDir, "state.json") }

// LoadState reads state.json.
func (a *Agent) LoadState() error {
	data, err := os.ReadFile(a.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotEnrolled
	}
	if err != nil {
		return fmt.Errorf("read state: %w", err)
	}
	if err := json.Unmarshal(data, &a.state); err != nil {
		return fmt.Errorf("parse %s: %w", a.statePath(), err)
	}
	return a.initClient()
}

func (a *Agent) saveState() error {
	// The secret is meant to be saved: state.json is root-only (0600).
	data, err := json.MarshalIndent(a.state, "", "  ") //nolint:gosec // G117, see above.
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	return writeFile(a.statePath(), data, 0o600)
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

// apiError is an error body from the server.
type apiError struct {
	Status  int
	Code    string
	Message string
}

func (e *apiError) Error() string { return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message) }

// call POSTs body to the API and decodes the response into out (if any).
// It returns false when the server answered 204.
func (a *Agent) call(ctx context.Context, path string, auth bool, body, out any) (bool, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return false, fmt.Errorf("marshal request: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	u := strings.TrimSuffix(a.state.URL, "/") + "/api/v1" + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, rd)
	if err != nil {
		return false, fmt.Errorf("build request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "libreds-dc/"+a.Version)
	if auth {
		req.Header.Set("Authorization", "Bearer "+a.state.Secret)
	}
	res, err := a.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("POST %s: %w", path, err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if res.StatusCode == http.StatusNoContent {
		return false, nil
	}
	if res.StatusCode >= 300 {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		return false, &apiError{Status: res.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return false, fmt.Errorf("decode %s response: %w", path, err)
		}
	}
	return true, nil
}

// ErrNotEnrolled means the companion has no state yet.
var ErrNotEnrolled = errors.New("not enrolled: run \"libreds-dc enroll --url URL --token TOKEN\"")

// EnrollLocal enrolls with the one-time file the console leaves when its
// setup wizard declares this machine as a controller, then deletes it.
// It returns ErrNotEnrolled when there is no such file.
func (a *Agent) EnrollLocal(ctx context.Context, path string) error {
	data, err := os.ReadFile(path) //nolint:gosec // fixed path under the console's data directory.
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotEnrolled
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	var le dcproto.LocalEnrollment
	if err := json.Unmarshal(data, &le); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	caFile := ""
	if le.CAFile != "" {
		ca, err := os.ReadFile(le.CAFile)
		if err != nil {
			return fmt.Errorf("read the console CA: %w", err)
		}
		caFile = filepath.Join(a.Paths.StateDir, ConsoleCAFile)
		if err := writeFile(caFile, ca, 0o644); err != nil {
			return err
		}
	}
	resp, err := a.Enroll(ctx, le.URL, le.Token, caFile, "")
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) || strings.Contains(err.Error(), "jeton") {
			_ = os.Remove(path) // refused for good: do not retry forever
		}
		return fmt.Errorf("local enrollment: %w", err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		a.Log.Warn("local enrollment file not deleted", "path", path, "err", err)
	}
	a.Log.Info("enrolled with the local console", "role", resp.Role, "url", le.URL)
	return nil
}

// ConsoleCAFile is where a CA pinned by fingerprint is saved.
const ConsoleCAFile = "console-ca.crt"

// Enroll exchanges a token for the companion secret and saves the state.
// caSHA256, when set, pins the console's CA: the certificate in the chain
// the console presents whose SHA-256 matches is saved and trusted.
func (a *Agent) Enroll(ctx context.Context, url, token, caFile, caSHA256 string) (dcproto.EnrollResponse, error) {
	url, err := dcproto.ConsoleURL(url)
	if err != nil {
		return dcproto.EnrollResponse{}, err //nolint:wrapcheck // explicit.
	}
	if caSHA256 != "" {
		if caFile != "" {
			return dcproto.EnrollResponse{}, errors.New("--ca-file and --ca-sha256 cannot be combined")
		}
		pemCA, err := dcproto.FetchCA(ctx, url, caSHA256)
		if err != nil {
			return dcproto.EnrollResponse{}, err
		}
		caFile = filepath.Join(a.Paths.StateDir, ConsoleCAFile)
		if err := writeFile(caFile, pemCA, 0o644); err != nil {
			return dcproto.EnrollResponse{}, err
		}
	}
	a.state = State{URL: url, CAFile: caFile}
	if err := a.initClient(); err != nil {
		return dcproto.EnrollResponse{}, err
	}
	host, err := a.hostname()
	if err != nil {
		return dcproto.EnrollResponse{}, fmt.Errorf("host name: %w", err)
	}
	var resp dcproto.EnrollResponse
	if _, err := a.call(ctx, "/dc/enroll", false, dcproto.EnrollRequest{Token: token, Hostname: host, Facts: a.facts(ctx)}, &resp); err != nil {
		var ae *apiError
		if errors.As(err, &ae) {
			switch ae.Code {
			case "invalid_token":
				return resp, errors.New("jeton d'enrôlement invalide ou expiré : générez-en un nouveau dans la console")
			case "hostname_mismatch":
				return resp, fmt.Errorf("ce jeton est destiné à un autre contrôleur (nom d'hôte de cette machine : %s)", host)
			}
		}
		return resp, err
	}
	a.state.ControllerID, a.state.Role, a.state.Secret = resp.ControllerID, resp.Role, resp.Secret
	return resp, a.saveState()
}

// facts describes the host.
func (a *Agent) facts(ctx context.Context) dcproto.Facts {
	f := dcproto.Facts{Arch: runtime.GOARCH, Companion: a.Version, BindRevision: dcproto.BindRevision, SysvolTLS: true}
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				f.OS = strings.Trim(v, `"`)
			}
		}
	}
	if out, err := a.runner.Run(ctx, nil, "uname", "-r"); err == nil {
		f.Kernel = strings.TrimSpace(out)
	}
	if out, err := a.runner.Run(ctx, nil, "dpkg-query", "-W", "-f=${Version}", "libreds"); err == nil {
		f.Console = strings.TrimSpace(out)
	}
	if out, err := a.runner.Run(ctx, nil, "samba", "--version"); err == nil {
		f.SambaVersion = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "Version "))
	}
	f.Addresses = localAddresses()
	f.Provisioned = a.provisionedRealm(ctx)
	f.ConsoleNames = consoleNames(filepath.Dir(a.Paths.ConsoleTLSDir))
	return f
}

// Run polls for jobs and reports health until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	a.Log.Info("libreds-dc started", "version", a.Version, "url", a.state.URL, "role", a.state.Role)
	a.ctx = ctx
	a.resumeTACACS()
	go func() {
		if err := a.ServeRADIUS(ctx); err != nil {
			a.Log.Error("RADIUS helper socket unavailable", "err", err)
		}
	}()
	poll := time.NewTicker(5 * time.Second)
	defer poll.Stop()
	nextHealth := time.Now()
	nextPolicy := time.Now()
	var nextSysvol time.Time
	backoff := time.Duration(0)
	for {
		if backoff > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(backoff):
			}
		}
		if err := a.pollOnce(ctx); err != nil {
			var ae *apiError
			if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
				a.Log.Error("the server no longer knows this companion: enroll again", "err", err)
			} else {
				a.Log.Warn("poll failed", "err", err)
			}
			backoff = min(max(2*backoff, 5*time.Second), 5*time.Minute)
		} else {
			backoff = 0
		}
		if time.Now().After(nextPolicy) {
			// The primary serves SYSVOL through TLS (again after a restart,
			// or once the port is free).
			if err := a.serveSysvolTLS(ctx); err != nil {
				a.Log.Warn("SYSVOL TLS not served", "err", err)
			}
			if a.notePolicy(a.syncPolicy(ctx)) {
				// The reported error is gone: say so now, not in two minutes.
				nextHealth = time.Now()
			}
			nextPolicy = time.Now().Add(time.Minute)
		}
		if time.Now().After(nextHealth) {
			if err := a.reportHealth(ctx); err != nil {
				a.Log.Warn("health report failed", "err", err)
			}
			nextHealth = time.Now().Add(2 * time.Minute)
		}
		if a.updateChanged() {
			// An update ended (or started): the console follows it.
			nextHealth = time.Now()
		}
		if a.state.Sysvol != nil && time.Now().After(nextSysvol) {
			if err := a.pullSysvol(ctx, nil); err != nil {
				a.Log.Warn("SYSVOL pull failed", "err", err)
			}
			nextSysvol = time.Now().Add(time.Duration(max(a.state.Sysvol.IntervalSeconds, 60)) * time.Second)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-poll.C:
		}
	}
}

// pollOnce takes at most one job and runs it.
func (a *Agent) pollOnce(ctx context.Context) error {
	var job dcproto.Job
	got, err := a.call(ctx, "/dc/poll", true, nil, &job)
	if err != nil || !got {
		return err
	}
	a.Log.Info("job received", "id", job.ID, "kind", job.Kind)
	res := a.runJob(ctx, job)
	if res.OK {
		a.Log.Info("job done", "id", job.ID, "kind", job.Kind)
	} else {
		a.Log.Error("job failed", "id", job.ID, "kind", job.Kind, "err", res.Error)
	}
	// Report even if ctx was cancelled meanwhile.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_, err = a.call(rctx, fmt.Sprintf("/dc/jobs/%d/result", job.ID), true, res, nil)
	if err == nil {
		// Health right away, so the console reflects the change.
		_ = a.reportHealth(rctx)
	}
	return err
}

func (a *Agent) runJob(ctx context.Context, job dcproto.Job) (res dcproto.JobResult) {
	l := &log{}
	defer func() {
		if r := recover(); r != nil {
			res = dcproto.JobResult{Error: fmt.Sprintf("erreur interne : %v", r)}
		}
		res.Output = l.String()
	}()
	jctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	var err error
	switch job.Kind {
	case dcproto.JobProvision:
		var p dcproto.ProvisionPayload
		if err = json.Unmarshal(job.Payload, &p); err == nil {
			l.secrets = append(l.secrets, p.AdminPassword)
			res.CACert, err = a.provision(jctx, l, p)
		}
	case dcproto.JobJoin:
		var p dcproto.JoinPayload
		if err = json.Unmarshal(job.Payload, &p); err == nil {
			l.secrets = append(l.secrets, p.Password)
			res.CACert, err = a.join(jctx, l, p)
		}
	case dcproto.JobSysvolSource:
		var p dcproto.SysvolSourcePayload
		if err = json.Unmarshal(job.Payload, &p); err == nil {
			l.secrets = append(l.secrets, p.Secret)
			err = a.sysvolSource(jctx, l, p)
		}
	case dcproto.JobSysvolTarget:
		var p dcproto.SysvolTargetPayload
		if err = json.Unmarshal(job.Payload, &p); err == nil {
			l.secrets = append(l.secrets, p.Secret)
			err = a.sysvolTarget(jctx, l, p)
		}
	case dcproto.JobBindAddress:
		var p dcproto.BindPayload
		if err = json.Unmarshal(job.Payload, &p); err == nil {
			err = a.bindAddress(jctx, l, p)
		}
	case dcproto.JobConsoleCerts:
		var p dcproto.ConsoleCertsPayload
		if err = json.Unmarshal(job.Payload, &p); err == nil {
			for _, c := range p.Certs {
				l.secrets = append(l.secrets, c.KeyPEM)
			}
			err = a.consoleCerts(l, p)
		}
	case dcproto.JobReplicate:
		var p dcproto.ReplicatePayload
		if err = json.Unmarshal(job.Payload, &p); err == nil {
			err = a.replicate(jctx, l, p)
		}
	case dcproto.JobFSMOTransfer:
		err = a.transferFSMO(jctx, l)
	case dcproto.JobUpdate:
		var p dcproto.UpdatePayload
		if err = json.Unmarshal(job.Payload, &p); err == nil {
			err = a.startUpdate(jctx, l, p)
		}
	default:
		err = fmt.Errorf("type de tâche inconnu : %s (mettez libreds-dc à jour)", job.Kind)
	}
	if err != nil {
		l.printf("ÉCHEC : %v", err)
		return dcproto.JobResult{Error: l.redact(err.Error())}
	}
	l.printf("terminé")
	return dcproto.JobResult{OK: true, CACert: res.CACert}
}
