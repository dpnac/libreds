// Package dc manages the domain controllers on the server side: enrollment
// of the libreds-dc companion, the jobs it pulls (provision, join, SYSVOL),
// its health reports, and the directory credentials that result.
package dc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/endpoints"
	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/samba"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/tasks"
)

// Controller statuses.
const (
	StatusPlanned    = "planned"    // entered in the wizard
	StatusEnrolled   = "enrolled"   // companion enrolled, nothing installed
	StatusInstalling = "installing" // provision or join running
	StatusActive     = "active"
	StatusFailed     = "failed"
)

// TaskBootstrap is the server task that lays out the directory after the
// domain is provisioned.
const TaskBootstrap = "directory.bootstrap"

// ServiceAccount is the account LibreDS binds with.
const ServiceAccount = "libreds-svc"

// EnrollTTL is how long an enrollment token stays valid.
const EnrollTTL = 24 * time.Hour

// Errors.
var (
	ErrNotFound         = errors.New("domain controller not found")
	ErrInvalidToken     = errors.New("invalid or expired enrollment token")
	ErrHostnameMismatch = errors.New("host name does not match the controller")
	ErrUnauthorized     = errors.New("unknown companion secret")
	ErrState            = errors.New("operation not allowed in the controller's current state")
	ErrPrimaryNotReady  = errors.New("the primary controller is not active yet")
	ErrNotReady         = errors.New("the directory is not installed yet")
	ErrNoAdminPassword  = errors.New("the Administrator password was already shown")
	ErrAlreadyInstalled = errors.New("a domain is already installed on this host")
)

// Job is a companion job as shown in the console (payloads stay sealed).
type Job struct {
	ID         int64      `json:"id"`
	Kind       string     `json:"kind"`
	Status     string     `json:"status"`
	Output     string     `json:"output"`
	Error      string     `json:"error,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// Controller is a domain controller.
type Controller struct {
	ID              string         `json:"id"`
	Role            string         `json:"role"`
	Hostname        string         `json:"hostname"`
	Address         string         `json:"address"`
	Status          string         `json:"status"`
	Error           string         `json:"error,omitempty"`
	EnrolledAt      *time.Time     `json:"enrolled_at,omitempty"`
	LastSeenAt      *time.Time     `json:"last_seen_at,omitempty"`
	EnrollExpiresAt *time.Time     `json:"enroll_expires_at,omitempty"`
	Facts           dcproto.Facts  `json:"facts"`
	Health          dcproto.Health `json:"health"`
	HasCACert       bool           `json:"has_ca_cert"`
	// SeenAddress is where the companion reaches the console from, when
	// it is not Address (NAT).
	SeenAddress string `json:"seen_address,omitempty"`
	// AutoInstall: provision or join as soon as the companion enrolls.
	AutoInstall bool  `json:"auto_install"`
	Jobs        []Job `json:"jobs"`

	// TLSGeneration is the set of public certificates installed for the
	// console on the controller's host (see endpoints).
	TLSGeneration int64 `json:"tls_generation"`

	// VersionState situates the packages of the host (companion, console)
	// against the console answering: current, outdated or ahead; set by
	// the API, empty when unknown.
	VersionState string `json:"version_state,omitempty"`

	caCert     string
	sambaBound bool // Samba limited to Address (bind_address job done)
}

// AuditView is the controller as recorded in audit.
func (c Controller) AuditView() map[string]any {
	return map[string]any{"role": c.Role, "hostname": c.Hostname, "address": c.Address, "status": c.Status}
}

// Service implements the controller operations.
type Service struct {
	pool  *pgxpool.Pool
	box   *secretbox.Box
	queue *tasks.Queue
	now   func() time.Time

	// issue signs a console certificate with the internal CA (automatic
	// TLS on the primary only); nil otherwise.
	issue ConsoleIssuer
	// reserved are names a replica's console never gets a certificate
	// for: the primary console's own (lower case).
	reserved []string
	// issued remembers, per controller, the names of the last console
	// certificate installed and when.
	issuedMu sync.Mutex
	issued   map[string]issuedState
}

// ConsoleIssuer signs a console certificate for names.
type ConsoleIssuer func(names []string) (dcproto.IssuedConsoleCert, error)

type issuedState struct {
	names string
	at    time.Time
}

// consoleCertRenewal is how often a console certificate is issued again
// (valid 397 days).
const consoleCertRenewal = 30 * 24 * time.Hour

// SetConsoleIssuer lets the controllers' consoles present a certificate
// of the internal CA (see dcproto.ConsoleCertsPayload.Console).
// reserved lists names of the primary console that no other controller
// may get a certificate for.
func (s *Service) SetConsoleIssuer(f ConsoleIssuer, reserved ...string) {
	s.issue = f
	s.reserved = nil
	for _, n := range reserved {
		n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		if n != "" && n != "localhost" {
			if ip, err := netip.ParseAddr(n); err == nil && ip.IsLoopback() {
				continue
			}
			s.reserved = append(s.reserved, n)
		}
	}
}

// NewService returns a Service.
func NewService(pool *pgxpool.Pool, box *secretbox.Box, queue *tasks.Queue) *Service {
	return &Service{pool: pool, box: box, queue: queue, now: time.Now}
}

func hash(tok string) []byte {
	s := sha256.Sum256([]byte(tok))
	return s[:]
}

func newSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

const controllerColumns = `id, role, hostname, host(address), status, error, enrolled_at, last_seen_at,
CASE WHEN enroll_expires_at > now() THEN enroll_expires_at END, facts, health, ca_cert, auto_install, samba_bound,
COALESCE(host(seen_address), ''), tls_generation`

func scanController(r pgx.Row) (Controller, error) {
	var c Controller
	var facts, health []byte
	err := r.Scan(&c.ID, &c.Role, &c.Hostname, &c.Address, &c.Status, &c.Error, &c.EnrolledAt, &c.LastSeenAt,
		&c.EnrollExpiresAt, &facts, &health, &c.caCert, &c.AutoInstall, &c.sambaBound, &c.SeenAddress, &c.TLSGeneration)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrNotFound
	}
	if err != nil {
		return c, fmt.Errorf("scan domain controller: %w", err)
	}
	_ = json.Unmarshal(facts, &c.Facts)
	_ = json.Unmarshal(health, &c.Health)
	c.HasCACert = c.caCert != ""
	if c.SeenAddress == c.Address {
		c.SeenAddress = ""
	}
	c.Jobs = []Job{}
	return c, nil
}

// List returns the controllers, primary first, with their recent jobs.
func (s *Service) List(ctx context.Context) ([]Controller, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+controllerColumns+` FROM domain_controllers ORDER BY role <> 'primary', hostname`)
	if err != nil {
		return nil, fmt.Errorf("list domain controllers: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Controller, error) { return scanController(r) })
	if err != nil {
		return nil, err //nolint:wrapcheck // scanController wraps.
	}
	for i := range out {
		if out[i].Jobs, err = s.jobs(ctx, s.pool, out[i].ID, 10); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Get returns one controller.
func (s *Service) Get(ctx context.Context, id string) (Controller, error) {
	return s.get(ctx, s.pool, id)
}

func (s *Service) get(ctx context.Context, q db.Querier, id string) (Controller, error) {
	if !validUUID(id) {
		return Controller{}, ErrNotFound
	}
	c, err := scanController(q.QueryRow(ctx, `SELECT `+controllerColumns+` FROM domain_controllers WHERE id = $1`, id))
	if err != nil {
		return c, err
	}
	c.Jobs, err = s.jobs(ctx, q, id, 10)
	return c, err
}

func (s *Service) jobs(ctx context.Context, q db.Querier, id string, limit int) ([]Job, error) {
	rows, err := q.Query(ctx, `
SELECT id, kind, status, output, error, created_at, started_at, finished_at
FROM dc_jobs WHERE controller_id = $1 ORDER BY id DESC LIMIT $2`, id, limit)
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Job, error) {
		var j Job
		err := r.Scan(&j.ID, &j.Kind, &j.Status, &j.Output, &j.Error, &j.CreatedAt, &j.StartedAt, &j.FinishedAt)
		return j, err //nolint:wrapcheck // wrapped below.
	})
	if err != nil {
		return nil, fmt.Errorf("scan jobs: %w", err)
	}
	return out, nil
}

func validUUID(s string) bool {
	return len(s) == 36 && strings.Count(s, "-") == 4
}

// AddReplica declares a new replica controller, after the setup wizard.
// Field errors (org.FieldErrors) use the keys hostname and address.
func (s *Service) AddReplica(ctx context.Context, hostname, address string) (Controller, error) {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	fe := org.FieldErrors{}
	if !org.ValidHostname(hostname) {
		fe["hostname"] = "invalid"
	}
	addr, ok := org.ControllerAddress(strings.TrimSpace(address))
	if !ok {
		fe["address"] = "invalid"
	}
	if len(fe) > 0 {
		return Controller{}, fe
	}
	var c Controller
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx, `
INSERT INTO domain_controllers (role, hostname, address) VALUES ('replica', $1, $2) RETURNING id`,
			hostname, addr.String()).Scan(&id)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			if strings.Contains(pgErr.ConstraintName, "address") {
				return org.FieldErrors{"address": "taken"}
			}
			return org.FieldErrors{"hostname": "taken"}
		}
		if err != nil {
			return fmt.Errorf("store controller: %w", err)
		}
		if c, err = s.get(ctx, tx, id); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "dc.create", TargetType: "domain_controller", TargetID: id, TargetName: hostname,
			After: c.AuditView(),
		})
	})
	if err != nil {
		return Controller{}, err //nolint:wrapcheck // errors from the callback are wrapped.
	}
	return c, nil
}

// Remove forgets a replica that holds no domain data: planned, enrolled
// or failed. The primary and installed controllers cannot be removed here.
func (s *Service) Remove(ctx context.Context, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped in the callback.
		c, err := s.get(ctx, tx, id)
		if err != nil {
			return err
		}
		if c.Role != org.RoleReplica || (c.Status != StatusPlanned && c.Status != StatusEnrolled && c.Status != StatusFailed) {
			return ErrState
		}
		if _, err := tx.Exec(ctx, `DELETE FROM domain_controllers WHERE id = $1`, id); err != nil {
			return fmt.Errorf("delete controller: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "dc.delete", TargetType: "domain_controller", TargetID: id, TargetName: c.Hostname,
			Before: c.AuditView(),
		})
	})
}

// Join registers the replica a LibreDS console is joining from (replica
// setup wizard): a new replica, or the one already declared under this
// hostname if it holds no domain data yet. It installs by itself once
// its companion enrolls with the returned one-time token, and its
// console relays the API here.
func (s *Service) Join(ctx context.Context, hostname, address string) (Controller, string, error) {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	var c Controller
	err := s.pool.QueryRow(ctx, `SELECT id FROM domain_controllers WHERE hostname = $1`, hostname).Scan(&c.ID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if c, err = s.AddReplica(ctx, hostname, address); err != nil {
			return Controller{}, "", err
		}
	case err != nil:
		return Controller{}, "", fmt.Errorf("find controller: %w", err)
	default:
		if c, err = s.Get(ctx, c.ID); err != nil {
			return Controller{}, "", err
		}
		if c.Role != org.RoleReplica || (c.Status != StatusPlanned && c.Status != StatusEnrolled && c.Status != StatusFailed) {
			return Controller{}, "", ErrState
		}
		addr, ok := org.ControllerAddress(strings.TrimSpace(address))
		if !ok {
			return Controller{}, "", org.FieldErrors{"address": "invalid"}
		}
		if addr.String() != c.Address {
			_, err := s.pool.Exec(ctx, `UPDATE domain_controllers SET address = $2, updated_at = now() WHERE id = $1`, c.ID, addr.String())
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return Controller{}, "", org.FieldErrors{"address": "taken"}
			}
			if err != nil {
				return Controller{}, "", fmt.Errorf("update controller address: %w", err)
			}
		}
	}
	if _, err := s.pool.Exec(ctx, `UPDATE domain_controllers SET auto_install = true, console_relay = true WHERE id = $1`, c.ID); err != nil {
		return Controller{}, "", fmt.Errorf("mark joined replica: %w", err)
	}
	tok, _, err := s.CreateEnrollToken(ctx, c.ID)
	if err != nil {
		return Controller{}, "", err
	}
	if c, err = s.Get(ctx, c.ID); err != nil {
		return Controller{}, "", err
	}
	if err := audit.Record(ctx, s.pool, audit.Entry{
		Action: "dc.join", TargetType: "domain_controller", TargetID: c.ID, TargetName: c.Hostname,
		After: c.AuditView(),
	}); err != nil {
		return Controller{}, "", err //nolint:wrapcheck // already wrapped.
	}
	return c, tok, nil
}

// RelayAddresses lists the addresses of the replicas whose console
// relays the API here.
func (s *Service) RelayAddresses(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT host(address) FROM domain_controllers WHERE console_relay`)
	if err != nil {
		return nil, fmt.Errorf("list relays: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("scan relays: %w", err)
	}
	return out, nil
}

// EnableAutoInstall marks every controller still to install for
// automatic installation (setup wizard).
func (s *Service) EnableAutoInstall(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, `UPDATE domain_controllers SET auto_install = true WHERE status IN ('planned', 'enrolled')`); err != nil {
		return fmt.Errorf("enable automatic installation: %w", err)
	}
	return nil
}

// AutoInstall starts the installation of the enrolled controllers marked
// for it: the primary first, replicas once the directory is bootstrapped.
// It runs after an enrollment and after the bootstrap.
func (s *Service) AutoInstall(ctx context.Context) error {
	rows, err := s.pool.Query(ctx, `
SELECT id FROM domain_controllers WHERE auto_install AND status = 'enrolled' ORDER BY role <> 'primary'`)
	if err != nil {
		return fmt.Errorf("list controllers to install: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("scan controllers to install: %w", err)
	}
	var errs error
	for _, id := range ids {
		err := s.Install(ctx, id)
		if errors.Is(err, ErrPrimaryNotReady) || errors.Is(err, ErrState) {
			continue // later: after the bootstrap
		}
		errs = errors.Join(errs, err)
	}
	return errs
}

// CreateEnrollToken returns a one-time token the companion uses to enroll.
// A new token replaces the previous one; enrolling again replaces the
// companion secret (reinstalled host).
func (s *Service) CreateEnrollToken(ctx context.Context, id string) (string, time.Time, error) {
	tok, err := newSecret()
	if err != nil {
		return "", time.Time{}, err
	}
	exp := s.now().Add(EnrollTTL)
	var c Controller
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if c, err = s.get(ctx, tx, id); err != nil {
			return err
		}
		if c.Status == StatusInstalling {
			return ErrState
		}
		if _, err := tx.Exec(ctx, `
UPDATE domain_controllers SET enroll_token_hash = $2, enroll_expires_at = $3, updated_at = now() WHERE id = $1`,
			id, hash(tok), exp); err != nil {
			return fmt.Errorf("store enrollment token: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "dc.enroll_token", TargetType: "domain_controller", TargetID: id, TargetName: c.Hostname,
			Details: map[string]any{"expires_at": exp},
		})
	})
	if err != nil {
		return "", time.Time{}, err //nolint:wrapcheck // errors from the callback are wrapped.
	}
	return tok, exp, nil
}

// Enroll exchanges an enrollment token for a companion secret.
func (s *Service) Enroll(ctx context.Context, req dcproto.EnrollRequest) (dcproto.EnrollResponse, error) {
	if req.Token == "" {
		return dcproto.EnrollResponse{}, ErrInvalidToken
	}
	secret, err := newSecret()
	if err != nil {
		return dcproto.EnrollResponse{}, err
	}
	var resp dcproto.EnrollResponse
	mismatch := false
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx, `
SELECT id FROM domain_controllers WHERE enroll_token_hash = $1 AND enroll_expires_at > now() FOR UPDATE`,
			hash(req.Token)).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidToken
		}
		if err != nil {
			return fmt.Errorf("find enrollment token: %w", err)
		}
		c, err := s.get(ctx, tx, id)
		if err != nil {
			return err
		}
		short, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(req.Hostname)), ".")
		ctx := audit.WithActor(ctx, companionActor(ctx, c.Hostname))
		if short != c.Hostname {
			if err := audit.Record(ctx, tx, audit.Entry{
				Action: "dc.enroll", TargetType: "domain_controller", TargetID: id, TargetName: c.Hostname,
				Outcome: audit.Failure, Details: map[string]any{"reason": "hostname_mismatch", "hostname": truncate(req.Hostname, 64)},
			}); err != nil {
				return err
			}
			mismatch = true // commit the audit record, then refuse
			return nil
		}
		facts, err := json.Marshal(req.Facts)
		if err != nil {
			return fmt.Errorf("marshal facts: %w", err)
		}
		status := c.Status
		if status == StatusPlanned || status == StatusFailed {
			status = StatusEnrolled
		}
		if _, err := tx.Exec(ctx, `
UPDATE domain_controllers SET secret_hash = $2, enrolled_at = now(), last_seen_at = now(), facts = $3,
  status = $4, enroll_token_hash = NULL, enroll_expires_at = NULL, updated_at = now()
WHERE id = $1`, id, hash(secret), facts, status); err != nil {
			return fmt.Errorf("enroll controller: %w", err)
		}
		resp = dcproto.EnrollResponse{ControllerID: id, Role: c.Role, Secret: secret}
		before := c.AuditView()
		c.Status = status
		return audit.Record(ctx, tx, audit.Entry{
			Action: "dc.enroll", TargetType: "domain_controller", TargetID: id, TargetName: c.Hostname,
			Before: before, After: c.AuditView(),
			Details: map[string]any{"os": req.Facts.OS, "samba": req.Facts.SambaVersion, "companion": req.Facts.Companion},
		})
	})
	if err != nil {
		return dcproto.EnrollResponse{}, err //nolint:wrapcheck // wrapped in the callback.
	}
	if mismatch {
		return dcproto.EnrollResponse{}, ErrHostnameMismatch
	}
	return resp, nil
}

func companionActor(ctx context.Context, hostname string) audit.Actor {
	a := audit.ActorFrom(ctx)
	a.ID = ""
	a.Name = "libreds-dc@" + hostname
	return a
}

// CompanionContext attaches the companion as the audit actor.
func CompanionContext(ctx context.Context, hostname string) context.Context {
	return audit.WithActor(ctx, companionActor(ctx, hostname))
}

// Authenticate resolves a companion secret to its controller and records
// that it was seen.
func (s *Service) Authenticate(ctx context.Context, secret string) (Controller, error) {
	if secret == "" {
		return Controller{}, ErrUnauthorized
	}
	c, err := scanController(s.pool.QueryRow(ctx, `
UPDATE domain_controllers SET last_seen_at = now() WHERE secret_hash = $1 RETURNING `+controllerColumns, hash(secret)))
	if errors.Is(err, ErrNotFound) {
		return Controller{}, ErrUnauthorized
	}
	return c, err
}

// Poll hands the next job to the companion. A job left running for over an
// hour (companion restarted mid-job) is handed out again: jobs are
// idempotent on the companion side.
func (s *Service) Poll(ctx context.Context, c Controller) (*dcproto.Job, error) {
	var job *dcproto.Job
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if c.Status == StatusActive && !c.sambaBound && c.Facts.BindRevision >= dcproto.BindRevision {
			if err := s.queueBind(ctx, tx, c); err != nil {
				return err
			}
		}
		if c.Status == StatusActive {
			if err := s.queueConsoleCerts(ctx, tx, c); err != nil {
				return err
			}
			if c.Facts.SysvolTLS {
				if err := s.upgradeSysvol(ctx, tx); err != nil {
					return err
				}
			}
		}
		var j dcproto.Job
		var sealed []byte
		err := tx.QueryRow(ctx, `
SELECT id, kind, payload FROM dc_jobs
WHERE controller_id = $1 AND (status = 'pending' OR (status = 'running' AND started_at < now() - interval '1 hour'))
ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED`, c.ID).Scan(&j.ID, &j.Kind, &sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("next job: %w", err)
		}
		payload, err := s.box.Open(sealed, jobAD(c.ID, j.Kind))
		if err != nil {
			return fmt.Errorf("open job payload: %w", err)
		}
		j.Payload = payload
		if _, err := tx.Exec(ctx, `UPDATE dc_jobs SET status = 'running', started_at = now() WHERE id = $1`, j.ID); err != nil {
			return fmt.Errorf("start job: %w", err)
		}
		job = &j
		return nil
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped in the callback.
	}
	return job, nil
}

func jobAD(controllerID, kind string) []byte { return []byte("dc_job:" + controllerID + ":" + kind) }

// enqueueJob seals and queues a job for a controller.
// queueBind limits an active controller's Samba to its declared address,
// once (retried hourly while it fails), when its companion runs the
// current bind job (dcproto.BindRevision). A job that succeeded does not hold
// back a new one: samba_bound is reset when the binding must be redone.
func (s *Service) queueBind(ctx context.Context, tx pgx.Tx, c Controller) error {
	var busy bool
	if err := tx.QueryRow(ctx, `
SELECT EXISTS (SELECT 1 FROM dc_jobs WHERE controller_id = $1 AND kind = $2
    AND (status IN ('pending', 'running') OR (status = 'failed' AND created_at > now() - interval '1 hour')))`,
		c.ID, dcproto.JobBindAddress).Scan(&busy); err != nil {
		return fmt.Errorf("find bind job: %w", err)
	}
	if busy {
		return nil
	}
	o, err := org.Get(ctx, tx)
	if err != nil {
		return fmt.Errorf("load organization: %w", err)
	}
	return s.enqueueJob(ctx, tx, c.ID, dcproto.JobBindAddress, dcproto.BindPayload{
		Address: c.Address, Hostname: c.Hostname, DNSDomain: o.ADDomain,
	})
}

// queueConsoleCerts sends the public endpoints' certificates to a
// controller whose console does not have the current set (retried hourly
// while it fails).
func (s *Service) queueConsoleCerts(ctx context.Context, tx pgx.Tx, c Controller) error {
	gen, err := endpoints.Generation(ctx, tx)
	if err != nil {
		return err //nolint:wrapcheck // wrapped by endpoints.
	}
	names, err := s.consoleNames(ctx, tx, c)
	if err != nil {
		return err
	}
	if gen <= c.TLSGeneration && !s.needsConsoleCert(c.ID, names) {
		return nil
	}
	var busy bool
	if err := tx.QueryRow(ctx, `
SELECT EXISTS (SELECT 1 FROM dc_jobs WHERE controller_id = $1 AND kind = $2
    AND (status IN ('pending', 'running') OR (status = 'failed' AND created_at > now() - interval '1 hour')))`,
		c.ID, dcproto.JobConsoleCerts).Scan(&busy); err != nil {
		return fmt.Errorf("find certificates job: %w", err)
	}
	if busy {
		return nil
	}
	p, err := endpoints.Bundle(ctx, tx, s.box)
	if err != nil {
		return err //nolint:wrapcheck // wrapped by endpoints.
	}
	if len(names) > 0 {
		ic, err := s.issue(names)
		if err != nil {
			return fmt.Errorf("issue console certificate: %w", err)
		}
		ic.Names = names
		p.Console = &ic
	}
	return s.enqueueJob(ctx, tx, c.ID, dcproto.JobConsoleCerts, p)
}

// needsConsoleCert tells whether the controller's console waits for a
// certificate for names: never sent by this process, other names, or due
// for renewal.
func (s *Service) needsConsoleCert(id string, names []string) bool {
	if len(names) == 0 {
		return false
	}
	s.issuedMu.Lock()
	defer s.issuedMu.Unlock()
	st, ok := s.issued[id]
	return !ok || st.names != strings.Join(names, " ") || s.now().Sub(st.at) > consoleCertRenewal
}

// consoleNames returns the names the controller's console may get a
// certificate for: those it announces that are its own (host name, under
// the AD or mail domain, its addresses), never another controller's, the
// primary console's, an endpoint's or a wildcard. Nil without an issuer
// or a console.
func (s *Service) consoleNames(ctx context.Context, tx pgx.Tx, c Controller) ([]string, error) {
	if s.issue == nil || len(c.Facts.ConsoleNames) == 0 {
		return nil, nil
	}
	var adDomain, mailDomain string
	if err := tx.QueryRow(ctx, `SELECT lower(ad_domain), lower(mail_domain) FROM organization`).Scan(&adDomain, &mailDomain); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("load organization: %w", err)
	}
	others := map[string]bool{}
	rows, err := tx.Query(ctx, `SELECT lower(hostname), host(address) FROM domain_controllers WHERE id <> $1`, c.ID)
	if err != nil {
		return nil, fmt.Errorf("list controllers: %w", err)
	}
	for rows.Next() {
		var h, a string
		if err := rows.Scan(&h, &a); err != nil {
			rows.Close()
			return nil, fmt.Errorf("list controllers: %w", err)
		}
		others[h], others[h+"."+adDomain], others[a] = true, true, true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list controllers: %w", err)
	}
	// The endpoints' names (public or internal) belong to the services
	// they front, not to a controller's console.
	rows, err = tx.Query(ctx, `SELECT lower(hostname) FROM endpoints`)
	if err != nil {
		return nil, fmt.Errorf("list endpoints: %w", err)
	}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return nil, fmt.Errorf("list endpoints: %w", err)
		}
		others[h] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list endpoints: %w", err)
	}
	for _, n := range s.reserved {
		others[n] = true
	}
	return allowedConsoleNames(c, adDomain, mailDomain, others), nil
}

// allowedConsoleNames filters the names announced by a controller.
func allowedConsoleNames(c Controller, adDomain, mailDomain string, others map[string]bool) []string {
	host := strings.ToLower(c.Hostname)
	addrs := map[string]bool{}
	for _, a := range append([]string{c.Address}, c.Facts.Addresses...) {
		if ip, err := netip.ParseAddr(strings.TrimSpace(a)); err == nil {
			addrs[ip.Unmap().String()] = true
		}
	}
	var out []string
	for _, n := range c.Facts.ConsoleNames {
		n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		if n == "" || others[n] || slices.Contains(out, n) {
			continue
		}
		ok := false
		if ip, err := netip.ParseAddr(n); err == nil {
			n = ip.Unmap().String()
			ok = ip.IsLoopback() || addrs[n]
		} else if hostName(n) {
			first, _, _ := strings.Cut(n, ".")
			ok = n == "localhost" || n == host ||
				(adDomain != "" && strings.HasSuffix(n, "."+adDomain)) ||
				(mailDomain != "" && strings.HasSuffix(n, "."+mailDomain) && !publicServiceLabels[first])
			// Another controller's short name under a domain.
			if first, _, found := strings.Cut(n, "."); found && others[first] {
				ok = false
			}
		}
		if ok && len(out) < 32 {
			out = append(out, n)
		}
	}
	return out
}

// publicServiceLabels are first labels of names under the mail domain that
// usually front public services (mail, web): never a controller's console.
var publicServiceLabels = map[string]bool{
	"www": true, "mail": true, "webmail": true, "smtp": true, "imap": true, "pop": true, "pop3": true,
	"mx": true, "autodiscover": true, "autoconfig": true, "mta-sts": true, "sso": true, "login": true,
	"auth": true, "vpn": true, "remote": true, "portal": true, "portail": true, "intranet": true,
}

// hostName tells whether n is a plain DNS host name: letters, digits and
// hyphens in labels of 1 to 63 characters, no wildcard.
func hostName(n string) bool {
	if n == "" || len(n) > 253 {
		return false
	}
	for label := range strings.SplitSeq(n, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func (s *Service) enqueueJob(ctx context.Context, tx pgx.Tx, controllerID, kind string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal %s payload: %w", kind, err)
	}
	sealed, err := s.box.Seal(body, jobAD(controllerID, kind))
	if err != nil {
		return fmt.Errorf("seal %s payload: %w", kind, err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dc_jobs (controller_id, kind, payload) VALUES ($1, $2, $3)`,
		controllerID, kind, sealed); err != nil {
		return fmt.Errorf("queue %s job: %w", kind, err)
	}
	return nil
}

// maxOutput bounds the stored job output.
const maxOutput = 64 << 10

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:] // keep the end: errors come last
	for !utf8.ValidString(s) {
		s = s[1:]
	}
	return "…" + s
}

// Result records the outcome of a job and moves the controller on.
func (s *Service) Result(ctx context.Context, c Controller, jobID int64, res dcproto.JobResult) error {
	ctx = CompanionContext(ctx, c.Hostname)
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped in the callback.
		var kind, status string
		var sealed []byte
		err := tx.QueryRow(ctx, `SELECT kind, status, payload FROM dc_jobs WHERE id = $1 AND controller_id = $2 FOR UPDATE`,
			jobID, c.ID).Scan(&kind, &status, &sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("find job: %w", err)
		}
		if status != "running" {
			return ErrState
		}
		next := "done"
		if !res.OK {
			next = "failed"
		}
		if _, err := tx.Exec(ctx, `
UPDATE dc_jobs SET status = $2, output = $3, error = $4, finished_at = now() WHERE id = $1`,
			jobID, next, truncate(res.Output, maxOutput), truncate(res.Error, 4096)); err != nil {
			return fmt.Errorf("store job result: %w", err)
		}
		outcome := audit.Success
		if !res.OK {
			outcome = audit.Failure
		}
		if err := audit.Record(ctx, tx, audit.Entry{
			Action: "dc.job", TargetType: "domain_controller", TargetID: c.ID, TargetName: c.Hostname, Outcome: outcome,
			Details: map[string]any{"job": jobID, "kind": kind, "error": truncate(res.Error, 512)},
		}); err != nil {
			return err
		}
		if kind == dcproto.JobBindAddress && res.OK {
			if _, err := tx.Exec(ctx, `UPDATE domain_controllers SET samba_bound = true WHERE id = $1`, c.ID); err != nil {
				return fmt.Errorf("mark samba bound: %w", err)
			}
		}
		if kind == dcproto.JobConsoleCerts && res.OK {
			if err := s.noteConsoleCerts(ctx, tx, c, sealed); err != nil {
				return err
			}
		}
		if kind != dcproto.JobProvision && kind != dcproto.JobJoin {
			return nil
		}
		if !res.OK {
			return s.setStatus(ctx, tx, c, StatusFailed, truncate(res.Error, 1024), "")
		}
		if err := checkCA(res.CACert); err != nil {
			return s.setStatus(ctx, tx, c, StatusFailed, "certificat LDAPS invalide : "+err.Error(), "")
		}
		if err := s.setStatus(ctx, tx, c, StatusActive, "", res.CACert); err != nil {
			return err
		}
		if kind == dcproto.JobProvision {
			_, err := s.queue.Enqueue(ctx, tx, TaskBootstrap, nil, tasks.Options{UniqueKey: TaskBootstrap, MaxAttempts: 10})
			if err != nil {
				return fmt.Errorf("queue directory bootstrap: %w", err)
			}
			return nil
		}
		return s.queueSysvol(ctx, tx)
	})
}

// noteConsoleCerts records the certificate set a controller installed.
func (s *Service) noteConsoleCerts(ctx context.Context, tx pgx.Tx, c Controller, sealed []byte) error {
	body, err := s.box.Open(sealed, jobAD(c.ID, dcproto.JobConsoleCerts))
	if err != nil {
		return fmt.Errorf("open job payload: %w", err)
	}
	var p dcproto.ConsoleCertsPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return fmt.Errorf("decode job payload: %w", err)
	}
	if _, err := tx.Exec(ctx, `
UPDATE domain_controllers SET tls_generation = GREATEST(tls_generation, $2) WHERE id = $1`, c.ID, p.Generation); err != nil {
		return fmt.Errorf("record installed certificates: %w", err)
	}
	if p.Console != nil {
		s.issuedMu.Lock()
		if s.issued == nil {
			s.issued = map[string]issuedState{}
		}
		s.issued[c.ID] = issuedState{names: strings.Join(p.Console.Names, " "), at: s.now()}
		s.issuedMu.Unlock()
	}
	return nil
}

func checkCA(pemCert string) error {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(pemCert)) {
		return errors.New("no PEM certificate")
	}
	return nil
}

func (s *Service) setStatus(ctx context.Context, tx pgx.Tx, c Controller, status, msg, caCert string) error {
	if _, err := tx.Exec(ctx, `
UPDATE domain_controllers SET status = $2, error = $3, ca_cert = CASE WHEN $4 = '' THEN ca_cert ELSE $4 END,
  updated_at = now() WHERE id = $1`, c.ID, status, msg, caCert); err != nil {
		return fmt.Errorf("update controller status: %w", err)
	}
	before := c.AuditView()
	c.Status = status
	return audit.Record(ctx, tx, audit.Entry{
		Action: "dc.status", TargetType: "domain_controller", TargetID: c.ID, TargetName: c.Hostname,
		Before: before, After: c.AuditView(),
	})
}

// NoteAddress records the address a companion reaches the console from.
// When an active replica's changes (it sits behind a NAT, or the NAT
// moved), the primary's SYSVOL share is reconfigured to accept it.
func (s *Service) NoteAddress(ctx context.Context, c Controller, address string) error {
	ip, perr := netip.ParseAddr(address)
	if perr != nil || ip.IsLoopback() {
		return nil //nolint:nilerr // not an address worth noting.
	}
	seen := ip.Unmap().String()
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped in the callback.
		tag, err := tx.Exec(ctx, `
UPDATE domain_controllers SET seen_address = $2 WHERE id = $1 AND seen_address IS DISTINCT FROM $2::inet`, c.ID, seen)
		if err != nil {
			return fmt.Errorf("store seen address: %w", err)
		}
		if tag.RowsAffected() == 0 || c.Role != org.RoleReplica || c.Status != StatusActive || seen == c.Address {
			return nil
		}
		before := c.AuditView()
		before["seen_address"] = c.SeenAddress
		after := c.AuditView()
		after["seen_address"] = seen
		if err := audit.Record(ctx, tx, audit.Entry{
			Action: "dc.seen_address", TargetType: "domain_controller", TargetID: c.ID, TargetName: c.Hostname,
			Before: before, After: after,
		}); err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
		return s.queueSysvol(ctx, tx)
	})
}

// Heartbeat stores the health reported by the companion.
func (s *Service) Heartbeat(ctx context.Context, c Controller, h dcproto.Health) error {
	if h.CheckedAt.IsZero() {
		h.CheckedAt = s.now()
	}
	var facts []byte // NULL keeps the stored facts
	if h.Facts != nil {
		var err error
		if facts, err = json.Marshal(h.Facts); err != nil {
			return fmt.Errorf("marshal facts: %w", err)
		}
		h.Facts = nil
	}
	body, err := json.Marshal(h)
	if err != nil {
		return fmt.Errorf("marshal health: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE domain_controllers SET health = $2, facts = COALESCE($3, facts), last_seen_at = now() WHERE id = $1`, c.ID, body, facts); err != nil {
		return fmt.Errorf("store health: %w", err)
	}
	return nil
}

// credentials is the directory_credentials row, opened.
type credentials struct {
	BindUser      string
	BindPassword  string
	AdminPassword string
	SysvolSecret  string
}

func (s *Service) credentials(ctx context.Context, q db.Querier) (credentials, error) {
	var c credentials
	var bind, admin, sysvol []byte
	err := q.QueryRow(ctx, `SELECT bind_user, bind_password, admin_password, sysvol_secret FROM directory_credentials`).
		Scan(&c.BindUser, &bind, &admin, &sysvol)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("load directory credentials: %w", err)
	}
	for _, f := range []struct {
		sealed []byte
		dst    *string
		name   string
	}{{bind, &c.BindPassword, "bind_password"}, {admin, &c.AdminPassword, "admin_password"}, {sysvol, &c.SysvolSecret, "sysvol_secret"}} {
		if f.sealed == nil {
			continue
		}
		p, err := s.box.Open(f.sealed, []byte("directory_credentials:"+f.name))
		if err != nil {
			return c, fmt.Errorf("open %s: %w", f.name, err)
		}
		*f.dst = string(p)
	}
	return c, nil
}

// storeSecret seals and stores one credential column ("" clears it).
func (s *Service) storeSecret(ctx context.Context, q db.Querier, column, value string) error {
	var sealed []byte
	if value != "" {
		var err error
		if sealed, err = s.box.Seal([]byte(value), []byte("directory_credentials:"+column)); err != nil {
			return fmt.Errorf("seal %s: %w", column, err)
		}
	}
	// column is one of a fixed set of names, never user input.
	if _, err := q.Exec(ctx, `
INSERT INTO directory_credentials (id, `+column+`) VALUES (true, $1)
ON CONFLICT (id) DO UPDATE SET `+column+` = EXCLUDED.`+column+`, updated_at = now()`, sealed); err != nil {
		return fmt.Errorf("store %s: %w", column, err)
	}
	return nil
}

// Install queues the provision (primary) or join (replica) job.
func (s *Service) Install(ctx context.Context, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped in the callback.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('libreds.dc.install'))`); err != nil {
			return fmt.Errorf("lock: %w", err)
		}
		c, err := s.get(ctx, tx, id)
		if err != nil {
			return err
		}
		if c.Status != StatusEnrolled && c.Status != StatusFailed {
			return ErrState
		}
		if c.EnrolledAt == nil {
			return ErrState
		}
		o, err := org.Get(ctx, tx)
		if err != nil {
			return fmt.Errorf("load organization: %w", err)
		}
		creds, err := s.credentials(ctx, tx)
		if err != nil {
			return err
		}
		if c.Role == org.RolePrimary {
			if creds.BindUser != "" {
				return ErrAlreadyInstalled
			}
			if c.Facts.Provisioned != "" {
				return ErrAlreadyInstalled
			}
			admin := auth.RandomPassword()
			if err := s.storeSecret(ctx, tx, "admin_password", admin); err != nil {
				return err
			}
			err = s.enqueueJob(ctx, tx, c.ID, dcproto.JobProvision, dcproto.ProvisionPayload{
				Realm: o.Realm, Domain: o.NetBIOSName, DNSDomain: o.ADDomain,
				Hostname: c.Hostname, Address: c.Address, AdminPassword: admin,
			})
		} else {
			if creds.BindUser == "" {
				return ErrPrimaryNotReady
			}
			var primary Controller
			if primary, err = s.primary(ctx, tx); err != nil {
				return err
			}
			if primary.Status != StatusActive {
				return ErrPrimaryNotReady
			}
			err = s.enqueueJob(ctx, tx, c.ID, dcproto.JobJoin, dcproto.JoinPayload{
				Realm: o.Realm, Domain: o.NetBIOSName, DNSDomain: o.ADDomain,
				Hostname: c.Hostname, Address: c.Address,
				PrimaryHostname: primary.Hostname, PrimaryAddress: primary.Address,
				User: creds.BindUser, Password: creds.BindPassword,
			})
		}
		if err != nil {
			return err
		}
		if err := s.setStatus(ctx, tx, c, StatusInstalling, "", ""); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "dc.install", TargetType: "domain_controller", TargetID: c.ID, TargetName: c.Hostname,
		})
	})
}

func (s *Service) primary(ctx context.Context, q db.Querier) (Controller, error) {
	return scanController(q.QueryRow(ctx, `SELECT `+controllerColumns+` FROM domain_controllers WHERE role = 'primary'`))
}

// sysvolTLSReady is true when the primary and every active replica can
// copy SYSVOL through TLS.
const sysvolTLSReady = `(SELECT COALESCE(bool_and(COALESCE((facts->>'sysvol_tls')::boolean, false)), false)
    FROM domain_controllers WHERE status = 'active')`

// upgradeSysvol moves SYSVOL replication to TLS, once, when the last
// companion able to do it is there (the controllers were upgraded).
func (s *Service) upgradeSysvol(ctx context.Context, tx pgx.Tx) error {
	tag, err := tx.Exec(ctx, `
UPDATE domain_controllers SET sysvol_tls = true
WHERE role = 'primary' AND status = 'active' AND NOT sysvol_tls AND `+sysvolTLSReady+`
  AND EXISTS (SELECT 1 FROM domain_controllers WHERE role = 'replica' AND status = 'active')`)
	if err != nil {
		return fmt.Errorf("upgrade SYSVOL replication: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	return s.queueSysvol(ctx, tx)
}

// queueSysvol (re)configures SYSVOL replication: the primary serves it
// to every active replica, which pull it periodically; through TLS when
// every companion can.
func (s *Service) queueSysvol(ctx context.Context, tx pgx.Tx) error {
	creds, err := s.credentials(ctx, tx)
	if err != nil {
		return err
	}
	secret := creds.SysvolSecret
	if secret == "" {
		if secret, err = newSecret(); err != nil {
			return err
		}
		if err := s.storeSecret(ctx, tx, "sysvol_secret", secret); err != nil {
			return err
		}
	}
	primary, err := s.primary(ctx, tx)
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `
SELECT id, host(address), COALESCE(host(seen_address), '') FROM domain_controllers WHERE role = 'replica' AND status = 'active'`)
	if err != nil {
		return fmt.Errorf("list replicas: %w", err)
	}
	type replica struct{ id, address, seen string }
	reps, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (replica, error) {
		var x replica
		return x, r.Scan(&x.id, &x.address, &x.seen) //nolint:wrapcheck // wrapped below.
	})
	if err != nil {
		return fmt.Errorf("scan replicas: %w", err)
	}
	if len(reps) == 0 {
		return nil
	}
	// A replica behind a NAT reaches the primary from another address:
	// allowed too (the share still requires the SYSVOL secret).
	var addrs []string
	for _, r := range reps {
		for _, a := range []string{r.address, r.seen} {
			if a != "" && !slices.Contains(addrs, a) {
				addrs = append(addrs, a)
			}
		}
	}
	var useTLS bool
	if err := tx.QueryRow(ctx, `SELECT `+sysvolTLSReady).Scan(&useTLS); err != nil {
		return fmt.Errorf("SYSVOL through TLS: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE domain_controllers SET sysvol_tls = $1 WHERE role = 'primary'`, useTLS); err != nil {
		return fmt.Errorf("SYSVOL through TLS: %w", err)
	}
	if err := s.enqueueJob(ctx, tx, primary.ID, dcproto.JobSysvolSource, dcproto.SysvolSourcePayload{Replicas: addrs, Secret: secret, TLS: useTLS}); err != nil {
		return err
	}
	for _, r := range reps {
		if err := s.enqueueJob(ctx, tx, r.id, dcproto.JobSysvolTarget, dcproto.SysvolTargetPayload{
			PrimaryAddress: primary.Address, Secret: secret, IntervalSeconds: 300, TLS: useTLS,
		}); err != nil {
			return err
		}
	}
	return nil
}

// TakeAdminPassword returns the domain Administrator password once, then
// forgets it. It is only available once the directory is bootstrapped.
func (s *Service) TakeAdminPassword(ctx context.Context) (string, error) {
	var pw string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM directory_credentials FOR UPDATE`); err != nil {
			return fmt.Errorf("lock credentials: %w", err)
		}
		creds, err := s.credentials(ctx, tx)
		if err != nil {
			return err
		}
		if creds.BindUser == "" {
			return ErrNotReady
		}
		if creds.AdminPassword == "" {
			return ErrNoAdminPassword
		}
		pw = creds.AdminPassword
		if err := s.storeSecret(ctx, tx, "admin_password", ""); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "directory.admin_password", TargetType: "directory", TargetName: "Administrator"})
	})
	if err != nil {
		return "", err //nolint:wrapcheck // wrapped in the callback.
	}
	return pw, nil
}

// AdminAccount is the domain's built-in administrator, the way in when
// LibreDS or its service account no longer works.
const AdminAccount = "Administrator"

// RotateAdminPassword gives the domain Administrator a new random
// password and returns it, to be shown once: it is not kept. A password
// still waiting to be shown is dropped (it no longer works).
func (s *Service) RotateAdminPassword(ctx context.Context) (string, error) {
	d, err := s.Directory(ctx)
	if err != nil {
		return "", err
	}
	var pw string
	for attempt := 0; ; attempt++ {
		pw = auth.RandomPassword()
		err = d.SetPasswordByLogin(ctx, AdminAccount, pw)
		if errors.Is(err, directory.ErrPasswordPolicy) && attempt < 3 {
			continue
		}
		break
	}
	entry := audit.Entry{Action: "directory.admin_password_rotate", TargetType: "directory", TargetName: AdminAccount}
	if err != nil {
		entry.Outcome, entry.Details = audit.Failure, map[string]string{"error": err.Error()}
		if aerr := audit.Record(ctx, s.pool, entry); aerr != nil {
			return "", errors.Join(err, aerr)
		}
		return "", fmt.Errorf("reset the Administrator password: %w", err)
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := s.storeSecret(ctx, tx, "admin_password", ""); err != nil {
			return err
		}
		return audit.Record(ctx, tx, entry)
	})
	if err != nil {
		return "", err //nolint:wrapcheck // wrapped in the callback.
	}
	return pw, nil
}

// AdminPasswordAvailable reports whether TakeAdminPassword would succeed.
func (s *Service) AdminPasswordAvailable(ctx context.Context) (bool, error) {
	creds, err := s.credentials(ctx, s.pool)
	return creds.BindUser != "" && creds.AdminPassword != "", err
}

// Directory returns a connector bound with the service account, over the
// active controllers (primary first).
func (s *Service) Directory(ctx context.Context) (*samba.Directory, error) {
	creds, err := s.credentials(ctx, s.pool)
	if err != nil {
		return nil, err
	}
	if creds.BindUser == "" {
		return nil, ErrNotReady
	}
	return s.connector(ctx, creds.BindUser, creds.BindPassword)
}

func (s *Service) connector(ctx context.Context, user, password string) (*samba.Directory, error) {
	o, err := org.Get(ctx, s.pool)
	if err != nil {
		return nil, fmt.Errorf("load organization: %w", err)
	}
	cs, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	var servers []samba.Server
	for _, c := range cs {
		if c.Status != StatusActive || c.caCert == "" {
			continue
		}
		pool.AppendCertsFromPEM([]byte(c.caCert))
		servers = append(servers, samba.Server{Hostname: c.Hostname, Address: c.Address})
	}
	if len(servers) == 0 {
		return nil, ErrNotReady
	}
	d, err := samba.New(samba.Config{
		Domain: o.ADDomain, Servers: servers, BindUser: user, BindPassword: password, RootCAs: pool,
	})
	if err != nil {
		return nil, fmt.Errorf("directory connector: %w", err)
	}
	return d, nil
}

// AgentDomain describes the domain to libreds-agent: its names and the
// active controllers, primary first.
func (s *Service) AgentDomain(ctx context.Context) (agentproto.Domain, error) {
	o, err := org.Get(ctx, s.pool)
	if err != nil {
		return agentproto.Domain{}, fmt.Errorf("load organization: %w", err)
	}
	if o.ADDomain == "" {
		return agentproto.Domain{}, ErrNotReady
	}
	rows, err := s.pool.Query(ctx, `SELECT hostname, host(address) FROM domain_controllers
WHERE status = 'active' ORDER BY role <> 'primary', hostname`)
	if err != nil {
		return agentproto.Domain{}, fmt.Errorf("list domain controllers: %w", err)
	}
	cs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (agentproto.Controller, error) {
		var c agentproto.Controller
		err := r.Scan(&c.Hostname, &c.Address)
		c.Hostname += "." + o.ADDomain
		return c, err //nolint:wrapcheck // wrapped below.
	})
	if err != nil {
		return agentproto.Domain{}, fmt.Errorf("list domain controllers: %w", err)
	}
	if len(cs) == 0 {
		return agentproto.Domain{}, ErrNotReady
	}
	return agentproto.Domain{Name: o.ADDomain, Realm: o.Realm, NetBIOS: o.NetBIOSName, Controllers: cs}, nil
}
