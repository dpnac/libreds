// Package endpoints manages the console's endpoints: host names served
// with a certificate from an ACME authority (Let's Encrypt by default),
// validated over DNS-01 through the DNS provider's API so that several
// servers can share one name without opening port 80; or, for internal
// names, a certificate of the internal CA (trusted by the enrolled
// computers) or a self-signed one.
//
// The primary issues and renews the certificates; the set is then pushed
// to every controller's companion, which installs it for the console on
// its host (see dc and pubcert).
package endpoints

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/pubcert"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/tasks"
)

// Task kinds.
const (
	// TaskIssue issues (or renews) one endpoint's certificate.
	TaskIssue = "endpoints.issue"
	// TaskRenew queues the issuance of the certificates due for renewal.
	TaskRenew = "endpoints.renew"
)

// RenewBefore is how long before expiry a certificate is renewed at the
// latest; short-lived ones are renewed when a third of their life is left.
const RenewBefore = 30 * 24 * time.Hour

// retryAfter spaces the automatic attempts after a failure (the
// authorities limit failed validations).
const retryAfter = 6 * time.Hour

// Endpoint statuses.
const (
	StatusPending = "pending"
	StatusIssuing = "issuing"
	StatusValid   = "valid"
	StatusFailed  = "failed"
)

// Certificate issuers of an endpoint.
const (
	IssuerACME     = "acme"     // ACME authority (Let's Encrypt), DNS-01
	IssuerInternal = "internal" // the console's internal CA
	IssuerSelf     = "self"     // self-signed
)

// Issuers are the accepted issuers.
var Issuers = []string{IssuerACME, IssuerInternal, IssuerSelf}

// Services an endpoint can be declared for. They are all served by the
// console's HTTPS listener; only "sso" changes what answers on the name.
var Services = []string{"console", "sso", "enroll", "api", "custom"}

// ServiceSSO restricts a name to the single sign-on: sign-in pages,
// Mon espace, the OAuth 2.0 server and the API for service accounts; the
// administration console does not answer there.
const ServiceSSO = "sso"

// Errors.
var (
	ErrNotFound         = errors.New("endpoint not found")
	ErrExists           = errors.New("this endpoint already exists")
	ErrInvalidHostname  = errors.New("invalid host name")
	ErrInternalName     = errors.New("an ACME authority cannot validate an internal name")
	ErrInvalidService   = errors.New("unknown service")
	ErrNotConfigured    = errors.New("the ACME account and a DNS provider must be configured")
	ErrInvalidEmail     = errors.New("invalid account e-mail address")
	ErrProviderNotFound = errors.New("DNS provider not found")
	ErrInvalidIssuer    = errors.New("unknown certificate issuer")
	ErrNoInternalCA     = errors.New("no internal CA: the console does not use automatic TLS")
)

// Settings are the ACME account settings (no secret).
type Settings struct {
	Email   string `json:"email"`
	Staging bool   `json:"staging"`
	// DirectoryURL is the ACME directory in use.
	DirectoryURL string `json:"directory_url"`
	// Generation counts the changes of the certificate set.
	Generation int64 `json:"generation"`

	accountKey []byte // sealed
}

// AuditView is the settings as recorded in audit.
func (s Settings) AuditView() map[string]any {
	return map[string]any{"email": s.Email, "staging": s.Staging}
}

// Endpoint is a public host name and its certificate.
type Endpoint struct {
	ID        string     `json:"id"`
	Hostname  string     `json:"hostname"`
	Service   string     `json:"service"`
	Issuer    string     `json:"issuer"`
	Status    string     `json:"status"`
	LastError string     `json:"last_error,omitempty"`
	Staging   bool       `json:"staging"`
	IssuedAt  *time.Time `json:"issued_at,omitempty"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`

	certPEM string
}

// AuditView is the endpoint as recorded in audit (never the key).
func (e Endpoint) AuditView() map[string]any {
	return map[string]any{
		"hostname": e.Hostname, "service": e.Service, "issuer": e.Issuer, "status": e.Status,
		"staging": e.Staging, "not_after": e.NotAfter,
	}
}

// Service manages the endpoints.
type Service struct {
	pool  *pgxpool.Pool
	box   *secretbox.Box
	queue *tasks.Queue
	log   *slog.Logger

	// DirectoryURL overrides the ACME directory (a private ACME authority,
	// or a test one). Empty means Let's Encrypt (production or staging).
	DirectoryURL string
	// HTTPClient talks to the ACME authority (nil: default).
	HTTPClient *http.Client
	// LocalDir, when set, receives the certificates for this console
	// (the primary's; the companions fill the others').
	LocalDir string
	// InternalCA signs a certificate for a name with the console's
	// internal CA (automatic TLS on the primary); nil without one.
	InternalCA func(hostname string) (certPEM, keyPEM string, notAfter time.Time, err error)

	// Build returns the provider of a kind with its settings (tests).
	Build func(kind string, values map[string]string) (Provider, error)
	// LookupCNAME follows the delegation of a challenge name (tests).
	LookupCNAME func(ctx context.Context, name string) (string, error)
	// WaitTXT waits until the challenge record is published (tests).
	WaitTXT func(ctx context.Context, zone, fqdn, value string) error
}

// New returns a Service.
func New(pool *pgxpool.Pool, box *secretbox.Box, queue *tasks.Queue, log *slog.Logger) *Service {
	return &Service{
		pool: pool, box: box, queue: queue, log: log,
		Build: Build, LookupCNAME: net.DefaultResolver.LookupCNAME, WaitTXT: waitAuthoritative,
	}
}

// Register installs the task handlers and the daily renewal check.
func (s *Service) Register(q *tasks.Queue) {
	q.Handle(TaskIssue, func(ctx context.Context, t tasks.Task) error {
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(t.Payload, &p); err != nil {
			return fmt.Errorf("%w: decode payload: %w", tasks.ErrPermanent, err)
		}
		if err := s.Issue(ctx, p.ID); err != nil {
			// Never retried at once: the authorities limit failed
			// validations; the renewal check tries again later.
			return fmt.Errorf("%w: %w", tasks.ErrPermanent, err)
		}
		return nil
	})
	q.Handle(TaskRenew, func(ctx context.Context, _ tasks.Task) error {
		return s.RenewDue(ctx)
	})
	q.Every(TaskRenew, 12*time.Hour)
}

// Additional data binding the sealed secrets to their row (not secrets).
const adAccountKey = "acme_settings:account_key"

func keyAD(id string) []byte { return []byte("endpoints:key:" + id) }

func (s *Service) directory(st Settings) string {
	switch {
	case s.DirectoryURL != "":
		return s.DirectoryURL
	case st.Staging:
		return LetsEncryptStaging
	}
	return LetsEncrypt
}

func (s *Service) settings(ctx context.Context, q db.Querier) (Settings, error) {
	var st Settings
	err := q.QueryRow(ctx, `SELECT email, staging, account_key, generation FROM acme_settings`).
		Scan(&st.Email, &st.Staging, &st.accountKey, &st.Generation)
	if err != nil {
		return st, fmt.Errorf("load ACME settings: %w", err)
	}
	st.DirectoryURL = s.directory(st)
	return st, nil
}

// GetSettings returns the settings.
func (s *Service) GetSettings(ctx context.Context) (Settings, error) {
	return s.settings(ctx, s.pool)
}

// UpdateSettings validates and stores the ACME account settings.
func (s *Service) UpdateSettings(ctx context.Context, email string, staging bool) (Settings, error) {
	email = strings.TrimSpace(email)
	if a, err := mail.ParseAddress(email); err != nil || a.Address != email || !strings.Contains(email, ".") {
		return Settings{}, ErrInvalidEmail
	}
	var out Settings
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := s.settings(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE acme_settings SET email = $1, staging = $2, updated_at = now()`, email, staging); err != nil {
			return fmt.Errorf("store ACME settings: %w", err)
		}
		if out, err = s.settings(ctx, tx); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "endpoints.settings", TargetType: "acme_settings", TargetName: "ACME",
			Before: before.AuditView(), After: out.AuditView(),
		})
	})
	return out, err //nolint:wrapcheck // wrapped in the callback.
}

// configured reports whether certificates can be requested.
func (s *Service) configured(ctx context.Context, q db.Querier) error {
	var ok bool
	if err := q.QueryRow(ctx, `
SELECT (SELECT email <> '' FROM acme_settings) AND EXISTS (SELECT 1 FROM dns_providers)`).Scan(&ok); err != nil {
		return fmt.Errorf("check ACME settings: %w", err)
	}
	if !ok {
		return ErrNotConfigured
	}
	return nil
}

const endpointColumns = `id, hostname, service, issuer, status, last_error, staging, issued_at, not_after, created_at, updated_at, cert_pem`

func scanEndpoint(r pgx.Row) (Endpoint, error) {
	var e Endpoint
	err := r.Scan(&e.ID, &e.Hostname, &e.Service, &e.Issuer, &e.Status, &e.LastError, &e.Staging, &e.IssuedAt, &e.NotAfter,
		&e.CreatedAt, &e.UpdatedAt, &e.certPEM)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, ErrNotFound
	}
	if err != nil {
		return e, fmt.Errorf("scan endpoint: %w", err)
	}
	return e, nil
}

// List returns the endpoints by host name.
func (s *Service) List(ctx context.Context) ([]Endpoint, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+endpointColumns+` FROM endpoints ORDER BY hostname`)
	if err != nil {
		return nil, fmt.Errorf("list endpoints: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Endpoint, error) { return scanEndpoint(r) })
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped by scanEndpoint.
	}
	return out, nil
}

func (s *Service) get(ctx context.Context, q db.Querier, id string) (Endpoint, error) {
	if !validUUID(id) {
		return Endpoint{}, ErrNotFound
	}
	return scanEndpoint(q.QueryRow(ctx, `SELECT `+endpointColumns+` FROM endpoints WHERE id = $1`, id))
}

// Get returns one endpoint.
func (s *Service) Get(ctx context.Context, id string) (Endpoint, error) {
	return s.get(ctx, s.pool, id)
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case !strings.ContainsRune("0123456789abcdefABCDEF", c):
			return false
		}
	}
	return true
}

// internalSuffixes are names no public authority can validate.
var internalSuffixes = []string{".lan", ".local", ".internal", ".home", ".corp", ".localdomain", ".localhost", ".test", ".invalid", ".example", ".home.arpa"}

// CheckHostname normalizes and validates a public host name. adDomain is
// the Active Directory domain (internal).
func CheckHostname(hostname, adDomain string) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if !pubcert.ValidHostname(h) {
		return h, ErrInvalidHostname
	}
	for _, suf := range internalSuffixes {
		if strings.HasSuffix(h, suf) {
			return h, ErrInternalName
		}
	}
	if adDomain != "" && (h == adDomain || strings.HasSuffix(h, "."+adDomain)) {
		return h, ErrInternalName
	}
	return h, nil
}

// InternalCAAvailable tells whether internal CA certificates can be issued.
func (s *Service) InternalCAAvailable() bool { return s.InternalCA != nil }

// ready checks that an issuer can issue now.
func (s *Service) ready(ctx context.Context, q db.Querier, issuer string) error {
	switch issuer {
	case IssuerACME:
		return s.configured(ctx, q)
	case IssuerInternal:
		if s.InternalCA == nil {
			return ErrNoInternalCA
		}
	}
	return nil
}

// Create adds an endpoint and queues its certificate. issuer is one of
// Issuers (empty: ACME).
func (s *Service) Create(ctx context.Context, hostname, service, issuer string) (Endpoint, error) {
	if !slices.Contains(Services, service) {
		return Endpoint{}, ErrInvalidService
	}
	if issuer == "" {
		issuer = IssuerACME
	}
	if !slices.Contains(Issuers, issuer) {
		return Endpoint{}, ErrInvalidIssuer
	}
	var out Endpoint
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		o, err := org.Get(ctx, tx)
		if err != nil && !errors.Is(err, org.ErrNotConfigured) {
			return err //nolint:wrapcheck // wrapped by org.
		}
		h, err := CheckHostname(hostname, o.ADDomain)
		switch {
		case errors.Is(err, ErrInternalName) && issuer != IssuerACME:
			// Internal names are what the internal CA is for.
		case err != nil:
			return err
		}
		if err := s.ready(ctx, tx, issuer); err != nil {
			return err
		}
		var id string
		err = tx.QueryRow(ctx, `
INSERT INTO endpoints (hostname, service, issuer) VALUES ($1, $2, $3) ON CONFLICT (hostname) DO NOTHING RETURNING id`,
			h, service, issuer).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrExists
		}
		if err != nil {
			return fmt.Errorf("create endpoint: %w", err)
		}
		if out, err = s.get(ctx, tx, id); err != nil {
			return err
		}
		if err := audit.Record(ctx, tx, audit.Entry{
			Action: "endpoint.create", TargetType: "endpoint", TargetID: id, TargetName: h, After: out.AuditView(),
		}); err != nil {
			return err //nolint:wrapcheck // wrapped by audit.
		}
		return s.queueIssue(ctx, tx, id)
	})
	return out, err //nolint:wrapcheck // wrapped in the callback.
}

func (s *Service) queueIssue(ctx context.Context, tx pgx.Tx, id string) error {
	if _, err := s.queue.Enqueue(ctx, tx, TaskIssue, map[string]string{"id": id},
		tasks.Options{UniqueKey: TaskIssue + ":" + id, MaxAttempts: 1}); err != nil {
		return fmt.Errorf("queue certificate issuance: %w", err)
	}
	return nil
}

// Renew queues the renewal of an endpoint's certificate now.
func (s *Service) Renew(ctx context.Context, id string) (Endpoint, error) {
	var out Endpoint
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		e, err := s.get(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.ready(ctx, tx, e.Issuer); err != nil {
			return err
		}
		out = e
		if err := audit.Record(ctx, tx, audit.Entry{
			Action: "endpoint.renew", TargetType: "endpoint", TargetID: e.ID, TargetName: e.Hostname,
		}); err != nil {
			return err //nolint:wrapcheck // wrapped by audit.
		}
		return s.queueIssue(ctx, tx, e.ID)
	})
	return out, err //nolint:wrapcheck // wrapped in the callback.
}

// SetService changes the service of an endpoint. The consoles of the
// controllers learn it with the certificates.
func (s *Service) SetService(ctx context.Context, id, service string) (Endpoint, error) {
	if !slices.Contains(Services, service) {
		return Endpoint{}, ErrInvalidService
	}
	var out Endpoint
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		e, err := s.get(ctx, tx, id)
		if err != nil {
			return err
		}
		if e.Service == service {
			out = e
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE endpoints SET service = $2, updated_at = now() WHERE id = $1`, e.ID, service); err != nil {
			return fmt.Errorf("update endpoint: %w", err)
		}
		if e.certPEM != "" {
			if err := bumpGeneration(ctx, tx); err != nil {
				return err
			}
		}
		if out, err = s.get(ctx, tx, e.ID); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "endpoint.update", TargetType: "endpoint", TargetID: e.ID, TargetName: e.Hostname,
			Before: e.AuditView(), After: out.AuditView(),
		})
	})
	if err != nil {
		return Endpoint{}, err //nolint:wrapcheck // wrapped in the callback.
	}
	s.syncLocal(ctx)
	return out, nil
}

// SSOHosts lists the names restricted to the single sign-on.
func (s *Service) SSOHosts(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT hostname FROM endpoints WHERE service = $1`, ServiceSSO)
	if err != nil {
		return nil, fmt.Errorf("list sso endpoints: %w", err)
	}
	hosts, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list sso endpoints: %w", err)
	}
	return hosts, nil
}

// Delete removes an endpoint; its certificate leaves every console.
func (s *Service) Delete(ctx context.Context, id string) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		e, err := s.get(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM endpoints WHERE id = $1`, e.ID); err != nil {
			return fmt.Errorf("delete endpoint: %w", err)
		}
		if e.certPEM != "" {
			if err := bumpGeneration(ctx, tx); err != nil {
				return err
			}
		}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "endpoint.delete", TargetType: "endpoint", TargetID: e.ID, TargetName: e.Hostname, Before: e.AuditView(),
		})
	})
	if err != nil {
		return err //nolint:wrapcheck // wrapped in the callback.
	}
	s.syncLocal(ctx)
	return nil
}

func bumpGeneration(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `UPDATE acme_settings SET generation = generation + 1`); err != nil {
		return fmt.Errorf("bump certificate generation: %w", err)
	}
	return nil
}

// Bundle returns the current certificates for the consoles.
func Bundle(ctx context.Context, q db.Querier, box *secretbox.Box) (dcproto.ConsoleCertsPayload, error) {
	p := dcproto.ConsoleCertsPayload{Certs: []dcproto.ConsoleCert{}}
	if err := q.QueryRow(ctx, `SELECT generation FROM acme_settings`).Scan(&p.Generation); err != nil {
		return p, fmt.Errorf("load certificate generation: %w", err)
	}
	rows, err := q.Query(ctx, `
SELECT id, hostname, cert_pem, key_pem, service FROM endpoints WHERE cert_pem <> '' AND key_pem IS NOT NULL ORDER BY hostname`)
	if err != nil {
		return p, fmt.Errorf("load certificates: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var c dcproto.ConsoleCert
		var sealed []byte
		var service string
		if err := rows.Scan(&id, &c.Hostname, &c.CertPEM, &sealed, &service); err != nil {
			return p, fmt.Errorf("scan certificate: %w", err)
		}
		key, err := box.Open(sealed, keyAD(id))
		if err != nil {
			return p, fmt.Errorf("open %s key: %w", c.Hostname, err)
		}
		c.KeyPEM = string(key)
		if service == ServiceSSO {
			c.Service = ServiceSSO
		}
		p.Certs = append(p.Certs, c)
	}
	if err := rows.Err(); err != nil {
		return p, fmt.Errorf("load certificates: %w", err)
	}
	return p, nil
}

// Generation returns the current certificate generation.
func Generation(ctx context.Context, q db.Querier) (int64, error) {
	var g int64
	if err := q.QueryRow(ctx, `SELECT generation FROM acme_settings`).Scan(&g); err != nil {
		return 0, fmt.Errorf("load certificate generation: %w", err)
	}
	return g, nil
}

// SyncLocal writes the certificates for this console (primary).
func (s *Service) SyncLocal(ctx context.Context) error {
	if s.LocalDir == "" {
		return nil
	}
	p, err := Bundle(ctx, s.pool, s.box)
	if err != nil {
		return err
	}
	_, err = pubcert.Write(s.LocalDir, p.Certs, -1, -1)
	return err //nolint:wrapcheck // wrapped by pubcert.
}

func (s *Service) syncLocal(ctx context.Context) {
	if err := s.SyncLocal(ctx); err != nil {
		s.log.Warn("public certificates not written for this console", "err", err)
	}
}

// RenewDue queues the certificates that are missing or due for renewal,
// except those that failed recently.
func (s *Service) RenewDue(ctx context.Context) error {
	issuers := []string{IssuerSelf}
	if s.InternalCA != nil {
		issuers = append(issuers, IssuerInternal)
	}
	if err := s.configured(ctx, s.pool); err == nil {
		issuers = append(issuers, IssuerACME)
	} else if !errors.Is(err, ErrNotConfigured) {
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped in the callback.
		rows, err := tx.Query(ctx, `
SELECT id FROM endpoints
WHERE status <> 'issuing' AND issuer = ANY($3) AND (not_after IS NULL OR issued_at IS NULL
       OR not_after < now() + LEAST(make_interval(secs => $1), (not_after - issued_at) / 3))
  AND NOT (status = 'failed' AND updated_at > now() - make_interval(secs => $2))`,
			RenewBefore.Seconds(), retryAfter.Seconds(), issuers)
		if err != nil {
			return fmt.Errorf("find certificates to renew: %w", err)
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("find certificates to renew: %w", err)
		}
		for _, id := range ids {
			if err := s.queueIssue(ctx, tx, id); err != nil {
				return err
			}
		}
		return nil
	})
}
