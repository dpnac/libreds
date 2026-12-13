// Package endpoints manages the console's public endpoints: host names
// served with a certificate from an ACME authority (Let's Encrypt by
// default), validated over DNS-01 through the DNS provider's API so that
// several servers can share one name without opening port 80.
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
	"net/http"
	"net/mail"
	"net/url"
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

// Services an endpoint can be declared for. They are all served by the
// console's HTTPS listener; the service is informative.
var Services = []string{"console", "enroll", "api", "custom"}

// Errors.
var (
	ErrNotFound        = errors.New("endpoint not found")
	ErrExists          = errors.New("this endpoint already exists")
	ErrInvalidHostname = errors.New("invalid host name")
	ErrInternalName    = errors.New("an ACME authority cannot validate an internal name")
	ErrInvalidService  = errors.New("unknown service")
	ErrNotConfigured   = errors.New("the ACME account and the DNS provider are not configured")
	ErrInvalidEmail    = errors.New("invalid account e-mail address")
	ErrInvalidURL      = errors.New("invalid DNS provider API URL")
	ErrInvalidServerID = errors.New("invalid DNS provider server id")
)

// Settings are the ACME account and DNS provider settings (no secret).
type Settings struct {
	Email        string `json:"email"`
	Staging      bool   `json:"staging"`
	DNSProvider  string `json:"dns_provider"`
	DNSAPIURL    string `json:"dns_api_url"`
	DNSServerID  string `json:"dns_server_id"`
	DNSAPIKeySet bool   `json:"dns_api_key_set"`
	// DirectoryURL is the ACME directory in use.
	DirectoryURL string `json:"directory_url"`
	// Generation counts the changes of the certificate set.
	Generation int64 `json:"generation"`

	apiKey     []byte // sealed
	accountKey []byte // sealed
}

// Configured reports whether certificates can be requested.
func (s Settings) Configured() bool {
	return s.Email != "" && s.DNSAPIURL != "" && s.DNSAPIKeySet
}

// AuditView is the settings as recorded in audit.
func (s Settings) AuditView() map[string]any {
	return map[string]any{
		"email": s.Email, "staging": s.Staging, "dns_provider": s.DNSProvider,
		"dns_api_url": s.DNSAPIURL, "dns_server_id": s.DNSServerID, "dns_api_key_set": s.DNSAPIKeySet,
	}
}

// SettingsUpdate changes the settings. A nil DNSAPIKey keeps the stored one.
type SettingsUpdate struct {
	Email       string
	Staging     bool
	DNSAPIURL   string
	DNSServerID string
	DNSAPIKey   *string
}

// Endpoint is a public host name and its certificate.
type Endpoint struct {
	ID        string     `json:"id"`
	Hostname  string     `json:"hostname"`
	Service   string     `json:"service"`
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
		"hostname": e.Hostname, "service": e.Service, "status": e.Status,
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

	// NewDNS builds the challenge publisher from the settings (tests).
	NewDNS func(s Settings, apiKey string) ChallengeDNS
	// WaitTXT waits until the challenge record is published (tests).
	WaitTXT func(ctx context.Context, zone, fqdn, value string) error
}

// New returns a Service.
func New(pool *pgxpool.Pool, box *secretbox.Box, queue *tasks.Queue, log *slog.Logger) *Service {
	s := &Service{pool: pool, box: box, queue: queue, log: log}
	s.NewDNS = func(st Settings, apiKey string) ChallengeDNS {
		return &PowerDNS{BaseURL: st.DNSAPIURL, ServerID: st.DNSServerID, APIKey: apiKey}
	}
	s.WaitTXT = waitAuthoritative
	return s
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

// Additional data binding the sealed secrets to their column (not secrets).
const (
	adAPIKey     = "acme_settings:dns_api_key" //nolint:gosec // G101: a label, not a credential.
	adAccountKey = "acme_settings:account_key"
)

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
	err := q.QueryRow(ctx, `
SELECT email, staging, dns_provider, dns_api_url, dns_server_id, dns_api_key, account_key, generation
FROM acme_settings`).Scan(&st.Email, &st.Staging, &st.DNSProvider, &st.DNSAPIURL, &st.DNSServerID,
		&st.apiKey, &st.accountKey, &st.Generation)
	if err != nil {
		return st, fmt.Errorf("load ACME settings: %w", err)
	}
	st.DNSAPIKeySet = len(st.apiKey) > 0
	st.DirectoryURL = s.directory(st)
	return st, nil
}

// GetSettings returns the settings.
func (s *Service) GetSettings(ctx context.Context) (Settings, error) {
	return s.settings(ctx, s.pool)
}

// UpdateSettings validates and stores the settings.
func (s *Service) UpdateSettings(ctx context.Context, u SettingsUpdate) (Settings, error) {
	u.Email = strings.TrimSpace(u.Email)
	if a, err := mail.ParseAddress(u.Email); err != nil || a.Address != u.Email || !strings.Contains(u.Email, ".") {
		return Settings{}, ErrInvalidEmail
	}
	u.DNSAPIURL = strings.TrimRight(strings.TrimSpace(u.DNSAPIURL), "/")
	if pu, err := url.Parse(u.DNSAPIURL); err != nil || (pu.Scheme != "https" && pu.Scheme != "http") ||
		pu.Host == "" || pu.User != nil || pu.RawQuery != "" {
		return Settings{}, ErrInvalidURL
	}
	u.DNSServerID = strings.TrimSpace(u.DNSServerID)
	if u.DNSServerID == "" {
		u.DNSServerID = "localhost"
	}
	if strings.ContainsAny(u.DNSServerID, "/?# ") {
		return Settings{}, ErrInvalidServerID
	}
	var sealed []byte
	if u.DNSAPIKey != nil && strings.TrimSpace(*u.DNSAPIKey) != "" {
		b, err := s.box.Seal([]byte(strings.TrimSpace(*u.DNSAPIKey)), []byte(adAPIKey))
		if err != nil {
			return Settings{}, fmt.Errorf("seal DNS API key: %w", err)
		}
		sealed = b
	}
	var out Settings
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := s.settings(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
UPDATE acme_settings SET email = $1, staging = $2, dns_api_url = $3, dns_server_id = $4,
  dns_api_key = COALESCE($5, dns_api_key), updated_at = now()`,
			u.Email, u.Staging, u.DNSAPIURL, u.DNSServerID, sealed); err != nil {
			return fmt.Errorf("store ACME settings: %w", err)
		}
		if out, err = s.settings(ctx, tx); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "endpoints.settings", TargetType: "acme_settings", TargetName: "ACME",
			Before: before.AuditView(), After: out.AuditView(),
			Details: map[string]any{"dns_api_key_changed": sealed != nil},
		})
	})
	return out, err //nolint:wrapcheck // wrapped in the callback.
}

// dnsFor returns the challenge publisher of the settings.
func (s *Service) dnsFor(st Settings) (ChallengeDNS, error) {
	if !st.Configured() {
		return nil, ErrNotConfigured
	}
	key, err := s.box.Open(st.apiKey, []byte(adAPIKey))
	if err != nil {
		return nil, fmt.Errorf("open DNS API key: %w", err)
	}
	return s.NewDNS(st, string(key)), nil
}

// CheckDNS checks the DNS provider settings: the zone holding hostname
// (or, with no host name, that the API answers).
func (s *Service) CheckDNS(ctx context.Context, hostname string) (string, error) {
	st, err := s.GetSettings(ctx)
	if err != nil {
		return "", err
	}
	d, err := s.dnsFor(st)
	if err != nil {
		return "", err
	}
	if hostname == "" {
		if p, ok := d.(*PowerDNS); ok {
			_, err := p.Zones(ctx)
			return "", err
		}
		return "", nil
	}
	return d.Zone(ctx, "_acme-challenge."+hostname)
}

const endpointColumns = `id, hostname, service, status, last_error, staging, issued_at, not_after, created_at, updated_at, cert_pem`

func scanEndpoint(r pgx.Row) (Endpoint, error) {
	var e Endpoint
	err := r.Scan(&e.ID, &e.Hostname, &e.Service, &e.Status, &e.LastError, &e.Staging, &e.IssuedAt, &e.NotAfter,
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

// Create adds an endpoint and queues its certificate.
func (s *Service) Create(ctx context.Context, hostname, service string) (Endpoint, error) {
	if !slices.Contains(Services, service) {
		return Endpoint{}, ErrInvalidService
	}
	var out Endpoint
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		o, err := org.Get(ctx, tx)
		if err != nil && !errors.Is(err, org.ErrNotConfigured) {
			return err //nolint:wrapcheck // wrapped by org.
		}
		h, err := CheckHostname(hostname, o.ADDomain)
		if err != nil {
			return err
		}
		st, err := s.settings(ctx, tx)
		if err != nil {
			return err
		}
		if !st.Configured() {
			return ErrNotConfigured
		}
		var id string
		err = tx.QueryRow(ctx, `
INSERT INTO endpoints (hostname, service) VALUES ($1, $2) ON CONFLICT (hostname) DO NOTHING RETURNING id`,
			h, service).Scan(&id)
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
		st, err := s.settings(ctx, tx)
		if err != nil {
			return err
		}
		if !st.Configured() {
			return ErrNotConfigured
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
SELECT id, hostname, cert_pem, key_pem FROM endpoints WHERE cert_pem <> '' AND key_pem IS NOT NULL ORDER BY hostname`)
	if err != nil {
		return p, fmt.Errorf("load certificates: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var c dcproto.ConsoleCert
		var sealed []byte
		if err := rows.Scan(&id, &c.Hostname, &c.CertPEM, &sealed); err != nil {
			return p, fmt.Errorf("scan certificate: %w", err)
		}
		key, err := box.Open(sealed, keyAD(id))
		if err != nil {
			return p, fmt.Errorf("open %s key: %w", c.Hostname, err)
		}
		c.KeyPEM = string(key)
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
	st, err := s.GetSettings(ctx)
	if err != nil || !st.Configured() {
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped in the callback.
		rows, err := tx.Query(ctx, `
SELECT id FROM endpoints
WHERE status <> 'issuing' AND (not_after IS NULL OR issued_at IS NULL
       OR not_after < now() + LEAST(make_interval(secs => $1), (not_after - issued_at) / 3))
  AND NOT (status = 'failed' AND updated_at > now() - make_interval(secs => $2))`,
			RenewBefore.Seconds(), retryAfter.Seconds())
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
