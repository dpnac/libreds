// Package webhooks sends the audit events to HTTP endpoints, signed with a
// secret shared with each endpoint (HMAC-SHA256).
//
// A trigger on audit_events (migration 0048) queues one delivery per
// subscribed webhook in the transaction of the change; Run sends them from
// the primary, with retries, and prunes the old ones.
package webhooks

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/secretbox"
)

// Limits.
const (
	MaxWebhooks  = 20
	maxEvents    = 100
	maxURL       = 2048
	maxName      = 100
	maxCA        = 64 << 10
	secretPrefix = "lds_whs_" //nolint:gosec // a prefix, not a secret.
	// TargetType is the audit target type of a webhook.
	TargetType = "webhook"
	// previousFor is how long a replaced secret still signs.
	previousFor = 24 * time.Hour
)

// Errors.
var (
	ErrNotFound = errors.New("webhook not found")
	ErrTooMany  = errors.New("too many webhooks")
	// ErrPending: the delivery is already waiting to be sent.
	ErrPending = errors.New("delivery pending")
)

// FieldErrors maps JSON fields to error codes.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

// Webhook is an endpoint and the events it receives. The secret is never
// returned, only its last characters.
type Webhook struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	URL             string     `json:"url"`
	Events          []string   `json:"events"`
	IncludeFailures bool       `json:"include_failures"`
	Enabled         bool       `json:"enabled"`
	CACertificate   string     `json:"ca_certificate"`
	SecretHint      string     `json:"secret_hint"`
	PreviousUntil   *time.Time `json:"previous_secret_until,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
	LastAttemptAt   *time.Time `json:"last_attempt_at,omitempty"`
	LastSuccessAt   *time.Time `json:"last_success_at,omitempty"`
	LastStatus      *int       `json:"last_status,omitempty"`
	LastError       string     `json:"last_error"`
	Failures        int        `json:"failures"`
	Pending         int        `json:"pending"`
}

// auditView is what the audit keeps: no secret, no query string (it may
// carry a token of the receiving service).
func (w Webhook) auditView() map[string]any {
	return map[string]any{
		"name": w.Name, "url": RedactURL(w.URL), "events": w.Events,
		"include_failures": w.IncludeFailures, "enabled": w.Enabled, "ca_certificate": w.CACertificate != "",
	}
}

// Input creates or changes a webhook; nil fields are left as they are.
type Input struct {
	Name            *string   `json:"name"`
	URL             *string   `json:"url"`
	Events          *[]string `json:"events"`
	IncludeFailures *bool     `json:"include_failures"`
	Enabled         *bool     `json:"enabled"`
	CACertificate   *string   `json:"ca_certificate"`
}

// Created is a new webhook with its secret, shown once.
type Created struct {
	Webhook Webhook `json:"webhook"`
	Secret  string  `json:"secret"`
}

// Service manages the webhooks and sends their deliveries.
type Service struct {
	pool *pgxpool.Pool
	box  *secretbox.Box
	// CAFile is the console's internal CA (PEM), trusted with the system
	// roots; empty or missing: system roots only.
	CAFile string
	// Version goes in the User-Agent.
	Version string
	// Timeout of one attempt.
	Timeout time.Duration
	now     func() time.Time
}

// New returns a service.
func New(pool *pgxpool.Pool, box *secretbox.Box) *Service {
	return &Service{pool: pool, box: box, Timeout: 10 * time.Second, now: time.Now}
}

const columns = `w.id, w.name, w.url, w.events, w.include_failures, w.enabled, w.ca_certificate, w.secret_hint,
    CASE WHEN w.previous_until > now() THEN w.previous_until END, w.created_at, w.updated_at,
    w.last_attempt_at, w.last_success_at, w.last_status, w.last_error, w.failures,
    (SELECT count(*) FROM webhook_deliveries d WHERE d.webhook_id = w.id AND d.state = 'pending')`

func scan(row pgx.Row) (Webhook, error) {
	var w Webhook
	err := row.Scan(&w.ID, &w.Name, &w.URL, &w.Events, &w.IncludeFailures, &w.Enabled, &w.CACertificate, &w.SecretHint,
		&w.PreviousUntil, &w.CreatedAt, &w.UpdatedAt, &w.LastAttemptAt, &w.LastSuccessAt, &w.LastStatus, &w.LastError,
		&w.Failures, &w.Pending)
	if w.Events == nil {
		w.Events = []string{}
	}
	return w, err //nolint:wrapcheck // wrapped by the callers.
}

// List returns the webhooks, by name.
func (s *Service) List(ctx context.Context) ([]Webhook, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+columns+` FROM webhooks w ORDER BY lower(w.name), w.url, w.id`)
	if err != nil {
		return nil, fmt.Errorf("list webhooks: %w", err)
	}
	defer rows.Close()
	out := []Webhook{}
	for rows.Next() {
		w, err := scan(rows)
		if err != nil {
			return nil, fmt.Errorf("list webhooks: %w", err)
		}
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list webhooks: %w", err)
	}
	return out, nil
}

// Get returns one webhook.
func (s *Service) Get(ctx context.Context, id string) (Webhook, error) {
	return get(ctx, s.pool, id, false)
}

func get(ctx context.Context, q db.Querier, id string, lock bool) (Webhook, error) {
	if !validID(id) {
		return Webhook{}, ErrNotFound
	}
	sql := `SELECT ` + columns + ` FROM webhooks w WHERE w.id = $1`
	if lock {
		sql += ` FOR UPDATE`
	}
	w, err := scan(q.QueryRow(ctx, sql, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Webhook{}, ErrNotFound
	}
	if err != nil {
		return Webhook{}, fmt.Errorf("get webhook: %w", err)
	}
	return w, nil
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func validID(id string) bool { return uuidRe.MatchString(id) }

// Create adds a webhook and returns its secret, shown once.
func (s *Service) Create(ctx context.Context, in Input) (Created, error) {
	w := Webhook{Enabled: true}
	if err := apply(&w, in, true); err != nil {
		return Created{}, err
	}
	secret, err := newSecret()
	if err != nil {
		return Created{}, err
	}
	var out Created
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM webhooks`).Scan(&n); err != nil {
			return fmt.Errorf("count webhooks: %w", err)
		}
		if n >= MaxWebhooks {
			return ErrTooMany
		}
		var id string
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()`).Scan(&id); err != nil {
			return fmt.Errorf("webhook id: %w", err)
		}
		sealed, err := s.box.Seal([]byte(secret), additional(id))
		if err != nil {
			return fmt.Errorf("seal webhook secret: %w", err)
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO webhooks (id, name, url, events, include_failures, enabled, ca_certificate, secret, secret_hint)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			id, w.Name, w.URL, w.Events, w.IncludeFailures, w.Enabled, w.CACertificate, sealed, hint(secret)); err != nil {
			return fmt.Errorf("create webhook: %w", err)
		}
		created, err := get(ctx, tx, id, false)
		if err != nil {
			return err
		}
		out = Created{Webhook: created, Secret: secret}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "webhook.create", TargetType: TargetType, TargetID: id, TargetName: label(created),
			After: created.auditView(),
		})
	})
	return out, err //nolint:wrapcheck // wrapped inside.
}

// Update changes a webhook.
func (s *Service) Update(ctx context.Context, id string, in Input) (Webhook, error) {
	var out Webhook
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		old, err := get(ctx, tx, id, true)
		if err != nil {
			return err
		}
		w := old
		w.Events = slices.Clone(old.Events)
		if err := apply(&w, in, false); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
UPDATE webhooks SET name = $2, url = $3, events = $4, include_failures = $5, enabled = $6, ca_certificate = $7,
    updated_at = now(), failures = CASE WHEN $6 AND NOT enabled THEN 0 ELSE failures END
WHERE id = $1`, id, w.Name, w.URL, w.Events, w.IncludeFailures, w.Enabled, w.CACertificate); err != nil {
			return fmt.Errorf("update webhook: %w", err)
		}
		if out, err = get(ctx, tx, id, false); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "webhook.update", TargetType: TargetType, TargetID: id, TargetName: label(out),
			Before: old.auditView(), After: out.auditView(),
		})
	})
	return out, err //nolint:wrapcheck // wrapped inside.
}

// Delete removes a webhook and its deliveries.
func (s *Service) Delete(ctx context.Context, id string) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		old, err := get(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM webhooks WHERE id = $1`, id); err != nil {
			return fmt.Errorf("delete webhook: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "webhook.delete", TargetType: TargetType, TargetID: id, TargetName: label(old),
			Before: old.auditView(),
		})
	})
}

// RotateSecret gives the webhook a new secret, shown once. The previous
// one still signs for 24 hours, so the receiver can change it in time.
func (s *Service) RotateSecret(ctx context.Context, id string) (Created, error) {
	secret, err := newSecret()
	if err != nil {
		return Created{}, err
	}
	var out Created
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := get(ctx, tx, id, true); err != nil {
			return err
		}
		sealed, err := s.box.Seal([]byte(secret), additional(id))
		if err != nil {
			return fmt.Errorf("seal webhook secret: %w", err)
		}
		if _, err := tx.Exec(ctx, `
UPDATE webhooks SET previous_secret = secret, previous_until = now() + make_interval(secs => $3),
    secret = $2, secret_hint = $4, updated_at = now()
WHERE id = $1`, id, sealed, previousFor.Seconds(), hint(secret)); err != nil {
			return fmt.Errorf("rotate webhook secret: %w", err)
		}
		w, err := get(ctx, tx, id, false)
		if err != nil {
			return err
		}
		out = Created{Webhook: w, Secret: secret}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "webhook.secret", TargetType: TargetType, TargetID: id, TargetName: label(w),
			Details: map[string]any{"previous_until": w.PreviousUntil},
		})
	})
	return out, err //nolint:wrapcheck // wrapped inside.
}

func additional(id string) []byte { return []byte("webhook:" + id) }

func newSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("webhook secret: %w", err)
	}
	return secretPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func hint(secret string) string { return secret[len(secret)-4:] }

func label(w Webhook) string {
	if w.Name != "" {
		return w.Name
	}
	return RedactURL(w.URL)
}

// RedactURL drops the user information, query and fragment of a URL.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	q := u.RawQuery != ""
	u.User, u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = nil, "", "", "", false
	s := u.String()
	if q {
		s += "?…"
	}
	return s
}

var eventRe = regexp.MustCompile(`^(\*|[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*(\.\*)?)$`)

// apply checks in and copies it into w.
func apply(w *Webhook, in Input, create bool) error {
	fe := FieldErrors{}
	if in.Name != nil {
		w.Name = strings.TrimSpace(*in.Name)
		if len([]rune(w.Name)) > maxName {
			fe["name"] = "too_long"
		}
	}
	if in.URL != nil {
		w.URL = strings.TrimSpace(*in.URL)
		if code := checkURL(w.URL); code != "" {
			fe["url"] = code
		}
	} else if create {
		fe["url"] = "required"
	}
	if in.Events != nil {
		w.Events = cleanEvents(*in.Events, fe)
	} else if create {
		fe["events"] = "required"
	}
	if in.IncludeFailures != nil {
		w.IncludeFailures = *in.IncludeFailures
	}
	if in.Enabled != nil {
		w.Enabled = *in.Enabled
	}
	if in.CACertificate != nil {
		w.CACertificate = strings.TrimSpace(*in.CACertificate)
		if w.CACertificate != "" {
			if len(w.CACertificate) > maxCA {
				fe["ca_certificate"] = "too_long"
			} else if _, err := parseCAs(w.CACertificate); err != nil {
				fe["ca_certificate"] = "invalid"
			} else {
				w.CACertificate += "\n"
			}
		}
	}
	if len(fe) > 0 {
		return fe
	}
	return nil
}

func cleanEvents(in []string, fe FieldErrors) []string {
	out := []string{}
	for i, e := range in {
		e = strings.TrimSpace(e)
		if !eventRe.MatchString(e) || len(e) > 100 {
			fe["events."+strconv.Itoa(i)] = "invalid"
			continue
		}
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	switch {
	case len(out) == 0 && len(fe) == 0:
		fe["events"] = "required"
	case len(out) > maxEvents:
		fe["events"] = "too_many"
	}
	slices.Sort(out)
	if slices.Contains(out, "*") {
		out = []string{"*"}
	}
	return out
}

// checkURL returns an error code, or "" for a URL webhooks can be sent to:
// HTTPS, or HTTP to this host only (the events carry personal data).
func checkURL(raw string) string {
	if raw == "" {
		return "required"
	}
	if len(raw) > maxURL {
		return "too_long"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "invalid"
	}
	if u.User != nil {
		return "credentials"
	}
	if u.Fragment != "" {
		return "invalid"
	}
	if u.Scheme == "http" && !loopback(u.Hostname()) {
		return "https_required"
	}
	return ""
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// parseCAs reads one or more PEM certificates.
func parseCAs(s string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, errors.New("not a certificate")
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("no certificate")
	}
	return out, nil
}
