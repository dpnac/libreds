package webhooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
)

// Headers of a delivery.
const (
	HeaderEvent     = "X-LibreDS-Event"
	HeaderDelivery  = "X-LibreDS-Delivery"
	HeaderTimestamp = "X-LibreDS-Timestamp"
	HeaderSignature = "X-LibreDS-Signature"
)

const (
	// maxAttempts before a delivery is given up.
	maxAttempts = 8
	// claimBatch: deliveries taken at each round.
	claimBatch = 50
	// keepFinished: how long sent and failed deliveries are listed.
	keepFinished = 30 * 24 * time.Hour
)

// backoff[n] is the wait after the n+1-th failed attempt.
var backoff = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour}

// Sign returns the hexadecimal HMAC-SHA256, keyed by the secret, of
// "<timestamp>.<body>".
func Sign(secret string, timestamp int64, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(strconv.FormatInt(timestamp, 10) + "."))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// Payload is the JSON body of a delivery: the audit event.
type Payload struct {
	EventID    int64           `json:"event_id,omitempty"`
	Type       string          `json:"type"`
	OccurredAt time.Time       `json:"occurred_at"`
	Outcome    string          `json:"outcome,omitempty"`
	Actor      *Actor          `json:"actor,omitempty"`
	Target     *Target         `json:"target,omitempty"`
	Before     json.RawMessage `json:"before,omitempty"`
	After      json.RawMessage `json:"after,omitempty"`
	Details    json.RawMessage `json:"details,omitempty"`
	WebhookID  string          `json:"webhook_id,omitempty"`
}

// Actor of an event.
type Actor struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
	IP   string `json:"ip,omitempty"`
}

// Target of an event.
type Target struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// Attempt is the result of one send.
type Attempt struct {
	Status     int    `json:"status,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMS int    `json:"duration_ms"`
}

// OK reports a 2xx answer.
func (a Attempt) OK() bool { return a.Error == "" }

// endpoint is what a send needs.
type endpoint struct {
	id, url, ca string
	secrets     []string // current first
}

func (s *Service) endpoint(ctx context.Context, q db.Querier, id string) (endpoint, error) {
	var e endpoint
	var cur, prev []byte
	err := q.QueryRow(ctx, `
SELECT url, ca_certificate, secret, CASE WHEN previous_until > now() THEN previous_secret END
FROM webhooks WHERE id = $1`, id).Scan(&e.url, &e.ca, &cur, &prev)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, ErrNotFound
	}
	if err != nil {
		return e, fmt.Errorf("read webhook: %w", err)
	}
	e.id = id
	for _, sealed := range [][]byte{cur, prev} {
		if sealed == nil {
			continue
		}
		p, err := s.box.Open(sealed, additional(id))
		if err != nil {
			return e, fmt.Errorf("open webhook secret: %w", err)
		}
		e.secrets = append(e.secrets, string(p))
	}
	return e, nil
}

// client returns an HTTP client trusting the system roots, the console's
// internal CA and the webhook's own CA certificates. Redirects are not
// followed: the address is the one the administrator gave.
func (s *Service) client(e endpoint) *http.Client {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if s.CAFile != "" {
		if b, err := os.ReadFile(s.CAFile); err == nil {
			roots.AppendCertsFromPEM(b)
		}
	}
	if e.ca != "" {
		if cs, err := parseCAs(e.ca); err == nil {
			for _, c := range cs {
				roots.AddCert(c)
			}
		}
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   s.Timeout,
		ResponseHeaderTimeout: s.Timeout,
		MaxIdleConns:          2,
		IdleConnTimeout:       30 * time.Second,
		DialContext:           (&net.Dialer{Timeout: s.Timeout}).DialContext,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       s.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// send posts one payload.
func (s *Service) send(ctx context.Context, c *http.Client, e endpoint, delivery, event string, body []byte) Attempt {
	start := time.Now()
	ts := s.now().Unix()
	sigs := make([]string, 0, len(e.secrets))
	for _, sec := range e.secrets {
		sigs = append(sigs, "v1="+Sign(sec, ts, body))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(body))
	if err != nil {
		return Attempt{Error: "invalid_url"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "LibreDS-Webhooks/"+s.Version)
	req.Header.Set(HeaderEvent, event)
	req.Header.Set(HeaderDelivery, delivery)
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderSignature, strings.Join(sigs, ","))
	res, err := c.Do(req)
	a := Attempt{}
	if err != nil {
		a.Error = classify(err)
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
		_ = res.Body.Close()
		a.Status = res.StatusCode
		switch {
		case res.StatusCode >= 300 && res.StatusCode < 400:
			a.Error = "redirect"
		case res.StatusCode < 200 || res.StatusCode >= 300:
			a.Error = "http_status"
		}
	}
	a.DurationMS = int(time.Since(start) / time.Millisecond)
	return a
}

// classify turns a transport error into a stable code. The message itself
// is not kept: it can hold the URL and its query.
func classify(err error) string {
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	var netErr net.Error
	switch {
	case errors.As(err, &dnsErr):
		return "dns"
	case errors.As(err, &certErr), errors.As(err, &unknownAuth), errors.As(err, &hostErr), errors.As(err, &invalid):
		return "tls_certificate"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case strings.Contains(err.Error(), "tls:"):
		return "tls"
	case strings.Contains(err.Error(), "connection refused"):
		return "refused"
	default:
		return "connection"
	}
}

// Test sends a ping to the webhook now and records the result in the
// audit.
func (s *Service) Test(ctx context.Context, id string) (Attempt, error) {
	w, err := s.Get(ctx, id)
	if err != nil {
		return Attempt{}, err
	}
	e, err := s.endpoint(ctx, s.pool, id)
	if err != nil {
		return Attempt{}, err
	}
	body, err := json.Marshal(Payload{Type: "ping", OccurredAt: s.now().UTC(), WebhookID: id})
	if err != nil {
		return Attempt{}, fmt.Errorf("ping: %w", err)
	}
	c := s.client(e)
	a := s.send(ctx, c, e, "ping", "ping", body)
	c.CloseIdleConnections()
	outcome := audit.Success
	if !a.OK() {
		outcome = audit.Failure
	}
	err = audit.Record(context.WithoutCancel(ctx), s.pool, audit.Entry{
		Action: "webhook.test", TargetType: TargetType, TargetID: id, TargetName: label(w), Outcome: outcome,
		Details: map[string]any{"status": a.Status, "error": a.Error, "duration_ms": a.DurationMS},
	})
	return a, err //nolint:wrapcheck // wrapped by audit.
}

// Delivery is one event queued for a webhook.
type Delivery struct {
	ID            int64      `json:"id"`
	EventID       int64      `json:"event_id"`
	EventType     string     `json:"event_type"`
	State         string     `json:"state"`
	Attempts      int        `json:"attempts"`
	NextAttemptAt *time.Time `json:"next_attempt_at,omitempty"`
	LastStatus    *int       `json:"last_status,omitempty"`
	LastError     string     `json:"last_error"`
	DurationMS    *int       `json:"duration_ms,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}

// Deliveries returns the latest deliveries of a webhook, newest first,
// before the delivery id given (0: from the newest).
func (s *Service) Deliveries(ctx context.Context, id string, before int64, limit int) ([]Delivery, error) {
	if _, err := s.Get(ctx, id); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if before <= 0 {
		before = 1<<63 - 1
	}
	rows, err := s.pool.Query(ctx, `
SELECT id, event_id, event_type, state, attempts, CASE WHEN state = 'pending' THEN next_attempt_at END,
    last_status, last_error, duration_ms, created_at, finished_at
FROM webhook_deliveries WHERE webhook_id = $1 AND id < $2 ORDER BY id DESC LIMIT $3`, id, before, limit)
	if err != nil {
		return nil, fmt.Errorf("list deliveries: %w", err)
	}
	defer rows.Close()
	out := []Delivery{}
	for rows.Next() {
		var d Delivery
		if err := rows.Scan(&d.ID, &d.EventID, &d.EventType, &d.State, &d.Attempts, &d.NextAttemptAt,
			&d.LastStatus, &d.LastError, &d.DurationMS, &d.CreatedAt, &d.FinishedAt); err != nil {
			return nil, fmt.Errorf("list deliveries: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list deliveries: %w", err)
	}
	return out, nil
}

// Retry sends a finished delivery again, from its first attempt.
func (s *Service) Retry(ctx context.Context, id string, delivery int64) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		w, err := get(ctx, tx, id, false)
		if err != nil {
			return err
		}
		var state, event string
		err = tx.QueryRow(ctx, `SELECT state, event_type FROM webhook_deliveries WHERE id = $1 AND webhook_id = $2 FOR UPDATE`,
			delivery, id).Scan(&state, &event)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read delivery: %w", err)
		}
		if state == "pending" {
			return ErrPending
		}
		if _, err := tx.Exec(ctx, `
UPDATE webhook_deliveries SET state = 'pending', attempts = 0, next_attempt_at = now(), finished_at = NULL
WHERE id = $1`, delivery); err != nil {
			return fmt.Errorf("retry delivery: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "webhook.redeliver", TargetType: TargetType, TargetID: id, TargetName: label(w),
			Details: map[string]any{"delivery_id": delivery, "event_type": event, "previous_state": state},
		})
	})
}

// claimed is a delivery taken for sending.
type claimed struct {
	id, event int64
	webhook   string
	eventType string
	attempts  int
}

// DeliverDue sends the deliveries that are due and returns how many were
// taken. Each webhook gets them one after the other, in the order of the
// events (a retried one can arrive after later ones); webhooks are sent
// to in parallel.
func (s *Service) DeliverDue(ctx context.Context) (int, error) {
	// The lease outlives an attempt: another round does not take them.
	rows, err := s.pool.Query(ctx, `
WITH due AS (
    SELECT d.id FROM webhook_deliveries d JOIN webhooks w ON w.id = d.webhook_id
    WHERE d.state = 'pending' AND d.next_attempt_at <= now() AND w.enabled
    ORDER BY d.id LIMIT $1 FOR UPDATE OF d SKIP LOCKED)
UPDATE webhook_deliveries d SET next_attempt_at = now() + interval '5 minutes'
FROM due WHERE d.id = due.id
RETURNING d.id, d.event_id, d.webhook_id, d.event_type, d.attempts`, claimBatch)
	if err != nil {
		return 0, fmt.Errorf("claim deliveries: %w", err)
	}
	byHook := map[string][]claimed{}
	n := 0
	for rows.Next() {
		var c claimed
		if err := rows.Scan(&c.id, &c.event, &c.webhook, &c.eventType, &c.attempts); err != nil {
			rows.Close()
			return 0, fmt.Errorf("claim deliveries: %w", err)
		}
		byHook[c.webhook] = append(byHook[c.webhook], c)
		n++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("claim deliveries: %w", err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, len(byHook))
	for hook, ds := range byHook {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.deliverHook(ctx, hook, ds); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	return n, errors.Join(collect(errs)...)
}

func collect(c <-chan error) []error {
	var out []error
	for err := range c {
		out = append(out, err)
	}
	return out
}

func (s *Service) deliverHook(ctx context.Context, hook string, ds []claimed) error {
	e, err := s.endpoint(ctx, s.pool, hook)
	if errors.Is(err, ErrNotFound) {
		return nil // deleted meanwhile: its deliveries went with it.
	}
	if err != nil {
		return err
	}
	c := s.client(e)
	defer c.CloseIdleConnections()
	for i, d := range ds {
		if ctx.Err() != nil {
			// Stopping: the rest is sent again after the lease.
			return nil
		}
		body, err := s.payload(ctx, d.event)
		if err != nil {
			return err
		}
		a := s.send(ctx, c, e, strconv.FormatInt(d.id, 10), d.eventType, body)
		if ctx.Err() != nil && !a.OK() {
			return nil
		}
		if err := s.record(context.WithoutCancel(ctx), hook, d, a); err != nil {
			return err
		}
		if !a.OK() {
			// The endpoint is failing: the others wait too, rather than
			// each waiting for its own timeout now.
			return s.postpone(context.WithoutCancel(ctx), ds[i+1:], waitAfter(d.attempts+1))
		}
	}
	return nil
}

// postpone gives back the deliveries taken but not tried after a failure:
// they wait as long as the one that failed, without counting an attempt.
func (s *Service) postpone(ctx context.Context, ds []claimed, wait time.Duration) error {
	if len(ds) == 0 {
		return nil
	}
	ids := make([]int64, len(ds))
	for i, d := range ds {
		ids[i] = d.id
	}
	_, err := s.pool.Exec(ctx, `
UPDATE webhook_deliveries SET next_attempt_at = now() + make_interval(secs => $2) WHERE id = ANY($1)`, ids, wait.Seconds())
	if err != nil {
		return fmt.Errorf("postpone deliveries: %w", err)
	}
	return nil
}

func waitAfter(attempts int) time.Duration { return backoff[min(attempts-1, len(backoff)-1)] }

func (s *Service) payload(ctx context.Context, event int64) ([]byte, error) {
	var p Payload
	var actorID *string
	var actorName, ip, ttype, tid, tname string
	var before, after, details []byte
	err := s.pool.QueryRow(ctx, `
SELECT id, occurred_at, actor_id::text, actor_name, actor_ip, action, target_type, target_id, target_name, outcome,
    before, after, details
FROM audit_events WHERE id = $1`, event).Scan(&p.EventID, &p.OccurredAt, &actorID, &actorName, &ip, &p.Type,
		&ttype, &tid, &tname, &p.Outcome, &before, &after, &details)
	if err != nil {
		return nil, fmt.Errorf("read event %d: %w", event, err)
	}
	p.OccurredAt = p.OccurredAt.UTC()
	p.Actor = &Actor{Name: actorName, IP: ip}
	if actorID != nil {
		p.Actor.ID = *actorID
	}
	if ttype != "" || tid != "" {
		p.Target = &Target{Type: ttype, ID: tid, Name: tname}
	}
	p.Before, p.After, p.Details = before, after, details
	b, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("event %d: %w", event, err)
	}
	return b, nil
}

// record keeps the result of an attempt on the delivery and the webhook.
func (s *Service) record(ctx context.Context, hook string, d claimed, a Attempt) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		var status any
		if a.Status != 0 {
			status = a.Status
		}
		attempts := d.attempts + 1
		var err error
		switch {
		case a.OK():
			_, err = tx.Exec(ctx, `
UPDATE webhook_deliveries SET state = 'delivered', attempts = $2, last_status = $3, last_error = '',
    duration_ms = $4, finished_at = now() WHERE id = $1`, d.id, attempts, status, a.DurationMS)
		case attempts >= maxAttempts:
			_, err = tx.Exec(ctx, `
UPDATE webhook_deliveries SET state = 'failed', attempts = $2, last_status = $3, last_error = $4,
    duration_ms = $5, finished_at = now() WHERE id = $1`, d.id, attempts, status, a.Error, a.DurationMS)
		default:
			wait := waitAfter(attempts)
			_, err = tx.Exec(ctx, `
UPDATE webhook_deliveries SET attempts = $2, last_status = $3, last_error = $4, duration_ms = $5,
    next_attempt_at = now() + make_interval(secs => $6) WHERE id = $1`,
				d.id, attempts, status, a.Error, a.DurationMS, wait.Seconds())
		}
		if err != nil {
			return fmt.Errorf("record delivery: %w", err)
		}
		if a.OK() {
			_, err = tx.Exec(ctx, `
UPDATE webhooks SET last_attempt_at = now(), last_success_at = now(), last_status = $2, last_error = '', failures = 0
WHERE id = $1`, hook, status)
		} else {
			_, err = tx.Exec(ctx, `
UPDATE webhooks SET last_attempt_at = now(), last_status = $2, last_error = $3, failures = failures + 1
WHERE id = $1`, hook, status, a.Error)
		}
		if err != nil {
			return fmt.Errorf("record webhook: %w", err)
		}
		return nil
	})
}

// Prune deletes the deliveries finished more than 30 days ago.
func (s *Service) Prune(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM webhook_deliveries WHERE state <> 'pending' AND finished_at < now() - make_interval(secs => $1)`,
		keepFinished.Seconds())
	if err != nil {
		return fmt.Errorf("prune deliveries: %w", err)
	}
	return nil
}

// Run sends the deliveries every interval until ctx ends, and prunes the
// old ones every hour.
func (s *Service) Run(ctx context.Context, interval time.Duration, warn func(msg string, args ...any)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	var pruned time.Time
	for {
		for {
			n, err := s.DeliverDue(ctx)
			if err != nil {
				warn("webhooks not sent", "err", err)
				break
			}
			if n < claimBatch || ctx.Err() != nil {
				break
			}
		}
		if time.Since(pruned) > time.Hour {
			if err := s.Prune(ctx); err != nil {
				warn("webhook deliveries not pruned", "err", err)
			}
			pruned = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
