package gelf

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
)

// FieldErrors maps JSON fields to error codes.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

// Settings of the export, with its delivery state.
type Settings struct {
	Enabled       bool      `json:"enabled"`
	Host          string    `json:"host"`
	Port          int       `json:"port"`
	Transport     string    `json:"transport"`
	CACertificate string    `json:"ca_certificate"`
	Source        string    `json:"source"`
	Streams       []string  `json:"streams"`
	UpdatedAt     time.Time `json:"updated_at"`
	UpdatedBy     string    `json:"updated_by"`
	Status        Status    `json:"status"`
}

// Status of the delivery.
type Status struct {
	// State: off, waiting (nothing sent yet), ok or failing.
	State       string     `json:"state"`
	Pending     int64      `json:"pending"`
	LastSentAt  *time.Time `json:"last_sent_at"`
	LastError   string     `json:"last_error"`
	LastErrorAt *time.Time `json:"last_error_at"`
	// Dropped events (queue full) since the export was turned on, the
	// last one at DroppedAt.
	Dropped   int64      `json:"dropped"`
	DroppedAt *time.Time `json:"dropped_at"`
}

// Input changes the settings; nil fields are kept.
type Input struct {
	Enabled       *bool     `json:"enabled"`
	Host          *string   `json:"host"`
	Port          *int      `json:"port"`
	Transport     *string   `json:"transport"`
	CACertificate *string   `json:"ca_certificate"`
	Source        *string   `json:"source"`
	Streams       *[]string `json:"streams"`
}

func (s Settings) auditView() map[string]any {
	return map[string]any{
		"enabled": s.Enabled, "host": s.Host, "port": s.Port, "transport": s.Transport,
		"ca_certificate": s.CACertificate != "", "source": s.Source, "streams": s.Streams,
	}
}

func (s Settings) target(caFile string, timeout time.Duration) target {
	return target{host: s.Host, port: s.Port, transport: s.Transport, ca: s.CACertificate, caFile: caFile, timeout: timeout}
}

// Get returns the settings and the delivery state.
func (s *Service) Get(ctx context.Context) (Settings, error) {
	return get(ctx, s.pool, false)
}

func get(ctx context.Context, q db.Querier, lock bool) (Settings, error) {
	var out Settings
	st := &out.Status
	query := `
SELECT enabled, host, port, transport, ca_certificate, source, streams, updated_at, updated_by,
    last_sent_at, last_error, last_error_at, dropped, dropped_at, (SELECT count(*) FROM gelf_outbox)
FROM gelf_settings`
	if lock {
		query += ` FOR UPDATE`
	}
	err := q.QueryRow(ctx, query).Scan(&out.Enabled, &out.Host, &out.Port, &out.Transport, &out.CACertificate,
		&out.Source, &out.Streams, &out.UpdatedAt, &out.UpdatedBy, &st.LastSentAt, &st.LastError, &st.LastErrorAt,
		&st.Dropped, &st.DroppedAt, &st.Pending)
	if err != nil {
		return out, fmt.Errorf("read gelf settings: %w", err)
	}
	switch {
	case !out.Enabled:
		st.State = "off"
	case st.LastError != "" && (st.LastSentAt == nil || st.LastErrorAt.After(*st.LastSentAt)):
		st.State = "failing"
	case st.LastSentAt == nil:
		st.State = "waiting"
	default:
		st.State = "ok"
	}
	return out, nil
}

// Update changes the settings. Turning the export off empties the queue;
// a destination or a choice of streams that changes keeps it.
func (s *Service) Update(ctx context.Context, in Input) (Settings, error) {
	var out Settings
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		old, err := get(ctx, tx, true)
		if err != nil {
			return err
		}
		n := old
		if err := apply(&n, in); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
UPDATE gelf_settings SET enabled = $1, host = $2, port = $3, transport = $4, ca_certificate = $5, source = $6,
    streams = $7, updated_at = now(), updated_by = $8,
    last_error = CASE WHEN $1 AND NOT enabled THEN '' ELSE last_error END,
    dropped = CASE WHEN $1 AND NOT enabled THEN 0 ELSE dropped END,
    dropped_at = CASE WHEN $1 AND NOT enabled THEN NULL ELSE dropped_at END`,
			n.Enabled, n.Host, n.Port, n.Transport, n.CACertificate, n.Source, n.Streams, audit.ActorFrom(ctx).Name); err != nil {
			return fmt.Errorf("update gelf settings: %w", err)
		}
		if !n.Enabled {
			if _, err := tx.Exec(ctx, `DELETE FROM gelf_outbox`); err != nil {
				return fmt.Errorf("empty gelf queue: %w", err)
			}
		} else if removed := streamsRemoved(old.Streams, n.Streams); len(removed) > 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM gelf_outbox WHERE stream = ANY($1)`, removed); err != nil {
				return fmt.Errorf("empty gelf queue: %w", err)
			}
		}
		if out, err = get(ctx, tx, false); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "gelf.update", TargetType: "settings", TargetName: "gelf",
			Before: old.auditView(), After: out.auditView(),
		})
	})
	if err == nil {
		s.forget()
	}
	return out, err //nolint:wrapcheck // wrapped inside.
}

func streamsRemoved(old, cur []string) []string {
	var out []string
	for _, st := range old {
		if !slices.Contains(cur, st) {
			out = append(out, st)
		}
	}
	return out
}

var (
	hostLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	sourceRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

func apply(s *Settings, in Input) error {
	fe := FieldErrors{}
	if in.Enabled != nil {
		s.Enabled = *in.Enabled
	}
	if in.Host != nil {
		s.Host = strings.ToLower(strings.TrimSpace(*in.Host))
	}
	if in.Port != nil {
		s.Port = *in.Port
	}
	if in.Transport != nil {
		s.Transport = *in.Transport
	}
	if in.CACertificate != nil {
		s.CACertificate = strings.TrimSpace(*in.CACertificate)
	}
	if in.Source != nil {
		s.Source = strings.TrimSpace(*in.Source)
	}
	if in.Streams != nil {
		s.Streams = []string{}
		for _, st := range Streams() {
			if slices.Contains(*in.Streams, st) {
				s.Streams = append(s.Streams, st)
			}
		}
		for _, st := range *in.Streams {
			if !slices.Contains(Streams(), st) {
				fe["streams"] = "invalid"
			}
		}
	}
	switch {
	case s.Host == "" && s.Enabled:
		fe["host"] = "required"
	case s.Host != "" && !validHost(s.Host):
		fe["host"] = "invalid"
	}
	if s.Port < 1 || s.Port > 65535 {
		fe["port"] = "invalid"
	}
	if !slices.Contains([]string{TransportUDP, TransportTCP, TransportTLS}, s.Transport) {
		fe["transport"] = "invalid"
	}
	if s.CACertificate != "" {
		if _, err := parseCAs(s.CACertificate); err != nil {
			fe["ca_certificate"] = "invalid"
		}
	}
	if s.Source != "" && !sourceRe.MatchString(s.Source) {
		fe["source"] = "invalid"
	}
	if s.Enabled && len(s.Streams) == 0 && fe["streams"] == "" {
		fe["streams"] = "required"
	}
	if len(fe) > 0 {
		return fe
	}
	return nil
}

// validHost accepts a DNS name or an IP address, without port or scheme.
func validHost(h string) bool {
	if net.ParseIP(h) != nil {
		return true
	}
	if len(h) > 253 {
		return false
	}
	labels := strings.Split(strings.TrimSuffix(h, "."), ".")
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return false
		}
	}
	return true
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
