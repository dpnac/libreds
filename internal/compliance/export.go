package compliance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/directory"
)

// maxExportRows: rows exported per log (the newest).
const maxExportRows = 10000

// Export is what LibreDS keeps about a person, for an access request.
type Export struct {
	Format      string    `json:"format"`
	GeneratedAt time.Time `json:"generated_at"`
	RequestID   string    `json:"request_id"`
	ReceivedAt  time.Time `json:"received_at"`
	Subject     string    `json:"subject"`
	Identifiers []string  `json:"identifiers"`
	// Account: the directory entry (secrets left out) and its groups.
	Account *ExportAccount `json:"account,omitempty"`
	// Data kept by LibreDS (secrets and their hashes left out).
	AppPasswords    []json.RawMessage `json:"app_passwords"`
	Sessions        []json.RawMessage `json:"sessions"`
	MFA             []json.RawMessage `json:"mfa"`
	Passkeys        []json.RawMessage `json:"passkeys"`
	SSHKeys         []json.RawMessage `json:"ssh_keys"`
	SSHCertificates []json.RawMessage `json:"ssh_certificates"`
	SmartCards      []json.RawMessage `json:"smart_cards"`
	Elevations      []json.RawMessage `json:"elevations"`
	// Logs: the audit (sign-ins included) about or by the person, RADIUS
	// and TACACS+ authentications.
	Audit  []json.RawMessage `json:"audit"`
	RADIUS []json.RawMessage `json:"radius"`
	TACACS []json.RawMessage `json:"tacacs"`
	// Truncated names the logs cut to the newest rows.
	Truncated []string `json:"truncated,omitempty"`
}

// ExportAccount is the directory part of an export.
type ExportAccount struct {
	Attributes []directory.Attribute `json:"attributes"`
	Groups     []string              `json:"groups"`
}

// ExportData gathers what LibreDS keeps about the person of an export
// request and records that it was exported.
func (s *Service) ExportData(ctx context.Context, id string) (Export, error) {
	r, err := s.Request(ctx, id)
	if err != nil {
		return Export{}, err
	}
	switch {
	case r.Status != StatusOpen:
		return Export{}, ErrClosed
	case r.Kind != KindExport:
		return Export{}, ErrWrongKind
	}
	e := Export{Format: "libreds-export-v1", GeneratedAt: s.now().UTC(), RequestID: r.ID, ReceivedAt: r.ReceivedAt,
		Subject: r.Subject, Identifiers: r.Identifiers}
	if r.SubjectID != "" && s.Dir != nil {
		acc, err := s.exportAccount(ctx, r.SubjectID)
		if err != nil {
			return Export{}, err
		}
		e.Account = acc
	}
	rep := newReplacer(r.Identifiers, "")
	guid, logins := r.SubjectID, lowerAll(r.Identifiers)
	// Column names of secrets, removed from the rows exported.
	//nolint:gosec // names, not values.
	secret := `ARRAY['secret_hash', 'totp_secret', 'totp_pending', 'recovery_codes', 'puk', 'puk_next', 'management_key',
        'code_hash', 'certificate']`
	for _, q := range []struct {
		name string
		dst  *[]json.RawMessage
		sql  string
	}{
		{"app_passwords", &e.AppPasswords, `SELECT to_jsonb(t) - ` + secret + ` FROM app_passwords t
WHERE t.user_id::text = $1 OR lower(t.user_login) = ANY($2) ORDER BY t.created_at DESC LIMIT $3`},
		{"sessions", &e.Sessions, `SELECT to_jsonb(t) - ` + secret + ` FROM user_sessions t
WHERE t.user_id::text = $1 OR lower(t.user_login) = ANY($2) ORDER BY t.created_at DESC LIMIT $3`},
		{"mfa", &e.MFA, `SELECT to_jsonb(t) - ` + secret + ` FROM user_mfa t
WHERE t.user_id::text = $1 OR lower(t.user_login) = ANY($2) LIMIT $3`},
		{"passkeys", &e.Passkeys, `SELECT jsonb_build_object('id', t.id, 'name', t.name, 'rp_id', t.rp_id, 'aaguid', t.aaguid,
    'synced', t.synced, 'created_at', t.created_at, 'last_used_at', t.last_used_at) FROM user_passkeys t
WHERE t.user_id::text = $1 OR lower(t.user_login) = ANY($2) ORDER BY t.created_at DESC LIMIT $3`},
		{"ssh_keys", &e.SSHKeys, `SELECT to_jsonb(t) - ` + secret + ` FROM user_ssh_keys t
WHERE t.user_id::text = $1 OR lower(t.user_login) = ANY($2) ORDER BY t.created_at DESC LIMIT $3`},
		{"ssh_certificates", &e.SSHCertificates, `SELECT to_jsonb(t) - ` + secret + ` FROM ssh_user_certs t
WHERE lower(t.user_id) = $1 OR lower(t.login) = ANY($2) ORDER BY t.created_at DESC LIMIT $3`},
		{"smart_cards", &e.SmartCards, `SELECT to_jsonb(t) - ` + secret + ` FROM smartcards t
WHERE lower(t.user_id) = $1 OR lower(t.login) = ANY($2) ORDER BY t.created_at DESC LIMIT $3`},
		{"elevations", &e.Elevations, `SELECT to_jsonb(t) FROM elevation_requests t
WHERE lower(t.user_id) = $1 OR lower(t.user_login) = ANY($2) ORDER BY t.created_at DESC LIMIT $3`},
		{"radius", &e.RADIUS, `SELECT to_jsonb(t) FROM radius_events t
WHERE $1::text IS NOT NULL AND lower(t.username) = ANY($2) ORDER BY t.at DESC LIMIT $3`},
		{"tacacs", &e.TACACS, `SELECT to_jsonb(t) FROM tacacs_events t
WHERE $1::text IS NOT NULL AND lower(t.username) = ANY($2) ORDER BY t.at DESC LIMIT $3`},
	} {
		if *q.dst, err = jsonRows(ctx, s.pool, q.sql, guid, logins, maxExportRows+1); err != nil {
			return Export{}, fmt.Errorf("export %s: %w", q.name, err)
		}
		if len(*q.dst) > maxExportRows {
			*q.dst = (*q.dst)[:maxExportRows]
			e.Truncated = append(e.Truncated, q.name)
		}
	}
	// The audit: events about the account or naming the person (whole
	// words, as an erasure would replace them).
	rows, err := s.pool.Query(ctx, `
SELECT `+linkColumns+`, to_jsonb(e) FROM audit_events e
WHERE ($1 <> '' AND e.target_id = $1)
   OR e.actor_name ILIKE ANY($2) OR e.target_name ILIKE ANY($2)
   OR e.before::text ILIKE ANY($2) OR e.after::text ILIKE ANY($2) OR e.details::text ILIKE ANY($2)
ORDER BY e.id DESC`, guid, rep.patterns())
	if err != nil {
		return Export{}, fmt.Errorf("export audit: %w", err)
	}
	e.Audit = []json.RawMessage{}
	for rows.Next() {
		l := &link{}
		var doc json.RawMessage
		if err := rows.Scan(append(l.scanArgs(), &doc)...); err != nil {
			rows.Close()
			return Export{}, fmt.Errorf("export audit: %w", err)
		}
		if (guid == "" || l.TargetID != guid) && !rep.names(l) {
			continue
		}
		if len(e.Audit) == maxExportRows {
			e.Truncated = append(e.Truncated, "audit")
			break
		}
		e.Audit = append(e.Audit, doc)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return Export{}, fmt.Errorf("export audit: %w", err)
	}
	now := s.now()
	_, err = s.change(ctx, id, "privacy.export", func(r *Request) error {
		r.ExportedAt = &now
		return nil
	}, nil)
	return e, err
}

// names reports whether the event names the person.
func (r replacer) names(l *link) bool {
	for _, v := range []string{l.ActorName, l.TargetName} {
		if _, ok := r.str(v); ok {
			return true
		}
	}
	for _, d := range []*string{l.Before, l.After, l.Details} {
		if _, ok, _ := r.json(d); ok {
			return true
		}
	}
	return false
}

func (s *Service) exportAccount(ctx context.Context, guid string) (*ExportAccount, error) {
	u, err := s.Dir.User(ctx, guid)
	if errors.Is(err, directory.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("export account: %w", err)
	}
	attrs, err := s.Dir.UserAttributes(ctx, guid)
	if err != nil {
		return nil, fmt.Errorf("export account: %w", err)
	}
	groups, err := s.Dir.UserGroups(ctx, u)
	if err != nil {
		return nil, fmt.Errorf("export account: %w", err)
	}
	acc := &ExportAccount{Attributes: attrs, Groups: []string{}}
	for _, g := range groups {
		acc.Groups = append(acc.Groups, g.Name)
	}
	return acc, nil
}

func jsonRows(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, sql string, args ...any) ([]json.RawMessage, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped by the caller.
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[json.RawMessage])
	if out == nil {
		out = []json.RawMessage{}
	}
	return out, err //nolint:wrapcheck // wrapped by the caller.
}
