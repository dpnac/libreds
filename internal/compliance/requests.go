package compliance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/directory"
)

// Errors of the requests.
var (
	ErrClosed          = errors.New("request closed")
	ErrWrongKind       = errors.New("not for this kind of request")
	ErrExtended        = errors.New("deadline already extended")
	ErrNotExported     = errors.New("data not exported yet")
	ErrSubjectPresent  = errors.New("the account is still in the directory")
	ErrConsoleAccount  = errors.New("a console account bears these names")
	ErrIdentifierInUse = errors.New("an identifier belongs to another account")
)

// InUseError names the identifier that belongs to another account.
type InUseError struct {
	Identifier string
	Login      string
}

func (e *InUseError) Error() string { return ErrIdentifierInUse.Error() }

// Unwrap makes errors.Is work.
func (e *InUseError) Unwrap() error { return ErrIdentifierInUse }

// Directory reads the accounts for the requests.
type Directory interface {
	User(ctx context.Context, id string) (directory.User, error)
	// DeletedUser: a user account of the recycle bin, with the attributes
	// kept when LibreDS deleted it.
	DeletedUser(ctx context.Context, id string) (directory.User, error)
	FindUser(ctx context.Context, name string) (directory.User, error)
	UserAttributes(ctx context.Context, id string) ([]directory.Attribute, error)
	UserGroups(ctx context.Context, u directory.User) ([]directory.Group, error)
}

// Request kinds and states.
const (
	KindExport = "export"
	KindErase  = "erase"

	StatusOpen     = "open"
	StatusDone     = "done"
	StatusRejected = "rejected"
)

// Limits.
const (
	maxIdentifiers = 30
	minIdentifier  = 3
	maxIdentifier  = 256
	maxNotes       = 4000
	maxReason      = 1000
)

// Request is a request of a person about their data.
type Request struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
	// Subject: who it is about; the pseudonym once erased.
	Subject   string `json:"subject"`
	SubjectID string `json:"subject_id,omitempty"`
	// Identifiers: logins, addresses and names looked for.
	Identifiers     []string        `json:"identifiers"`
	Pseudonym       string          `json:"pseudonym,omitempty"`
	ReceivedAt      time.Time       `json:"received_at"`
	DueAt           time.Time       `json:"due_at"`
	Extended        bool            `json:"extended"`
	ExtensionReason string          `json:"extension_reason,omitempty"`
	Notes           string          `json:"notes,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
	CreatedBy       string          `json:"created_by,omitempty"`
	ExportedAt      *time.Time      `json:"exported_at,omitempty"`
	ClosedAt        *time.Time      `json:"closed_at,omitempty"`
	ClosedBy        string          `json:"closed_by,omitempty"`
	Reason          string          `json:"reason,omitempty"`
	Result          json.RawMessage `json:"result,omitempty"`
	// Overdue: still open after the deadline.
	Overdue bool `json:"overdue"`
}

const requestColumns = `id::text, kind, status, subject, subject_guid, identifiers, pseudonym, received_at, due_at, extended,
    extension_reason, notes, created_at, created_by, exported_at, closed_at, closed_by, reason, result`

func (s *Service) scanRequest(r pgx.Row) (Request, error) {
	var q Request
	err := r.Scan(&q.ID, &q.Kind, &q.Status, &q.Subject, &q.SubjectID, &q.Identifiers, &q.Pseudonym, &q.ReceivedAt, &q.DueAt,
		&q.Extended, &q.ExtensionReason, &q.Notes, &q.CreatedAt, &q.CreatedBy, &q.ExportedAt, &q.ClosedAt, &q.ClosedBy,
		&q.Reason, &q.Result)
	if string(q.Result) == "{}" {
		q.Result = nil
	}
	q.Overdue = q.Status == StatusOpen && s.now().After(q.DueAt)
	return q, err //nolint:wrapcheck // wrapped by the callers.
}

// Requests lists the requests: open ones first, by deadline.
func (s *Service) Requests(ctx context.Context, status string) ([]Request, error) {
	where, args := "", []any{}
	if status != "" {
		where, args = "WHERE status = $1", append(args, status)
	}
	rows, err := s.pool.Query(ctx, `SELECT `+requestColumns+` FROM privacy_requests `+where+`
ORDER BY status <> 'open', CASE WHEN status = 'open' THEN due_at END, closed_at DESC NULLS LAST LIMIT 500`, args...)
	if err != nil {
		return nil, fmt.Errorf("list requests: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Request, error) { return s.scanRequest(r) })
	if err != nil {
		return nil, fmt.Errorf("list requests: %w", err)
	}
	return out, nil
}

// Request returns one request.
func (s *Service) Request(ctx context.Context, id string) (Request, error) {
	return s.request(ctx, s.pool, id, false)
}

func (s *Service) request(ctx context.Context, q db.Querier, id string, lock bool) (Request, error) {
	sql := `SELECT ` + requestColumns + ` FROM privacy_requests WHERE id::text = $1`
	if lock {
		sql += ` FOR UPDATE`
	}
	r, err := s.scanRequest(q.QueryRow(ctx, sql, strings.ToLower(id)))
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, fmt.Errorf("get request: %w", err)
	}
	return r, nil
}

// RequestInput creates or changes a request; nil keeps a field.
type RequestInput struct {
	Kind *string `json:"kind"`
	// SubjectID: objectGUID of the account (a deleted one for an
	// erasure); its logins, addresses and names are added.
	SubjectID   *string    `json:"subject_id"`
	Subject     *string    `json:"subject"`
	Identifiers *[]string  `json:"identifiers"`
	ReceivedAt  *time.Time `json:"received_at"`
	Notes       *string    `json:"notes"`
}

// Names an account is known by.
func identityNames(u directory.User) []string {
	names := []string{u.Login, u.UPN, u.Mail, u.DisplayName, strings.TrimSpace(u.GivenName + " " + u.FamilyName)}
	return append(names, u.Aliases...)
}

// cleanIdentifiers trims, drops duplicates (case ignored) and checks
// the identifiers.
func cleanIdentifiers(in []string, errs FieldErrors) []string {
	var out []string
	seen := map[string]bool{}
	for i, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[strings.ToLower(v)] {
			continue
		}
		if n := utf8.RuneCountInString(v); n < minIdentifier || n > maxIdentifier || strings.ContainsAny(v, "\r\n\t") {
			errs[fmt.Sprintf("identifiers.%d", i)] = "invalid"
			continue
		}
		seen[strings.ToLower(v)] = true
		out = append(out, v)
	}
	if len(out) > maxIdentifiers {
		errs["identifiers"] = "too_many"
	}
	return out
}

// CreateRequest records a request received from a person.
func (s *Service) CreateRequest(ctx context.Context, in RequestInput) (Request, error) {
	errs := FieldErrors{}
	kind := deref(in.Kind)
	if kind != KindExport && kind != KindErase {
		errs["kind"] = "invalid"
	}
	var ids []string
	subject, guid := strings.TrimSpace(deref(in.Subject)), strings.ToLower(strings.TrimSpace(deref(in.SubjectID)))
	if guid != "" && errs["kind"] == "" {
		u, err := s.subject(ctx, kind, guid)
		switch {
		case errors.Is(err, ErrSubjectPresent):
			errs["subject_id"] = "still_present"
		case errors.Is(err, directory.ErrNotFound) || errors.Is(err, ErrNotFound):
			errs["subject_id"] = "not_found"
		case err != nil:
			return Request{}, err
		default:
			ids = identityNames(u)
			if subject == "" {
				subject = firstOf(u.DisplayName, u.Login)
			}
		}
	}
	if in.Identifiers != nil {
		ids = append(ids, *in.Identifiers...)
	}
	ids = cleanIdentifiers(ids, errs)
	if len(ids) == 0 && errs["subject_id"] == "" {
		errs["identifiers"] = "required"
	}
	if subject == "" && len(ids) > 0 {
		subject = ids[0]
	}
	if utf8.RuneCountInString(subject) > maxIdentifier {
		errs["subject"] = "invalid"
	}
	received := s.now()
	if in.ReceivedAt != nil {
		received = *in.ReceivedAt
		if received.After(s.now().Add(24*time.Hour)) || received.Before(s.now().AddDate(-1, 0, 0)) {
			errs["received_at"] = "range"
		}
	}
	notes := deref(in.Notes)
	if utf8.RuneCountInString(notes) > maxNotes {
		errs["notes"] = "too_long"
	}
	if len(errs) > 0 {
		return Request{}, errs
	}
	var r Request
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, `
INSERT INTO privacy_requests (kind, subject, subject_guid, identifiers, received_at, due_at, notes, created_by)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id::text`,
			kind, subject, guid, ids, received, received.AddDate(0, 1, 0), notes, audit.ActorFrom(ctx).Name).Scan(&id); err != nil {
			return fmt.Errorf("create request: %w", err)
		}
		var err error
		if r, err = s.request(ctx, tx, id, false); err != nil {
			return err
		}
		return s.record(ctx, tx, "privacy.create", r, nil, r)
	})
	return r, err //nolint:wrapcheck // wrapped in the callback.
}

// subject finds the account a request is about: a present one for an
// export, a deleted one for an erasure (ErrSubjectPresent otherwise).
func (s *Service) subject(ctx context.Context, kind, guid string) (directory.User, error) {
	if s.Dir == nil {
		return directory.User{}, ErrNotFound
	}
	u, err := s.Dir.User(ctx, guid)
	switch {
	case err == nil && kind == KindErase:
		return u, ErrSubjectPresent
	case err == nil:
		return u, nil
	case !errors.Is(err, directory.ErrNotFound):
		return u, fmt.Errorf("find subject: %w", err)
	case kind == KindExport:
		return u, ErrNotFound
	}
	u, err = s.Dir.DeletedUser(ctx, guid)
	if err != nil {
		return u, fmt.Errorf("find subject: %w", err)
	}
	return u, nil
}

// UpdateRequest changes the subject, the identifiers or the notes of an
// open request.
func (s *Service) UpdateRequest(ctx context.Context, id string, in RequestInput) (Request, error) {
	errs := FieldErrors{}
	if in.Kind != nil || in.SubjectID != nil || in.ReceivedAt != nil {
		errs["kind"] = "read_only"
	}
	var ids []string
	if in.Identifiers != nil {
		if ids = cleanIdentifiers(*in.Identifiers, errs); len(ids) == 0 {
			errs["identifiers"] = "required"
		}
	}
	if in.Subject != nil {
		if v := strings.TrimSpace(*in.Subject); v == "" || utf8.RuneCountInString(v) > maxIdentifier {
			errs["subject"] = "invalid"
		}
	}
	if in.Notes != nil && utf8.RuneCountInString(*in.Notes) > maxNotes {
		errs["notes"] = "too_long"
	}
	if len(errs) > 0 {
		return Request{}, errs
	}
	return s.change(ctx, id, "privacy.update", func(r *Request) error {
		if in.Identifiers != nil {
			r.Identifiers = ids
		}
		if in.Subject != nil {
			r.Subject = strings.TrimSpace(*in.Subject)
		}
		if in.Notes != nil {
			r.Notes = *in.Notes
		}
		return nil
	}, nil)
}

// Extend pushes the deadline to three months after the request was
// received (once), for a reason told to the person.
func (s *Service) Extend(ctx context.Context, id, reason string) (Request, error) {
	if err := checkReason(reason); err != nil {
		return Request{}, err
	}
	return s.change(ctx, id, "privacy.extend", func(r *Request) error {
		if r.Extended {
			return ErrExtended
		}
		r.Extended, r.ExtensionReason, r.DueAt = true, strings.TrimSpace(reason), r.ReceivedAt.AddDate(0, 3, 0)
		return nil
	}, nil)
}

// Reject closes a request without doing it (identity not proven,
// manifestly unfounded…), for a reason told to the person.
func (s *Service) Reject(ctx context.Context, id, reason string) (Request, error) {
	if err := checkReason(reason); err != nil {
		return Request{}, err
	}
	return s.change(ctx, id, "privacy.reject", func(r *Request) error {
		r.Status, r.Reason = StatusRejected, strings.TrimSpace(reason)
		return nil
	}, nil)
}

// Complete closes an export once the data was sent to the person.
func (s *Service) Complete(ctx context.Context, id string) (Request, error) {
	return s.change(ctx, id, "privacy.complete", func(r *Request) error {
		if r.Kind != KindExport {
			return ErrWrongKind
		}
		if r.ExportedAt == nil {
			return ErrNotExported
		}
		r.Status = StatusDone
		return nil
	}, nil)
}

func checkReason(reason string) error {
	if v := strings.TrimSpace(reason); v == "" || utf8.RuneCountInString(v) > maxReason {
		return FieldErrors{"reason": "required"}
	}
	return nil
}

// change applies fn to an open request and records it; extra, when
// set, runs in the same transaction.
func (s *Service) change(ctx context.Context, id, action string, fn func(*Request) error,
	extra func(tx pgx.Tx, r *Request) error) (Request, error) {
	var r Request
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := s.request(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if before.Status != StatusOpen {
			return ErrClosed
		}
		r = before
		r.Identifiers = slices.Clone(before.Identifiers)
		if err := fn(&r); err != nil {
			return err
		}
		if extra != nil {
			if err := extra(tx, &r); err != nil {
				return err
			}
		}
		closed := r.Status != StatusOpen
		if _, err := tx.Exec(ctx, `
UPDATE privacy_requests SET status = $2, subject = $3, identifiers = $4, pseudonym = $5, due_at = $6, extended = $7,
    extension_reason = $8, notes = $9, exported_at = $10, reason = $11, result = $12,
    closed_at = CASE WHEN $13 THEN now() END, closed_by = CASE WHEN $13 THEN $14 ELSE '' END
WHERE id::text = $1`,
			r.ID, r.Status, r.Subject, r.Identifiers, r.Pseudonym, r.DueAt, r.Extended, r.ExtensionReason, r.Notes,
			r.ExportedAt, r.Reason, resultJSON(r.Result), closed, audit.ActorFrom(ctx).Name); err != nil {
			return fmt.Errorf("update request: %w", err)
		}
		if r, err = s.request(ctx, tx, id, false); err != nil {
			return err
		}
		if action == "privacy.erase" {
			// The record names no one any more.
			return s.record(ctx, tx, action, r, nil, map[string]any{"pseudonym": r.Pseudonym, "result": r.Result})
		}
		return s.record(ctx, tx, action, r, before, r)
	})
	return r, err //nolint:wrapcheck // wrapped in the callback.
}

func resultJSON(r json.RawMessage) []byte {
	if len(r) == 0 {
		return []byte("{}")
	}
	return r
}

func (s *Service) record(ctx context.Context, tx pgx.Tx, action string, r Request, before, after any) error {
	return audit.Record(ctx, tx, audit.Entry{Action: action, TargetType: "privacy_request", TargetID: r.ID,
		TargetName: r.Subject, Before: before, After: after})
}

// DueCounts counts the open requests, those due within a week and those overdue.
type DueCounts struct {
	Open    int `json:"open"`
	DueSoon int `json:"due_soon"`
	Overdue int `json:"overdue"`
}

// Due counts the open requests by deadline.
func (s *Service) Due(ctx context.Context) (DueCounts, error) {
	var d DueCounts
	now := s.now()
	err := s.pool.QueryRow(ctx, `
SELECT count(*), count(*) FILTER (WHERE due_at >= $1 AND due_at < $2), count(*) FILTER (WHERE due_at < $1)
FROM privacy_requests WHERE status = 'open'`, now, now.Add(7*24*time.Hour)).Scan(&d.Open, &d.DueSoon, &d.Overdue)
	if err != nil {
		return d, fmt.Errorf("requests due: %w", err)
	}
	return d, nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func firstOf(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}
