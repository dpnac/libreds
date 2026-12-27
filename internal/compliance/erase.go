package compliance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// EraseResult is what an erasure deleted and replaced.
type EraseResult struct {
	Pseudonym string `json:"pseudonym"`
	// RecycleBin: the copy kept in the recycle bin was erased.
	RecycleBin bool `json:"recycle_bin"`
	// Deleted: the person's own data, per kind.
	Deleted map[string]int64 `json:"deleted"`
	// Replaced: rows of the logs and tables where their names were
	// replaced by the pseudonym, per log.
	Replaced map[string]int64 `json:"replaced"`
}

// Erase does an erasure request: the account must be gone from the
// directory (ErrSubjectPresent), no other account nor console account may
// bear its identifiers (InUseError, ErrConsoleAccount). The person's own
// data is deleted, the copy of the recycle bin erased, and their
// identifiers replaced by a pseudonym in the logs; the request then keeps
// only the pseudonym.
func (s *Service) Erase(ctx context.Context, id string) (Request, error) {
	r, err := s.Request(ctx, id)
	if err != nil {
		return r, err
	}
	switch {
	case r.Status != StatusOpen:
		return r, ErrClosed
	case r.Kind != KindErase:
		return r, ErrWrongKind
	}
	if err := s.checkGone(ctx, r); err != nil {
		return r, err
	}
	if err := s.ensureKeys(ctx); err != nil {
		return r, err
	}
	return s.change(ctx, id, "privacy.erase", func(*Request) error { return nil }, func(tx pgx.Tx, r *Request) error {
		if r.Kind != KindErase {
			return ErrWrongKind
		}
		res, err := s.erase(ctx, tx, r)
		if err != nil {
			return err
		}
		b, err := json.Marshal(res)
		if err != nil {
			return fmt.Errorf("erase: %w", err)
		}
		notes, _ := newReplacer(r.Identifiers, res.Pseudonym).str(r.Notes)
		r.Status, r.Subject, r.Pseudonym, r.Identifiers, r.Notes, r.Result = StatusDone, res.Pseudonym, res.Pseudonym, []string{}, notes, b
		return nil
	})
}

// checkGone: the account left the directory and nothing else bears its
// identifiers.
func (s *Service) checkGone(ctx context.Context, r Request) error {
	if s.Dir != nil {
		if r.SubjectID != "" {
			_, err := s.Dir.User(ctx, r.SubjectID)
			if err == nil {
				return ErrSubjectPresent
			}
			if !errors.Is(err, directory.ErrNotFound) {
				return fmt.Errorf("find subject: %w", err)
			}
		}
		for _, v := range r.Identifiers {
			u, err := s.Dir.FindUser(ctx, v)
			if err == nil && !strings.EqualFold(u.GUID, r.SubjectID) {
				return &InUseError{Identifier: v, Login: u.Login}
			}
			if err != nil && !errors.Is(err, directory.ErrNotFound) {
				return fmt.Errorf("find account: %w", err)
			}
		}
	}
	lower := lowerAll(r.Identifiers)
	var n int
	if err := s.pool.QueryRow(ctx, `
SELECT count(*) FROM accounts
WHERE lower(username) = ANY($1) OR (email <> '' AND lower(email) = ANY($1)) OR ($2 <> '' AND lower(directory_guid) = $2)`,
		lower, r.SubjectID).Scan(&n); err != nil {
		return fmt.Errorf("console accounts: %w", err)
	}
	if n > 0 {
		return ErrConsoleAccount
	}
	return nil
}

func lowerAll(vs []string) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = strings.ToLower(v)
	}
	return out
}

// actorColumns: columns naming who did something (administrators).
const actorColumns = `('created_by', 'updated_by', 'requested_by', 'decided_by', 'ended_by', 'revealed_by', 'enrolled_by',
    'deleted_by', 'forgotten_by', 'restore_tested_by', 'closed_by')`

func (s *Service) erase(ctx context.Context, tx pgx.Tx, r *Request) (EraseResult, error) {
	res := EraseResult{Deleted: map[string]int64{}, Replaced: map[string]int64{}}
	if _, err := sealAll(ctx, tx); err != nil {
		return res, err
	}
	key := r.SubjectID
	if key == "" {
		key = r.Identifiers[0]
	}
	res.Pseudonym = s.pseudonym(key)
	rep := newReplacer(r.Identifiers, res.Pseudonym)
	guid, logins := r.SubjectID, lowerAll(r.Identifiers)
	exec := func(dst map[string]int64, name, sql string, args ...any) error {
		tag, err := tx.Exec(ctx, sql, args...)
		if err != nil {
			return fmt.Errorf("erase %s: %w", name, err)
		}
		if n := tag.RowsAffected(); n > 0 {
			dst[name] += n
		}
		return nil
	}

	// Certificates of smart cards not revoked yet go on the revocation
	// list before their cards are deleted.
	if err := exec(map[string]int64{}, "smartcards", `
INSERT INTO smartcard_revoked (serial, card_id, reason, not_after)
SELECT cert_serial, id, 'erased', not_after FROM smartcards
WHERE (lower(user_id) = $1 OR lower(login) = ANY($2)) AND cert_serial <> '' AND not_after > now()
ON CONFLICT (serial) DO NOTHING`, guid, logins); err != nil {
		return res, err
	}
	for _, d := range []struct{ name, sql string }{
		{"app_passwords", `DELETE FROM app_passwords WHERE user_id::text = $1 OR lower(user_login) = ANY($2)`},
		{"sessions", `DELETE FROM user_sessions WHERE user_id::text = $1 OR lower(user_login) = ANY($2)`},
		{"mfa", `DELETE FROM user_mfa WHERE user_id::text = $1 OR lower(user_login) = ANY($2)`},
		{"passkeys", `DELETE FROM user_passkeys WHERE user_id::text = $1 OR lower(user_login) = ANY($2)`},
		{"passkey_requests", `DELETE FROM webauthn_ceremonies WHERE user_id::text = $1 AND $2::text[] IS NOT NULL`},
		{"temporary_access_passes", `DELETE FROM temporary_access_passes WHERE user_id::text = $1 OR lower(user_login) = ANY($2)`},
		{"ssh_keys", `DELETE FROM user_ssh_keys WHERE user_id::text = $1 OR lower(user_login) = ANY($2)`},
		{"ssh_certificates", `DELETE FROM ssh_user_certs WHERE (lower(user_id) = $1 OR lower(login) = ANY($2)) AND valid_before < now()`},
		{"smartcards", `DELETE FROM smartcards WHERE lower(user_id) = $1 OR lower(login) = ANY($2)`},
		{"smartcard_codes", `DELETE FROM smartcard_enrollments WHERE lower(user_id) = $1 OR lower(login) = ANY($2)`},
		{"ssh_requests", `DELETE FROM ssh_device_requests WHERE $1::text IS NOT NULL AND lower(login) = ANY($2)`},
		{"sign_in_failures", `DELETE FROM login_failures WHERE $1::text IS NOT NULL AND lower(username) = ANY($2)`},
		{"sign_in_throttle", `DELETE FROM login_throttle WHERE $1::text IS NOT NULL AND lower(username) = ANY($2)`},
	} {
		if err := exec(res.Deleted, d.name, d.sql, guid, logins); err != nil {
			return res, err
		}
	}
	// What must stay (revocations still valid, elevations, enrollment
	// e-mails) loses the names.
	for _, d := range []struct{ name, sql string }{
		{"ssh_certificates", `UPDATE ssh_user_certs SET login = $3 WHERE lower(user_id) = $1 OR lower(login) = ANY($2)`},
		{"elevations", `UPDATE elevation_requests SET user_login = $3, user_name = '' WHERE lower(user_id) = $1 OR lower(user_login) = ANY($2)`},
		{"devices", `UPDATE devices SET notify_email = '' WHERE $1::text IS NOT NULL AND $3 = $3 AND lower(notify_email) = ANY($2)`},
		{"enrollment_tokens", `UPDATE device_tokens SET notify_email = '' WHERE $1::text IS NOT NULL AND $3 = $3 AND lower(notify_email) = ANY($2)`},
	} {
		if err := exec(res.Replaced, d.name, d.sql, guid, logins, res.Pseudonym); err != nil {
			return res, err
		}
	}
	if guid != "" {
		tag, err := tx.Exec(ctx, `
INSERT INTO recycle_bin (object_guid, kind, name, dn, snapshot, forgotten_at, forgotten_by)
VALUES ($1, 'user', $2, $2, NULL, now(), $3)
ON CONFLICT (object_guid) DO UPDATE SET snapshot = NULL, name = $2, dn = $2,
    forgotten_at = coalesce(recycle_bin.forgotten_at, now()), forgotten_by = EXCLUDED.forgotten_by`,
			guid, res.Pseudonym, audit.ActorFrom(ctx).Name)
		if err != nil {
			return res, fmt.Errorf("erase recycle bin: %w", err)
		}
		res.RecycleBin = tag.RowsAffected() > 0
	}
	// Names in the other logs and tables.
	for _, c := range []struct{ name, table, column string }{
		{"radius", "radius_events", "username"},
		{"tacacs", "tacacs_events", "username"},
		{"tacacs", "tacacs_events", "command"},
		{"health_alerts", "health_alerts", "subject"},
		{"health_alerts", "health_alerts", "message"},
	} {
		n, err := replaceColumn(ctx, tx, c.table, c.column, rep)
		if err != nil {
			return res, err
		}
		if n > 0 {
			res.Replaced[c.name] += n
		}
	}
	rows, err := tx.Query(ctx, `
SELECT table_name, column_name FROM information_schema.columns
WHERE table_schema = current_schema() AND data_type = 'text' AND column_name IN `+actorColumns+`
ORDER BY table_name, column_name`)
	if err != nil {
		return res, fmt.Errorf("erase: %w", err)
	}
	type col struct{ Table, Column string }
	cols, err := pgx.CollectRows(rows, pgx.RowToStructByPos[col])
	if err != nil {
		return res, fmt.Errorf("erase: %w", err)
	}
	for _, c := range cols {
		n, err := replaceColumn(ctx, tx, c.Table, c.Column, rep)
		if err != nil {
			return res, err
		}
		if n > 0 {
			res.Replaced["administrators"] += n
		}
	}
	n, err := s.pseudonymizeAudit(ctx, tx, r.ID, guid, rep)
	if err != nil {
		return res, err
	}
	if n > 0 {
		res.Replaced["audit"] = n
	}
	return res, nil
}

// replaceColumn replaces the identifiers in one text column of a table.
func replaceColumn(ctx context.Context, tx pgx.Tx, table, column string, rep replacer) (int64, error) {
	t, c := pgx.Identifier{table}.Sanitize(), pgx.Identifier{column}.Sanitize()
	rows, err := tx.Query(ctx, `SELECT ctid::text, `+c+` FROM `+t+` WHERE `+c+` ILIKE ANY($1) FOR UPDATE`, rep.patterns())
	if err != nil {
		return 0, fmt.Errorf("erase %s: %w", table, err)
	}
	type row struct{ CTID, Value string }
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return 0, fmt.Errorf("erase %s: %w", table, err)
	}
	var n int64
	for _, f := range found {
		v, changed := rep.str(f.Value)
		if !changed {
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE `+t+` SET `+c+` = $1 WHERE ctid = $2::tid`, v, f.CTID); err != nil {
			return n, fmt.Errorf("erase %s: %w", table, err)
		}
		n++
	}
	return n, nil
}

// pseudonymizeAudit replaces the identifiers in the audit events about
// the person or by them, and marks their links as erased by the request.
// The address and the browser of their own actions and sign-ins go too.
func (s *Service) pseudonymizeAudit(ctx context.Context, tx pgx.Tx, requestID, guid string, rep replacer) (int64, error) {
	if _, err := tx.Exec(ctx, `SELECT set_config('libreds.audit_pseudonymize', 'on', true)`); err != nil {
		return 0, fmt.Errorf("pseudonymize audit: %w", err)
	}
	rows, err := tx.Query(ctx, `
SELECT `+linkColumns+` FROM audit_events e
WHERE ($1 <> '' AND e.target_id = $1)
   OR e.actor_name ILIKE ANY($2) OR e.target_name ILIKE ANY($2)
   OR e.before::text ILIKE ANY($2) OR e.after::text ILIKE ANY($2) OR e.details::text ILIKE ANY($2)
ORDER BY e.id`, guid, rep.patterns())
	if err != nil {
		return 0, fmt.Errorf("pseudonymize audit: %w", err)
	}
	links, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*link, error) {
		l := &link{}
		return l, r.Scan(l.scanArgs()...) //nolint:wrapcheck // wrapped below.
	})
	if err != nil {
		return 0, fmt.Errorf("pseudonymize audit: %w", err)
	}
	var n int64
	batch := &pgx.Batch{}
	for _, l := range links {
		actor, actorChanged := rep.str(l.ActorName)
		target, targetChanged := rep.str(l.TargetName)
		changed := actorChanged || targetChanged
		account := guid != "" && l.TargetID == guid && l.TargetType == "user"
		var docs [3]*string
		for i, d := range []*string{l.Before, l.After, l.Details} {
			out, c, err := rep.jsonAbout(d, account)
			if err != nil {
				return n, fmt.Errorf("pseudonymize audit event %d: %w", l.ID, err)
			}
			docs[i], changed = out, changed || c
		}
		ip, agent := l.ActorIP, l.UserAgent
		signIn := strings.HasPrefix(l.Action, "sso.") || strings.HasPrefix(l.Action, "auth.")
		about := (guid != "" && l.TargetID == guid) || targetChanged
		if actorChanged || (signIn && about) {
			if ip != "" || agent != "" {
				ip, agent, changed = "", "", true
			}
		}
		if !changed {
			continue
		}
		n++
		batch.Queue(`
UPDATE audit_events SET actor_name = $2, actor_ip = $3, user_agent = $4, target_name = $5,
    before = $6::jsonb, after = $7::jsonb, details = $8::jsonb WHERE id = $1`,
			l.ID, actor, ip, agent, target, docs[0], docs[1], docs[2])
		batch.Queue(`UPDATE audit_seals SET salt = NULL, erased_by = $2 WHERE event_id = $1`, l.ID, requestID)
	}
	if batch.Len() > 0 {
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return n, fmt.Errorf("pseudonymize audit: %w", err)
		}
	}
	return n, nil
}
