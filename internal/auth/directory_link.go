package auth

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/rbac"
)

// DirectoryLink describes the directory account mirroring a console
// account.
type DirectoryLink struct {
	AccountID  string
	Username   string
	GivenName  string
	FamilyName string
	// GUID of the linked directory account; empty when not linked yet.
	GUID string
	// Admin: an enabled global administrator.
	Admin bool
	// Eligible: Admin, with a final password (not a temporary one).
	Eligible bool
	// Stale: the directory password differs from the console password.
	Stale bool
	// Password is only set by PendingDirectoryLinks.
	Password string
}

const linkColumns = `a.id, a.username, a.given_name, a.family_name, a.directory_guid,
NOT a.disabled AND EXISTS (
  SELECT 1 FROM role_assignments ra WHERE ra.account_id = a.id AND ra.role_id = '` + rbac.GlobalAdmin + `'),
NOT a.must_change_password,
a.directory_guid = '' OR a.directory_synced_hash <> a.password_hash`

func scanLink(r pgx.Row) (DirectoryLink, error) {
	var l DirectoryLink
	err := r.Scan(&l.AccountID, &l.Username, &l.GivenName, &l.FamilyName, &l.GUID, &l.Admin, &l.Eligible, &l.Stale)
	l.Eligible = l.Eligible && l.Admin
	return l, err //nolint:wrapcheck // wrapped by callers.
}

// DirectoryLink returns the link state of an account.
func (s *Service) DirectoryLink(ctx context.Context, accountID string) (DirectoryLink, error) {
	l, err := scanLink(s.pool.QueryRow(ctx, `SELECT `+linkColumns+` FROM accounts a WHERE a.id = $1`, accountID))
	if err != nil {
		return l, fmt.Errorf("load directory link: %w", err)
	}
	return l, nil
}

// SetDirectoryPending keeps the password, sealed with the master key,
// until the directory is installed.
func (s *Service) SetDirectoryPending(ctx context.Context, accountID, password string) error {
	sealed, err := s.box.Seal([]byte(password), []byte("directory:"+accountID))
	if err != nil {
		return fmt.Errorf("seal pending password: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE accounts SET directory_pending = $2 WHERE id = $1`, accountID, sealed); err != nil {
		return fmt.Errorf("store pending password: %w", err)
	}
	return nil
}

// PendingDirectoryLinks returns the eligible accounts waiting for the
// directory, with their password.
func (s *Service) PendingDirectoryLinks(ctx context.Context) ([]DirectoryLink, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+linkColumns+`, a.directory_pending FROM accounts a WHERE a.directory_pending IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("list pending directory links: %w", err)
	}
	type pending struct {
		DirectoryLink
		sealed []byte
	}
	ps, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pending, error) {
		var p pending
		err := r.Scan(&p.AccountID, &p.Username, &p.GivenName, &p.FamilyName, &p.GUID, &p.Admin, &p.Eligible, &p.Stale, &p.sealed)
		p.Eligible = p.Eligible && p.Admin
		return p, err //nolint:wrapcheck // wrapped below.
	})
	if err != nil {
		return nil, fmt.Errorf("scan pending directory links: %w", err)
	}
	var out []DirectoryLink
	for _, p := range ps {
		if !p.Eligible {
			continue
		}
		pw, err := s.box.Open(p.sealed, []byte("directory:"+p.AccountID))
		if err != nil {
			return nil, fmt.Errorf("open pending password of %s: %w", p.Username, err)
		}
		p.Password = string(pw)
		out = append(out, p.DirectoryLink)
	}
	return out, nil
}

// SaveDirectoryLink records the directory account as up to date with the
// current console password, and erases any pending password.
func (s *Service) SaveDirectoryLink(ctx context.Context, accountID, guid string) error {
	if _, err := s.pool.Exec(ctx, `
UPDATE accounts SET directory_guid = $2, directory_synced_hash = password_hash, directory_pending = NULL WHERE id = $1`,
		accountID, guid); err != nil {
		return fmt.Errorf("save directory link: %w", err)
	}
	return nil
}

// MarkDirectoryRevoked records that the directory account was disabled:
// the next synchronisation enables it again (if the account is an
// administrator again by then).
func (s *Service) MarkDirectoryRevoked(ctx context.Context, accountID string) error {
	if _, err := s.pool.Exec(ctx, `
UPDATE accounts SET directory_synced_hash = '', directory_pending = NULL WHERE id = $1`, accountID); err != nil {
		return fmt.Errorf("mark directory link revoked: %w", err)
	}
	return nil
}
