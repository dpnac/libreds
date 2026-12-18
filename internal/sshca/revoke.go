package sshca

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/directory"
)

// RevokeCertificates implements dirsvc.CertificateRevoker.
func (s *Service) RevokeCertificates(ctx context.Context, u directory.User, reason string) (int, error) {
	return s.RevokeUser(ctx, u.GUID, u.Login, reason)
}

// RevokeUser revokes the user certificates of an account that are still
// valid (disabled, deleted, password reset): the servers refuse them from
// their next policy (about a minute). It returns how many were revoked.
func (s *Service) RevokeUser(ctx context.Context, userID, login, reason string) (int, error) {
	n := 0
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
UPDATE ssh_user_certs SET revoked_at = now(), revoke_reason = $2
WHERE user_id = $1 AND revoked_at IS NULL AND valid_before > now() - interval '5 minutes'`, userID, reason)
		if err != nil {
			return fmt.Errorf("revoke SSH certificates: %w", err)
		}
		if n = int(tag.RowsAffected()); n == 0 {
			return nil
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ssh.user_cert.revoke", TargetType: "user", TargetID: userID, TargetName: login,
			Details: map[string]any{"certificates": n, "reason": reason}})
	})
	return n, err //nolint:wrapcheck // wrapped inside.
}

// RevokedSerials returns the serials of revoked user certificates that
// have not expired yet, sorted; expired entries are forgotten.
func (s *Service) RevokedSerials(ctx context.Context) ([]uint64, error) {
	if _, err := s.pool.Exec(ctx, `DELETE FROM ssh_user_certs WHERE valid_before < $1`, s.now().Add(-clockSkew)); err != nil {
		return nil, fmt.Errorf("expire SSH certificates: %w", err)
	}
	rows, err := s.pool.Query(ctx, `SELECT serial FROM ssh_user_certs WHERE revoked_at IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("revoked SSH certificates: %w", err)
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("revoked SSH certificates: %w", err)
	}
	out := make([]uint64, 0, len(list))
	for _, v := range list {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out, nil
}
