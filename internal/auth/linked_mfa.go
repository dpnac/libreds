package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/db"
)

// A console administrator mirrored in the directory (directory_guid)
// signs in to the single sign-on with the second factor of the console:
// one authenticator app, one set of recovery codes.

// LinkedMFA tells whether a directory account is the mirror of an enabled
// console account with an authenticator app, and how many recovery codes
// that account has left.
func (s *Service) LinkedMFA(ctx context.Context, directoryGUID string) (linked bool, recoveryCodes int, err error) {
	if directoryGUID == "" {
		return false, 0, nil
	}
	err = s.pool.QueryRow(ctx, `
SELECT (SELECT count(*) FROM recovery_codes r WHERE r.account_id = a.id AND r.used_at IS NULL)
FROM accounts a
WHERE a.directory_guid = $1 AND a.totp_enabled AND NOT a.disabled
ORDER BY a.created_at LIMIT 1`, directoryGUID).Scan(&recoveryCodes)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("load linked account mfa: %w", err)
	}
	return true, recoveryCodes, nil
}

// VerifyLinkedCode checks a TOTP code (shared replay protection with the
// console) or a recovery code (used once) of the console account mirrored
// by a directory account. It returns "totp" or "recovery_code", or
// ErrInvalidCode. Wrong codes count against the console account (see
// MFALockout); ErrTooManyCodes means the pending sign-in must end.
func (s *Service) VerifyLinkedCode(ctx context.Context, directoryGUID, code string) (string, error) {
	if directoryGUID == "" {
		return "", ErrInvalidCode
	}
	return s.verifyCode(ctx, "directory_guid = $1", directoryGUID, code)
}

// VerifyAccountCode checks a code of a signed-in console account before a
// change of its second factor, with the same counting as VerifyLinkedCode.
func (s *Service) VerifyAccountCode(ctx context.Context, accountID, code string) (string, error) {
	return s.verifyCode(ctx, "id = $1", accountID, code)
}

// verifyCode checks a code of the account matched by where ($1 = arg).
func (s *Service) verifyCode(ctx context.Context, where, arg, code string) (string, error) {
	method := ""
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var (
			id          string
			sealed      []byte
			lastStep    int64
			failures    int
			lockedUntil *time.Time
		)
		err := tx.QueryRow(ctx, `
SELECT id, totp_secret, totp_last_step, mfa_failures, locked_until FROM accounts
WHERE `+where+` AND totp_enabled AND NOT disabled
ORDER BY created_at LIMIT 1 FOR UPDATE`, arg).Scan(&id, &sealed, &lastStep, &failures, &lockedUntil)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidCode
		}
		if err != nil {
			return fmt.Errorf("load linked account: %w", err)
		}
		if lockedUntil != nil && lockedUntil.After(s.now()) {
			return ErrTooManyCodes
		}
		ok := false
		if totpCodeRe.MatchString(code) {
			secret, err := s.box.Open(sealed, []byte(id))
			if err != nil {
				return fmt.Errorf("open totp secret: %w", err)
			}
			var step int64
			if step, ok = VerifyTOTP(secret, code, s.now(), lastStep); ok {
				if _, err := tx.Exec(ctx, `UPDATE accounts SET totp_last_step = $2 WHERE id = $1`, id, step); err != nil {
					return fmt.Errorf("store totp step: %w", err)
				}
				method = "totp"
			}
		} else {
			tag, err := tx.Exec(ctx, `
UPDATE recovery_codes SET used_at = now()
WHERE account_id = $1 AND code_hash = $2 AND used_at IS NULL`, id, HashRecoveryCode(code))
			if err != nil {
				return fmt.Errorf("use recovery code: %w", err)
			}
			if ok = tag.RowsAffected() == 1; ok {
				method = "recovery_code"
			}
		}
		if !ok {
			if err := s.countMFAFailure(ctx, tx, id, failures+1); err != nil {
				return err
			}
			if err := tx.Commit(ctx); err != nil {
				return fmt.Errorf("commit mfa failure: %w", err)
			}
			if MFAEndsSession(failures + 1) {
				return ErrTooManyCodes
			}
			return ErrInvalidCode
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET mfa_failures = 0 WHERE id = $1`, id); err != nil {
			return fmt.Errorf("reset failures: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return method, nil
}

// LinkedMFAAll returns, for every directory account mirrored by an
// enabled console account with an authenticator app, the number of
// recovery codes left (see LinkedMFA).
func (s *Service) LinkedMFAAll(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `
SELECT DISTINCT ON (lower(a.directory_guid)) lower(a.directory_guid),
       (SELECT count(*) FROM recovery_codes r WHERE r.account_id = a.id AND r.used_at IS NULL)
FROM accounts a
WHERE a.directory_guid <> '' AND a.totp_enabled AND NOT a.disabled
ORDER BY lower(a.directory_guid), a.created_at`)
	if err != nil {
		return nil, fmt.Errorf("load linked accounts mfa: %w", err)
	}
	out := map[string]int{}
	for rows.Next() {
		var (
			guid  string
			codes int
		)
		if err := rows.Scan(&guid, &codes); err != nil {
			rows.Close()
			return nil, fmt.Errorf("load linked accounts mfa: %w", err)
		}
		out[guid] = codes
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load linked accounts mfa: %w", err)
	}
	return out, nil
}

// AccountMFA is the second factor of a console account.
type AccountMFA struct {
	ID            string     `json:"id"`
	Username      string     `json:"username"`
	DisplayName   string     `json:"display_name"`
	Disabled      bool       `json:"disabled"`
	TOTP          bool       `json:"totp"`
	RecoveryCodes int        `json:"recovery_codes"`
	LockedUntil   *time.Time `json:"locked_until,omitempty"`
	LastLoginAt   *time.Time `json:"last_login_at,omitempty"`
	// DirectoryGUID: the directory account it is mirrored by, if any.
	DirectoryGUID string `json:"directory_id,omitempty"`
}

// AccountsMFA lists the second factor of every console account.
func (s *Service) AccountsMFA(ctx context.Context) ([]AccountMFA, error) {
	return accountsMFA(ctx, s.pool)
}

func accountsMFA(ctx context.Context, q db.Querier) ([]AccountMFA, error) {
	rows, err := q.Query(ctx, `
SELECT a.id::text, a.username, a.display_name, a.disabled, a.totp_enabled,
       (SELECT count(*) FROM recovery_codes r WHERE r.account_id = a.id AND r.used_at IS NULL),
       a.locked_until, a.last_login_at, a.directory_guid
FROM accounts a ORDER BY a.username`)
	if err != nil {
		return nil, fmt.Errorf("list accounts mfa: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AccountMFA, error) {
		var a AccountMFA
		err := row.Scan(&a.ID, &a.Username, &a.DisplayName, &a.Disabled, &a.TOTP, &a.RecoveryCodes,
			&a.LockedUntil, &a.LastLoginAt, &a.DirectoryGUID)
		return a, err //nolint:wrapcheck // wrapped by the caller below.
	})
	if err != nil {
		return nil, fmt.Errorf("list accounts mfa: %w", err)
	}
	return out, nil
}

// RequireTOTP reports whether console accounts must set up an
// authenticator app.
func (s *Service) RequireTOTP() bool { return s.cfg.RequireTOTP }
