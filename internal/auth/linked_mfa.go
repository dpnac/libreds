package auth

import (
	"context"
	"errors"
	"fmt"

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
// ErrInvalidCode.
func (s *Service) VerifyLinkedCode(ctx context.Context, directoryGUID, code string) (string, error) {
	if directoryGUID == "" {
		return "", ErrInvalidCode
	}
	method := ""
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var (
			id       string
			sealed   []byte
			lastStep int64
		)
		err := tx.QueryRow(ctx, `
SELECT id, totp_secret, totp_last_step FROM accounts
WHERE directory_guid = $1 AND totp_enabled AND NOT disabled
ORDER BY created_at LIMIT 1 FOR UPDATE`, directoryGUID).Scan(&id, &sealed, &lastStep)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidCode
		}
		if err != nil {
			return fmt.Errorf("load linked account: %w", err)
		}
		if totpCodeRe.MatchString(code) {
			secret, err := s.box.Open(sealed, []byte(id))
			if err != nil {
				return fmt.Errorf("open totp secret: %w", err)
			}
			step, ok := VerifyTOTP(secret, code, s.now(), lastStep)
			if !ok {
				return ErrInvalidCode
			}
			if _, err := tx.Exec(ctx, `UPDATE accounts SET totp_last_step = $2 WHERE id = $1`, id, step); err != nil {
				return fmt.Errorf("store totp step: %w", err)
			}
			method = "totp"
			return nil
		}
		tag, err := tx.Exec(ctx, `
UPDATE recovery_codes SET used_at = now()
WHERE account_id = $1 AND code_hash = $2 AND used_at IS NULL`, id, HashRecoveryCode(code))
		if err != nil {
			return fmt.Errorf("use recovery code: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return ErrInvalidCode
		}
		method = "recovery_code"
		return nil
	})
	if err != nil {
		return "", err
	}
	return method, nil
}
