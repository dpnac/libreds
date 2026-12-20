package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
)

// ExtendSession keeps a full console session going. Without proof it only
// resets the idle time. With proof (the TOTP code or a recovery code; the
// password for an account without TOTP) the session gets a full lifetime
// again from now (never a shorter one). Wrong proofs count like wrong
// codes at sign-in: the 5th in a row ends the session (ErrTooManyCodes).
func (s *Service) ExtendSession(ctx context.Context, sess Session, proof string) (Session, error) {
	if sess.Stage != StageFull {
		return Session{}, ErrWrongStage
	}
	if proof == "" {
		if _, err := s.pool.Exec(ctx, `UPDATE sessions SET last_seen_at = now() WHERE id = $1`, sess.ID); err != nil {
			return Session{}, fmt.Errorf("touch session: %w", err)
		}
		return sess, nil
	}
	out := sess
	var failure error
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var (
			username, hash string
			totp           bool
			sealed         []byte
			lastStep       int64
			failures       int
			lockedUntil    *time.Time
		)
		err := tx.QueryRow(ctx, `
SELECT username, password_hash, totp_enabled, totp_secret, totp_last_step, mfa_failures, locked_until
FROM accounts WHERE id = $1 FOR UPDATE`, sess.AccountID).Scan(&username, &hash, &totp, &sealed, &lastStep, &failures, &lockedUntil)
		if err != nil {
			return fmt.Errorf("load account: %w", err)
		}
		entry := audit.Entry{Action: "auth.session_extend", TargetType: "account", TargetID: sess.AccountID, TargetName: username}
		if lockedUntil != nil && lockedUntil.After(s.now()) {
			failure = ErrTooManyCodes
			return s.endExtended(ctx, tx, sess, entry, "locked")
		}
		method, ok := "password", false
		switch {
		case !totp:
			if ok, err = VerifyPassword(proof, hash); err != nil {
				return fmt.Errorf("verify password: %w", err)
			}
		case totpCodeRe.MatchString(proof):
			method = "totp"
			secret, err := s.box.Open(sealed, []byte(sess.AccountID))
			if err != nil {
				return fmt.Errorf("open totp secret: %w", err)
			}
			var step int64
			if step, ok = VerifyTOTP(secret, proof, s.now(), lastStep); ok {
				if _, err := tx.Exec(ctx, `UPDATE accounts SET totp_last_step = $2 WHERE id = $1`, sess.AccountID, step); err != nil {
					return fmt.Errorf("store totp step: %w", err)
				}
			}
		default:
			method = "recovery_code"
			tag, err := tx.Exec(ctx, `
UPDATE recovery_codes SET used_at = now()
WHERE account_id = $1 AND code_hash = $2 AND used_at IS NULL`, sess.AccountID, HashRecoveryCode(proof))
			if err != nil {
				return fmt.Errorf("use recovery code: %w", err)
			}
			ok = tag.RowsAffected() == 1
		}
		if !ok {
			if err := s.countMFAFailure(ctx, tx, sess.AccountID, failures+1); err != nil {
				return err
			}
			reason := "bad_" + method
			if MFAEndsSession(failures + 1) {
				failure = ErrTooManyCodes
				return s.endExtended(ctx, tx, sess, entry, reason)
			}
			failure = ErrInvalidCode
			if method == "password" {
				failure = ErrInvalidCredentials
			}
			entry.Outcome, entry.Details = audit.Failure, map[string]string{"reason": reason}
			return audit.Record(ctx, tx, entry)
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET mfa_failures = 0 WHERE id = $1`, sess.AccountID); err != nil {
			return fmt.Errorf("reset failures: %w", err)
		}
		ttl := s.Limits(ctx).SessionTTL
		if err := tx.QueryRow(ctx, `
UPDATE sessions SET expires_at = GREATEST(expires_at, now() + make_interval(secs => $2)), last_seen_at = now()
WHERE id = $1 RETURNING expires_at`, sess.ID, ttl.Seconds()).Scan(&out.ExpiresAt); err != nil {
			return fmt.Errorf("extend session: %w", err)
		}
		entry.Details = map[string]string{"method": method}
		return audit.Record(ctx, tx, entry)
	})
	if err != nil {
		return Session{}, err
	}
	if failure != nil {
		return Session{}, failure
	}
	return out, nil
}

// endExtended ends a session whose extension was refused for good.
func (s *Service) endExtended(ctx context.Context, tx pgx.Tx, sess Session, entry audit.Entry, reason string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE id = $1`, sess.ID); err != nil {
		return fmt.Errorf("end session: %w", err)
	}
	entry.Outcome, entry.Details = audit.Failure, map[string]string{"reason": reason, "session": "ended"}
	return audit.Record(ctx, tx, entry)
}

// IsExtendFailure tells whether err is a refused proof (and not a fault).
func IsExtendFailure(err error) bool {
	return errors.Is(err, ErrInvalidCode) || errors.Is(err, ErrInvalidCredentials) || errors.Is(err, ErrTooManyCodes)
}
