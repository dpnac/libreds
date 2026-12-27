package sso

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/org"
)

// ErrInvalidCode means a wrong TOTP or recovery code.
var ErrInvalidCode = errors.New("sso: invalid code")

// ErrTooManyCodes means too many wrong codes in a row, or a locked
// second factor: the pending sign-in ends.
var ErrTooManyCodes = errors.New("sso: too many wrong codes")

// ErrConsoleMFA means the second factor is the one of the user's console
// administrator account: it is managed from the console.
var ErrConsoleMFA = errors.New("sso: second factor managed by the console account")

// consoleMFA tells whether a user signs in with the second factor of a
// linked console administrator account.
func (s *Service) consoleMFA(ctx context.Context, userID string) (bool, error) {
	if s.linked == nil {
		return false, nil
	}
	linked, _, err := s.linked.LinkedMFA(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("linked console account: %w", err)
	}
	return linked, nil
}

// MFAState is the second factor of a user.
type MFAState struct {
	TOTP          bool       `json:"totp"`
	RecoveryCodes int        `json:"recovery_codes"`
	EnabledAt     *time.Time `json:"enabled_at,omitempty"`
	// Console: the user is a console administrator mirrored in the
	// directory and signs in with the console's authenticator app and
	// recovery codes (managed from the console).
	Console bool `json:"console,omitempty"`
	// Passkeys counts the passkeys of the current SSO address (each is
	// a second factor, or a sign-in on its own).
	Passkeys int `json:"passkeys"`
}

// MFA returns a user's second factor: the console's one for a console
// administrator mirrored in the directory, else the user's own.
func (s *Service) MFA(ctx context.Context, userID string) (MFAState, error) {
	st, err := s.factors(ctx, userID)
	if err != nil {
		return MFAState{}, err
	}
	if st.Passkeys, err = s.usablePasskeys(ctx, userID); err != nil {
		return MFAState{}, err
	}
	return st, nil
}

func (s *Service) factors(ctx context.Context, userID string) (MFAState, error) {
	if s.linked != nil {
		linked, codes, err := s.linked.LinkedMFA(ctx, userID)
		if err != nil {
			return MFAState{}, fmt.Errorf("linked console account: %w", err)
		}
		if linked {
			return MFAState{TOTP: true, RecoveryCodes: codes, Console: true}, nil
		}
	}
	return s.ownMFA(ctx, userID)
}

// usablePasskeys counts the passkeys of a user for the current SSO
// address (none while passkeys are turned off).
func (s *Service) usablePasskeys(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
SELECT count(*) FROM user_passkeys p, sso_settings st
WHERE p.user_id = $1 AND st.passkeys AND st.issuer <> '' AND p.rp_id = split_part(split_part(st.issuer, '://', 2), ':', 1)`,
		userID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count passkeys: %w", err)
	}
	return n, nil
}

// ownMFA returns the second factor set up for the single sign-on.
func (s *Service) ownMFA(ctx context.Context, userID string) (MFAState, error) {
	var st MFAState
	err := s.pool.QueryRow(ctx, `SELECT totp_enabled, cardinality(recovery_codes), enabled_at FROM user_mfa WHERE user_id = $1`, userID).
		Scan(&st.TOTP, &st.RecoveryCodes, &st.EnabledAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return MFAState{}, nil
	}
	if err != nil {
		return MFAState{}, fmt.Errorf("load user mfa: %w", err)
	}
	return st, nil
}

// TOTPSetup is shown while an authenticator app is set up.
type TOTPSetup struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

func mfaAD(userID string) []byte { return []byte("user_mfa:" + userID) }

// BeginTOTP starts setting up an authenticator app; the current one, if
// any, keeps working until the new one is confirmed.
func (s *Service) BeginTOTP(ctx context.Context, u directory.User) (TOTPSetup, error) {
	if linked, err := s.consoleMFA(ctx, u.GUID); err != nil {
		return TOTPSetup{}, err
	} else if linked {
		return TOTPSetup{}, ErrConsoleMFA
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		return TOTPSetup{}, err //nolint:wrapcheck // already wrapped.
	}
	sealed, err := s.box.Seal(secret, mfaAD(u.GUID))
	if err != nil {
		return TOTPSetup{}, fmt.Errorf("seal totp secret: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `
INSERT INTO user_mfa (user_id, user_login, totp_pending) VALUES ($1, $2, $3)
ON CONFLICT (user_id) DO UPDATE SET totp_pending = EXCLUDED.totp_pending, user_login = EXCLUDED.user_login, updated_at = now()`,
		u.GUID, u.Login, sealed); err != nil {
		return TOTPSetup{}, fmt.Errorf("store totp secret: %w", err)
	}
	issuer := "LibreDS"
	if o, err := org.Get(ctx, s.pool); err == nil && o.Name != "" {
		issuer = o.Name
	}
	account := u.UPN
	if account == "" {
		account = u.Login
	}
	return TOTPSetup{Secret: auth.EncodeTOTPSecret(secret), URI: auth.TOTPURI(issuer, account, secret)}, nil
}

var codeRe = regexp.MustCompile(`^\s*\d{3}\s?\d{3}\s*$`)

// ConfirmTOTP checks a code of the app being set up and makes it the
// user's. The first time, recovery codes are returned (shown once).
func (s *Service) ConfirmTOTP(ctx context.Context, u directory.User, code string) ([]string, error) {
	if linked, err := s.consoleMFA(ctx, u.GUID); err != nil {
		return nil, err
	} else if linked {
		return nil, ErrConsoleMFA
	}
	var codes []string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var pending []byte
		var enabled bool
		var left int
		err := tx.QueryRow(ctx, `SELECT totp_pending, totp_enabled, cardinality(recovery_codes) FROM user_mfa WHERE user_id = $1 FOR UPDATE`, u.GUID).
			Scan(&pending, &enabled, &left)
		if errors.Is(err, pgx.ErrNoRows) || pending == nil {
			return ErrInvalidCode
		}
		if err != nil {
			return fmt.Errorf("load totp setup: %w", err)
		}
		secret, err := s.box.Open(pending, mfaAD(u.GUID))
		if err != nil {
			return fmt.Errorf("open totp secret: %w", err)
		}
		if !codeRe.MatchString(code) {
			return ErrInvalidCode
		}
		step, ok := auth.VerifyTOTP(secret, code, s.now(), 0)
		if !ok {
			return ErrInvalidCode
		}
		var hashes [][]byte
		if !enabled || left == 0 {
			if codes, err = auth.NewRecoveryCodes(); err != nil {
				return err //nolint:wrapcheck // already wrapped.
			}
			for _, c := range codes {
				hashes = append(hashes, auth.HashRecoveryCode(c))
			}
		}
		if _, err := tx.Exec(ctx, `
UPDATE user_mfa SET totp_secret = totp_pending, totp_pending = NULL, totp_enabled = true, totp_last_step = $2,
       recovery_codes = COALESCE($3, recovery_codes), enabled_at = COALESCE(enabled_at, now()),
       failures = 0, locked_until = NULL, updated_at = now()
WHERE user_id = $1`, u.GUID, step, hashes); err != nil {
			return fmt.Errorf("enable totp: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "user.mfa.enable", TargetType: "user", TargetID: u.GUID, TargetName: u.Login,
			Before: map[string]bool{"totp": enabled}, After: map[string]bool{"totp": true},
		})
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped above.
	}
	return codes, nil
}

// VerifyCode checks a TOTP code or a recovery code (used once) and
// returns the method. A console administrator mirrored in the directory
// uses the console's authenticator app and recovery codes.
func (s *Service) VerifyCode(ctx context.Context, userID, code string) (string, error) {
	linked, err := s.consoleMFA(ctx, userID)
	if err != nil {
		return "", err
	}
	if !linked {
		return s.verifyOwnCode(ctx, userID, code)
	}
	m, err := s.linked.VerifyLinkedCode(ctx, userID, code)
	switch {
	case errors.Is(err, auth.ErrInvalidCode):
		return "", ErrInvalidCode
	case errors.Is(err, auth.ErrTooManyCodes):
		return "", ErrTooManyCodes
	case err != nil:
		return "", fmt.Errorf("linked console account: %w", err)
	case m == "recovery_code":
		return MethodRecovery, nil
	default:
		return MethodOTP, nil
	}
}

// verifyOwnCode checks a code of the single sign-on's own second factor.
// Wrong codes count against the user (see auth.MFALockout), whatever the
// session: ErrTooManyCodes means the pending sign-in must end.
func (s *Service) verifyOwnCode(ctx context.Context, userID, code string) (string, error) {
	method := ""
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var (
			sealed      []byte
			last        int64
			codes       [][]byte
			failures    int
			lockedUntil *time.Time
		)
		err := tx.QueryRow(ctx, `
SELECT totp_secret, totp_last_step, recovery_codes, failures, locked_until
FROM user_mfa WHERE user_id = $1 AND totp_enabled FOR UPDATE`, userID).
			Scan(&sealed, &last, &codes, &failures, &lockedUntil)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidCode
		}
		if err != nil {
			return fmt.Errorf("load user mfa: %w", err)
		}
		if lockedUntil != nil && lockedUntil.After(s.now()) {
			return ErrTooManyCodes
		}
		if codeRe.MatchString(code) {
			secret, err := s.box.Open(sealed, mfaAD(userID))
			if err != nil {
				return fmt.Errorf("open totp secret: %w", err)
			}
			if step, ok := auth.VerifyTOTP(secret, code, s.now(), last); ok {
				method = MethodOTP
				if _, err := tx.Exec(ctx, `UPDATE user_mfa SET totp_last_step = $2, failures = 0 WHERE user_id = $1`, userID, step); err != nil {
					return fmt.Errorf("store totp step: %w", err)
				}
				return nil
			}
		} else {
			h := auth.HashRecoveryCode(code)
			for i, c := range codes {
				if bytes.Equal(c, h) {
					rest := append(codes[:i:i], codes[i+1:]...)
					if _, err := tx.Exec(ctx, `UPDATE user_mfa SET recovery_codes = $2, failures = 0, updated_at = now() WHERE user_id = $1`, userID, rest); err != nil {
						return fmt.Errorf("use recovery code: %w", err)
					}
					method = MethodRecovery
					return nil
				}
			}
		}
		failures++
		lock := auth.MFALockout(failures, auth.MFAMaxFailures, auth.MFALockoutBase)
		if _, err := tx.Exec(ctx, `
UPDATE user_mfa SET failures = $2,
    locked_until = CASE WHEN $3::float8 > 0 THEN now() + make_interval(secs => $3::float8) ELSE locked_until END
WHERE user_id = $1`, userID, failures, lock.Seconds()); err != nil {
			return fmt.Errorf("count mfa failure: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit mfa failure: %w", err)
		}
		if auth.MFAEndsSession(failures) {
			return ErrTooManyCodes
		}
		return ErrInvalidCode
	})
	if err != nil {
		return "", err //nolint:wrapcheck // wrapped above.
	}
	return method, nil
}

// RegenerateRecoveryCodes replaces a user's recovery codes, once a code
// of the current factor (authenticator app or recovery code) is given.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, sess UserSession, u directory.User, current string) ([]string, error) {
	if linked, err := s.consoleMFA(ctx, u.GUID); err != nil {
		return nil, err
	} else if linked {
		return nil, ErrConsoleMFA
	}
	if strings.TrimSpace(current) == "" {
		return nil, ErrCurrentCode
	}
	if err := s.proveFactor(ctx, sess, current); err != nil {
		return nil, err
	}
	codes, err := auth.NewRecoveryCodes()
	if err != nil {
		return nil, err //nolint:wrapcheck // already wrapped.
	}
	hashes := make([][]byte, len(codes))
	for i, c := range codes {
		hashes[i] = auth.HashRecoveryCode(c)
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE user_mfa SET recovery_codes = $2, updated_at = now() WHERE user_id = $1 AND totp_enabled`, u.GUID, hashes)
		if err != nil {
			return fmt.Errorf("store recovery codes: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "user.mfa.recovery_codes", TargetType: "user", TargetID: u.GUID, TargetName: u.Login})
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped above.
	}
	return codes, nil
}

// ResetMFA removes a user's second factor (an administrator, when the
// phone is lost): the user sets up a new one at the next sign-in.
func (s *Service) ResetMFA(ctx context.Context, u directory.User) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		tag, err := tx.Exec(ctx, `DELETE FROM user_mfa WHERE user_id = $1`, u.GUID)
		if err != nil {
			return fmt.Errorf("reset user mfa: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "user.mfa.reset", TargetType: "user", TargetID: u.GUID, TargetName: u.Login,
			Before: map[string]bool{"totp": true}, After: map[string]bool{"totp": false},
		})
	})
}
