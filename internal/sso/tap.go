package sso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// MethodTAP is a sign-in with a temporary access pass: it only opens the
// setup stage, to register a passkey or an authenticator app.
const MethodTAP = "tap"

// StageSetup is a session opened with a temporary access pass: the user
// may only register a passkey or an authenticator app.
const StageSetup = "setup"

// Temporary access passes.
const (
	TAPMinHours = 1
	TAPMaxHours = 8
	// tapMaxFailures wrong codes remove the pass.
	tapMaxFailures = 5
	// tapStartWithin: how far ahead a pass may start (arrival day).
	tapStartWithin = 30 * 24 * time.Hour
	// setupTTL: lifetime of a setup session (at most the pass's).
	setupTTL = time.Hour
	// tapAlphabet has no 0/O, 1/I/L: the code is read and typed.
	tapAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	tapLen      = 16
)

// TemporaryAccessPass is the state of a user's pass (never its code).
type TemporaryAccessPass struct {
	UserID    string    `json:"user_id"`
	Login     string    `json:"login"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	StartsAt  time.Time `json:"starts_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// Active: valid now (else not started yet).
	Active bool `json:"active"`
}

// NewTAP is a pass just created: the code is shown once.
type NewTAP struct {
	TemporaryAccessPass
	Code string `json:"code"`
}

// TAPInput creates a pass: lifetime in hours (1 to 8), optional start.
type TAPInput struct {
	Hours    int        `json:"hours"`
	StartsAt *time.Time `json:"starts_at"`
}

// ErrTAPRefused is returned when the account cannot get a pass (disabled, expired,
// service account).
var ErrTAPRefused = errors.New("sso: this account cannot get a temporary access pass")

func newTAPCode() string {
	// Bytes of 248 or more are dropped: 248 = 8 × 31, so each letter is
	// equally likely.
	limit := 256 - 256%len(tapAlphabet)
	var sb strings.Builder
	n := 0
	buf := make([]byte, 32)
	for n < tapLen {
		if _, err := rand.Read(buf); err != nil {
			panic(fmt.Sprintf("crypto/rand: %v", err))
		}
		for _, c := range buf {
			if n == tapLen {
				break
			}
			if int(c) >= limit {
				continue
			}
			if n > 0 && n%4 == 0 {
				sb.WriteByte('-')
			}
			sb.WriteByte(tapAlphabet[int(c)%len(tapAlphabet)])
			n++
		}
	}
	return sb.String()
}

// normalizeTAP keeps the letters and digits of a typed code, in upper
// case ("" if it cannot be a pass).
func normalizeTAP(code string) string {
	var sb strings.Builder
	for _, r := range strings.ToUpper(code) {
		switch {
		case r == '-' || r == ' ':
		case strings.ContainsRune(tapAlphabet, r):
			sb.WriteRune(r)
		default:
			return ""
		}
	}
	if sb.Len() != tapLen {
		return ""
	}
	return sb.String()
}

func tapHash(userID, code string) []byte {
	h := sha256.Sum256([]byte("libreds-tap:" + strings.ToLower(userID) + ":" + normalizeTAP(code)))
	return h[:]
}

func (s *Service) tapActive(t *TemporaryAccessPass) {
	now := s.now()
	t.Active = !now.Before(t.StartsAt) && now.Before(t.ExpiresAt)
}

// TAP returns the pass of a user (ErrNotFound if none or expired).
func (s *Service) TAP(ctx context.Context, userID string) (TemporaryAccessPass, error) {
	var t TemporaryAccessPass
	err := s.pool.QueryRow(ctx, `
SELECT user_id::text, user_login, created_by, created_at, starts_at, expires_at FROM temporary_access_passes
WHERE user_id = $1 AND expires_at > $2`, userID, s.now()).
		Scan(&t.UserID, &t.Login, &t.CreatedBy, &t.CreatedAt, &t.StartsAt, &t.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return TemporaryAccessPass{}, ErrNotFound
	}
	if err != nil {
		return TemporaryAccessPass{}, fmt.Errorf("load temporary access pass: %w", err)
	}
	s.tapActive(&t)
	return t, nil
}

// CreateTAP gives a user a new pass (replacing the former one). The code
// is returned once; only its hash is kept.
func (s *Service) CreateTAP(ctx context.Context, u directory.User, in TAPInput) (NewTAP, error) {
	if _, err := s.enabled(ctx); err != nil {
		return NewTAP{}, err
	}
	fe := FieldErrors{}
	if in.Hours < TAPMinHours || in.Hours > TAPMaxHours {
		fe["hours"] = "invalid"
	}
	now := s.now()
	start := now
	if in.StartsAt != nil {
		switch {
		case in.StartsAt.After(now.Add(tapStartWithin)):
			fe["starts_at"] = "too_far"
		case in.StartsAt.After(now):
			start = in.StartsAt.UTC().Truncate(time.Second)
		}
	}
	if err := fe.err(); err != nil {
		return NewTAP{}, err
	}
	if !usable(u, now) {
		return NewTAP{}, ErrTAPRefused
	}
	if svc, err := s.IsServiceAccount(ctx, u); err != nil {
		return NewTAP{}, err
	} else if svc {
		return NewTAP{}, ErrTAPRefused
	}
	code := newTAPCode()
	out := NewTAP{Code: code, TemporaryAccessPass: TemporaryAccessPass{
		UserID: u.GUID, Login: u.Login, CreatedBy: audit.ActorFrom(ctx).Name,
		StartsAt: start, ExpiresAt: start.Add(time.Duration(in.Hours) * time.Hour),
	}}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var replaced bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM temporary_access_passes WHERE user_id = $1 AND expires_at > $2)`,
			u.GUID, now).Scan(&replaced); err != nil {
			return fmt.Errorf("load temporary access pass: %w", err)
		}
		if err := tx.QueryRow(ctx, `
INSERT INTO temporary_access_passes (user_id, user_login, code_hash, created_by, created_at, starts_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (user_id) DO UPDATE SET user_login = EXCLUDED.user_login, code_hash = EXCLUDED.code_hash,
    created_by = EXCLUDED.created_by, created_at = EXCLUDED.created_at, starts_at = EXCLUDED.starts_at,
    expires_at = EXCLUDED.expires_at, failures = 0
RETURNING created_at`, u.GUID, u.Login, tapHash(u.GUID, code), out.CreatedBy, now, out.StartsAt, out.ExpiresAt).
			Scan(&out.CreatedAt); err != nil {
			return fmt.Errorf("store temporary access pass: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "user.tap.create", TargetType: "user", TargetID: u.GUID, TargetName: u.Login,
			After: map[string]any{"starts_at": out.StartsAt, "expires_at": out.ExpiresAt, "replaced": replaced},
		})
	})
	if err != nil {
		return NewTAP{}, err //nolint:wrapcheck // wrapped above.
	}
	s.tapActive(&out.TemporaryAccessPass)
	return out, nil
}

// RevokeTAP removes the pass of a user.
func (s *Service) RevokeTAP(ctx context.Context, u directory.User) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		tag, err := tx.Exec(ctx, `DELETE FROM temporary_access_passes WHERE user_id = $1 AND expires_at > $2`, u.GUID, s.now())
		if err != nil {
			return fmt.Errorf("revoke temporary access pass: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "user.tap.revoke", TargetType: "user", TargetID: u.GUID, TargetName: u.Login})
	})
}

// useTAP checks a pass and uses it up. Wrong codes are counted; the last
// allowed one removes the pass.
func (s *Service) useTAP(ctx context.Context, u directory.User, code string) (time.Time, error) {
	var expires time.Time
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var (
			hash     []byte
			start    time.Time
			failures int
		)
		err := tx.QueryRow(ctx, `
SELECT code_hash, starts_at, expires_at, failures FROM temporary_access_passes
WHERE user_id = $1 AND expires_at > $2 FOR UPDATE`, u.GUID, s.now()).Scan(&hash, &start, &expires, &failures)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidCredentials
		}
		if err != nil {
			return fmt.Errorf("load temporary access pass: %w", err)
		}
		if normalizeTAP(code) != "" && subtle.ConstantTimeCompare(hash, tapHash(u.GUID, code)) == 1 {
			if s.now().Before(start) {
				return ErrTAPNotStarted
			}
			if _, err := tx.Exec(ctx, `DELETE FROM temporary_access_passes WHERE user_id = $1`, u.GUID); err != nil {
				return fmt.Errorf("use temporary access pass: %w", err)
			}
			return nil
		}
		failures++
		if failures >= tapMaxFailures {
			if _, err := tx.Exec(ctx, `DELETE FROM temporary_access_passes WHERE user_id = $1`, u.GUID); err != nil {
				return fmt.Errorf("remove temporary access pass: %w", err)
			}
			if err := audit.Record(audit.WithActor(ctx, audit.System), tx, audit.Entry{
				Action: "user.tap.revoke", TargetType: "user", TargetID: u.GUID, TargetName: u.Login,
				Details: map[string]string{"reason": "too_many_codes"},
			}); err != nil {
				return err //nolint:wrapcheck // already wrapped.
			}
		} else if _, err := tx.Exec(ctx, `UPDATE temporary_access_passes SET failures = $2 WHERE user_id = $1`, u.GUID, failures); err != nil {
			return fmt.Errorf("count temporary access pass failure: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit temporary access pass failure: %w", err)
		}
		return ErrInvalidCredentials
	})
	return expires, err //nolint:wrapcheck // wrapped above.
}

// ErrTAPNotStarted is returned for the right pass before its start.
var ErrTAPNotStarted = errors.New("sso: the temporary access pass is not valid yet")

// SignInTAP opens a setup session with a user name and a temporary
// access pass. A wrong pass and an unknown account are the same error.
func (s *Service) SignInTAP(ctx context.Context, name, code, ip, ua string) (string, UserSession, error) {
	if _, err := s.enabled(ctx); err != nil {
		return "", UserSession{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" || code == "" || len(name) > 256 || len(code) > 64 {
		return "", UserSession{}, ErrInvalidCredentials
	}
	u, err := s.dir.FindUser(ctx, name)
	if errors.Is(err, directory.ErrNotFound) {
		return "", UserSession{}, ErrInvalidCredentials
	}
	if err != nil {
		return "", UserSession{}, fmt.Errorf("find user: %w", err)
	}
	expires, err := s.useTAP(ctx, u, code)
	switch {
	case errors.Is(err, ErrInvalidCredentials):
		s.recordSignIn(ctx, u, audit.Failure, "invalid_tap")
		return "", UserSession{}, err
	case errors.Is(err, ErrTAPNotStarted):
		s.recordSignIn(ctx, u, audit.Failure, "tap_not_started")
		return "", UserSession{}, err
	case err != nil:
		return "", UserSession{}, err
	}
	if !usable(u, s.now()) {
		s.recordSignIn(ctx, u, audit.Failure, "account_disabled", MethodTAP)
		return "", UserSession{}, ErrAccountDisabled
	}
	if err := s.refuseService(ctx, u); err != nil {
		return "", UserSession{}, err
	}
	tmp := UserSession{UserID: u.GUID, Methods: []string{MethodTAP}, IP: ip, CreatedAt: s.now()}
	stage, ca, err := s.nextStage(ctx, u, tmp)
	if err != nil {
		return "", UserSession{}, err
	}
	token, sess, err := s.newSession(ctx, u, stage, ip, ua, MethodTAP)
	if err != nil {
		return "", UserSession{}, err
	}
	// The setup session ends with the pass, an hour at most.
	end := s.now().Add(setupTTL)
	if expires.Before(end) {
		end = expires
	}
	if _, err := s.pool.Exec(ctx, `UPDATE user_sessions SET expires_at = $2 WHERE id = $1`, sess.ID, end); err != nil {
		return "", UserSession{}, fmt.Errorf("set setup session lifetime: %w", err)
	}
	sess.ExpiresAt = end
	s.recordSignInCA(ctx, u, audit.Success, "", tmp.Methods, ca)
	return token, sess, nil
}
