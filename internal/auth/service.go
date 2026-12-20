package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/config"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/secretbox"
)

// Stage is how far a session has progressed through sign-in.
type Stage string

// Sign-in stages.
const (
	StageMFA      Stage = "mfa"      // password accepted, second factor expected
	StageEnroll   Stage = "enroll"   // a TOTP authenticator must be enrolled
	StagePassword Stage = "password" // the password must be changed
	StageFull     Stage = "full"     // signed in
)

// pendingTTL bounds how long an unfinished sign-in stays valid.
const pendingTTL = 15 * time.Minute

// TOTPIssuer is shown in authenticator apps.
const TOTPIssuer = "LibreDS"

// Errors returned by the sign-in flow. Callers must not tell the user
// whether the username or the password was wrong.
var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrInvalidCode        = errors.New("invalid verification code")
	ErrSessionInvalid     = errors.New("session invalid or expired")
	ErrWrongStage         = errors.New("operation not allowed at this sign-in stage")
	ErrTOTPEnabled        = errors.New("a TOTP authenticator is already enrolled")
	ErrTOTPNotStarted     = errors.New("TOTP enrollment was not started")
	// ErrTooManyCodes: too many wrong codes, or the account is locked;
	// the pending sign-in is over.
	ErrTooManyCodes = errors.New("too many wrong verification codes")
)

// Session is an authenticated (or partially authenticated) console session.
type Session struct {
	ID        string
	AccountID string
	Stage     Stage
	CreatedAt time.Time
	ExpiresAt time.Time
	IP        string
}

// Service implements sign-in, sessions and MFA.
type Service struct {
	pool *pgxpool.Pool
	box  *secretbox.Box
	cfg  config.Auth
	now  func() time.Time
	// limits caches the console session settings (see Limits).
	limits limitsCache
}

// NewService returns an auth service.
func NewService(pool *pgxpool.Pool, box *secretbox.Box, cfg config.Auth) *Service {
	return &Service{pool: pool, box: box, cfg: cfg, now: time.Now}
}

// Config returns the authentication settings.
func (s *Service) Config() config.Auth { return s.cfg }

func newToken() (string, []byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, fmt.Errorf("generate session token: %w", err)
	}
	tok := base64.RawURLEncoding.EncodeToString(b)
	return tok, hashToken(tok), nil
}

func hashToken(tok string) []byte {
	sum := sha256.Sum256([]byte(tok))
	return sum[:]
}

type loginRow struct {
	id, username, hash string
	disabled           bool
	failed             int
	lockedUntil        *time.Time
	totpEnabled        bool
	mustChange         bool
}

// Login checks a username and password typed from source (the client's
// address; IPv6 reduced to its /64). On success it creates a session at
// the next required stage and returns its token. Wrong passwords slow down
// and then block that source for that name (see throttle.go): a
// *ThrottledError is returned before the password is checked.
func (s *Service) Login(ctx context.Context, username, password, source string) (string, Session, error) {
	username = NormalizeUsername(username)
	var (
		token string
		sess  Session
	)
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var r loginRow
		err := tx.QueryRow(ctx, `
SELECT id, username, password_hash, disabled, failed_logins, locked_until, totp_enabled, must_change_password
FROM accounts WHERE username = $1 FOR UPDATE`, username).Scan(
			&r.id, &r.username, &r.hash, &r.disabled, &r.failed, &r.lockedUntil, &r.totpEnabled, &r.mustChange)
		if errors.Is(err, pgx.ErrNoRows) {
			// The person may have typed the login with a domain of the
			// organisation (login@AD domain, login@mail domain, NETBIOS\login).
			if short, ok, aerr := orgAlias(ctx, tx, username); aerr != nil {
				return aerr
			} else if ok {
				err = tx.QueryRow(ctx, `
SELECT id, username, password_hash, disabled, failed_logins, locked_until, totp_enabled, must_change_password
FROM accounts WHERE username = $1 FOR UPDATE`, short).Scan(
					&r.id, &r.username, &r.hash, &r.disabled, &r.failed, &r.lockedUntil, &r.totpEnabled, &r.mustChange)
			}
		}
		known := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("load account: %w", err)
		}
		name := username
		if known {
			name = r.username
		}
		if t, err := s.throttled(ctx, tx, name, source); err != nil {
			return err
		} else if t != nil {
			reason := "throttled"
			if t.Blocked {
				reason = "locked"
			}
			return s.loginFailure(ctx, tx, r.id, name, reason, t)
		}
		if !known {
			_, _ = VerifyPassword(password, dummyHash)
			if err := s.throttleFailure(ctx, tx, name, source); err != nil {
				return err
			}
			return s.loginFailure(ctx, tx, "", username, "unknown_account", nil)
		}
		// Locked by wrong second factor codes (see MFALockout).
		if r.lockedUntil != nil && r.lockedUntil.After(s.now()) {
			_, _ = VerifyPassword(password, dummyHash)
			return s.loginFailure(ctx, tx, r.id, r.username, "locked", nil)
		}
		ok, err := VerifyPassword(password, r.hash)
		if err != nil {
			return fmt.Errorf("verify password: %w", err)
		}
		if !ok {
			if err := s.throttleFailure(ctx, tx, name, source); err != nil {
				return err
			}
			return s.loginFailure(ctx, tx, r.id, r.username, "bad_password", nil)
		}
		if r.disabled {
			return s.loginFailure(ctx, tx, r.id, r.username, "disabled", nil)
		}
		if err := s.throttleSuccess(ctx, tx, name, source); err != nil {
			return err
		}
		stage := s.stageAfterPassword(r.totpEnabled, r.mustChange)
		token, sess, err = s.createSession(ctx, tx, r.id, stage)
		if err != nil {
			return err
		}
		if stage == StageFull {
			return s.loginSuccess(ctx, tx, r.id, r.username, "password")
		}
		return nil
	})
	if err != nil {
		return "", Session{}, err
	}
	return token, sess, nil
}

func (s *Service) stageAfterPassword(totpEnabled, mustChange bool) Stage {
	switch {
	case totpEnabled:
		return StageMFA
	case s.cfg.RequireTOTP:
		return StageEnroll
	case mustChange:
		return StagePassword
	default:
		return StageFull
	}
}

func stageAfterMFA(mustChange bool) Stage {
	if mustChange {
		return StagePassword
	}
	return StageFull
}

// loginFailure records the failure, commits, and returns ret, or
// ErrInvalidCredentials when ret is nil.
func (s *Service) loginFailure(ctx context.Context, tx pgx.Tx, id, username, reason string, ret *ThrottledError) error {
	ctx = withAccountActor(ctx, id, username)
	if err := audit.Record(ctx, tx, audit.Entry{
		Action: "auth.login", TargetType: "account", TargetID: id, TargetName: username,
		Outcome: audit.Failure, Details: map[string]string{"reason": reason},
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit login failure: %w", err)
	}
	if ret != nil {
		return ret
	}
	return ErrInvalidCredentials
}

func (s *Service) loginSuccess(ctx context.Context, tx pgx.Tx, id, username, method string) error {
	if _, err := tx.Exec(ctx, `UPDATE accounts SET last_login_at = now() WHERE id = $1`, id); err != nil {
		return fmt.Errorf("record login: %w", err)
	}
	ctx = withAccountActor(ctx, id, username)
	return audit.Record(ctx, tx, audit.Entry{
		Action: "auth.login", TargetType: "account", TargetID: id, TargetName: username,
		Details: map[string]string{"method": method},
	})
}

// withAccountActor sets the actor of an unauthenticated request to the
// account it is signing in as, keeping the request metadata.
func withAccountActor(ctx context.Context, id, username string) context.Context {
	a := audit.ActorFrom(ctx)
	a.ID, a.Name = id, username
	if username == "" {
		a.Name = "anonymous"
	}
	return audit.WithActor(ctx, a)
}

func (s *Service) createSession(ctx context.Context, q db.Querier, accountID string, stage Stage) (string, Session, error) {
	tok, h, err := newToken()
	if err != nil {
		return "", Session{}, err
	}
	ttl := pendingTTL
	if stage == StageFull {
		ttl = s.Limits(ctx).SessionTTL
	}
	a := audit.ActorFrom(ctx)
	sess := Session{AccountID: accountID, Stage: stage, IP: a.IP}
	err = q.QueryRow(ctx, `
INSERT INTO sessions (token_hash, account_id, stage, expires_at, ip, user_agent)
VALUES ($1, $2, $3, now() + make_interval(secs => $4), $5, $6)
RETURNING id, created_at, expires_at`, h, accountID, string(stage), ttl.Seconds(), a.IP, truncate(a.UserAgent, 512)).
		Scan(&sess.ID, &sess.CreatedAt, &sess.ExpiresAt)
	if err != nil {
		return "", Session{}, fmt.Errorf("create session: %w", err)
	}
	return tok, sess, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// Authenticate resolves a session token. Idle and expired sessions are
// refused. The returned account carries its roles.
func (s *Service) Authenticate(ctx context.Context, token string) (Session, Account, error) {
	if token == "" {
		return Session{}, Account{}, ErrSessionInvalid
	}
	var sess Session
	var stage string
	var lastSeen time.Time
	err := s.pool.QueryRow(ctx, `
SELECT s.id, s.account_id, s.stage, s.created_at, s.expires_at, s.ip, s.last_seen_at
FROM sessions s JOIN accounts a ON a.id = s.account_id
WHERE s.token_hash = $1 AND s.expires_at > now() AND NOT a.disabled`, hashToken(token)).
		Scan(&sess.ID, &sess.AccountID, &stage, &sess.CreatedAt, &sess.ExpiresAt, &sess.IP, &lastSeen)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, Account{}, ErrSessionInvalid
	}
	if err != nil {
		return Session{}, Account{}, fmt.Errorf("load session: %w", err)
	}
	sess.Stage = Stage(stage)
	now := s.now()
	if sess.Stage == StageFull && now.Sub(lastSeen) > s.Limits(ctx).IdleTimeout {
		_, _ = s.pool.Exec(ctx, `DELETE FROM sessions WHERE id = $1`, sess.ID)
		return Session{}, Account{}, ErrSessionInvalid
	}
	// Refresh activity at most once a minute to limit writes.
	if now.Sub(lastSeen) > time.Minute {
		if _, err := s.pool.Exec(ctx, `UPDATE sessions SET last_seen_at = now() WHERE id = $1`, sess.ID); err != nil {
			return Session{}, Account{}, fmt.Errorf("touch session: %w", err)
		}
	}
	acc, err := GetAccount(ctx, s.pool, sess.AccountID)
	if err != nil {
		return Session{}, Account{}, err
	}
	return sess, acc, nil
}

// Logout deletes the session.
func (s *Service) Logout(ctx context.Context, sess Session, acc Account) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE id = $1`, sess.ID); err != nil {
			return fmt.Errorf("delete session: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "auth.logout", TargetType: "account", TargetID: acc.ID, TargetName: acc.Username,
		})
	})
}

// RevokeSessions deletes every session of an account except keepID.
func RevokeSessions(ctx context.Context, q db.Querier, accountID, keepID string) error {
	_, err := q.Exec(ctx, `DELETE FROM sessions WHERE account_id::text = $1 AND id::text <> $2`, accountID, keepID)
	if err != nil {
		return fmt.Errorf("revoke sessions: %w", err)
	}
	return nil
}

// promote moves a session to a new stage with a fresh token, so that a
// token observed before the second factor cannot be used afterwards.
func (s *Service) promote(ctx context.Context, tx pgx.Tx, sess Session, stage Stage) (string, Session, error) {
	tok, h, err := newToken()
	if err != nil {
		return "", Session{}, err
	}
	ttl := pendingTTL
	if stage == StageFull {
		ttl = s.Limits(ctx).SessionTTL
	}
	err = tx.QueryRow(ctx, `
UPDATE sessions SET token_hash = $2, stage = $3, last_seen_at = now(),
    expires_at = now() + make_interval(secs => $4)
WHERE id = $1 RETURNING expires_at`, sess.ID, h, string(stage), ttl.Seconds()).Scan(&sess.ExpiresAt)
	if err != nil {
		return "", Session{}, fmt.Errorf("promote session: %w", err)
	}
	sess.Stage = stage
	return tok, sess, nil
}

var totpCodeRe = regexp.MustCompile(`^\s*\d{3}\s?\d{3}\s*$`)

// VerifyMFA checks a TOTP or recovery code for a session at StageMFA.
// Wrong codes are counted per account apart from wrong passwords (see
// MFALockout): a right password does not clear them.
func (s *Service) VerifyMFA(ctx context.Context, sess Session, code string) (string, Session, error) {
	if sess.Stage != StageMFA {
		return "", Session{}, ErrWrongStage
	}
	var (
		token string
		out   Session
	)
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var (
			username    string
			sealed      []byte
			lastStep    int64
			mustChange  bool
			failures    int
			lockedUntil *time.Time
		)
		err := tx.QueryRow(ctx, `
SELECT username, totp_secret, totp_last_step, must_change_password, mfa_failures, locked_until
FROM accounts WHERE id = $1 FOR UPDATE`, sess.AccountID).Scan(&username, &sealed, &lastStep, &mustChange, &failures, &lockedUntil)
		if err != nil {
			return fmt.Errorf("load account: %w", err)
		}
		actx := withAccountActor(ctx, sess.AccountID, username)
		if lockedUntil != nil && lockedUntil.After(s.now()) {
			// Locked meanwhile (from another pending sign-in): this one
			// ends too, even with a right code.
			if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE id = $1`, sess.ID); err != nil {
				return fmt.Errorf("end locked session: %w", err)
			}
			if err := audit.Record(actx, tx, audit.Entry{
				Action: "auth.login", TargetType: "account", TargetID: sess.AccountID, TargetName: username,
				Outcome: audit.Failure, Details: map[string]string{"reason": "locked"},
			}); err != nil {
				return err
			}
			if err := tx.Commit(ctx); err != nil {
				return fmt.Errorf("commit locked mfa: %w", err)
			}
			return ErrTooManyCodes
		}
		method := "totp"
		ok := false
		if totpCodeRe.MatchString(code) {
			secret, err := s.box.Open(sealed, []byte(sess.AccountID))
			if err != nil {
				return fmt.Errorf("open totp secret: %w", err)
			}
			var step int64
			if step, ok = VerifyTOTP(secret, code, s.now(), lastStep); ok {
				if _, err := tx.Exec(ctx, `UPDATE accounts SET totp_last_step = $2 WHERE id = $1`, sess.AccountID, step); err != nil {
					return fmt.Errorf("store totp step: %w", err)
				}
			}
		} else {
			method = "recovery_code"
			tag, err := tx.Exec(ctx, `
UPDATE recovery_codes SET used_at = now()
WHERE account_id = $1 AND code_hash = $2 AND used_at IS NULL`, sess.AccountID, HashRecoveryCode(code))
			if err != nil {
				return fmt.Errorf("use recovery code: %w", err)
			}
			ok = tag.RowsAffected() == 1
		}
		if !ok {
			if err := s.countMFAFailure(ctx, tx, sess.AccountID, failures+1); err != nil {
				return err
			}
			details := map[string]string{"reason": "bad_" + method}
			ended := MFAEndsSession(failures + 1)
			if ended {
				// Too many wrong codes: this pending sign-in ends (the
				// lockout, if any, ends the other ones at their next code).
				if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE id = $1`, sess.ID); err != nil {
					return fmt.Errorf("end pending session: %w", err)
				}
				details["session"] = "ended"
			}
			if err := audit.Record(actx, tx, audit.Entry{
				Action: "auth.login", TargetType: "account", TargetID: sess.AccountID, TargetName: username,
				Outcome: audit.Failure, Details: details,
			}); err != nil {
				return err
			}
			if err := tx.Commit(ctx); err != nil {
				return fmt.Errorf("commit mfa failure: %w", err)
			}
			if ended {
				return ErrTooManyCodes
			}
			return ErrInvalidCode
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET failed_logins = 0, mfa_failures = 0 WHERE id = $1`, sess.AccountID); err != nil {
			return fmt.Errorf("reset failures: %w", err)
		}
		next := stageAfterMFA(mustChange)
		token, out, err = s.promote(ctx, tx, sess, next)
		if err != nil {
			return err
		}
		if next == StageFull {
			return s.loginSuccess(ctx, tx, sess.AccountID, username, method)
		}
		return nil
	})
	if err != nil {
		return "", Session{}, err
	}
	return token, out, nil
}

// countMFAFailure stores the failures-th wrong code in a row of an account
// and locks it when MFALockout says so.
func (s *Service) countMFAFailure(ctx context.Context, q db.Querier, id string, failures int) error {
	lock := MFALockout(failures, s.cfg.MaxFailures, s.cfg.LockoutDuration)
	_, err := q.Exec(ctx, `
UPDATE accounts SET mfa_failures = $2,
    locked_until = CASE WHEN $3::float8 > 0 THEN now() + make_interval(secs => $3::float8) ELSE locked_until END
WHERE id = $1`, id, failures, lock.Seconds())
	if err != nil {
		return fmt.Errorf("count mfa failure: %w", err)
	}
	return nil
}

// TOTPEnrollment is returned when enrollment starts. The secret is shown
// once, to be scanned or typed into an authenticator app.
type TOTPEnrollment struct {
	Secret string `json:"secret"`
	URI    string `json:"otpauth_uri"`
}

// BeginTOTP generates and stores (sealed) a new TOTP secret for an account
// that has none enrolled yet.
func (s *Service) BeginTOTP(ctx context.Context, acc Account) (TOTPEnrollment, error) {
	if acc.TOTPEnabled {
		return TOTPEnrollment{}, ErrTOTPEnabled
	}
	secret, err := NewTOTPSecret()
	if err != nil {
		return TOTPEnrollment{}, err
	}
	sealed, err := s.box.Seal(secret, []byte(acc.ID))
	if err != nil {
		return TOTPEnrollment{}, err
	}
	tag, err := s.pool.Exec(ctx, `
UPDATE accounts SET totp_secret = $2, totp_last_step = 0, updated_at = now()
WHERE id = $1 AND NOT totp_enabled`, acc.ID, sealed)
	if err != nil {
		return TOTPEnrollment{}, fmt.Errorf("store totp secret: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return TOTPEnrollment{}, ErrTOTPEnabled
	}
	issuer, label := TOTPIssuer, acc.Username
	switch o, err := org.Get(ctx, s.pool); {
	case err == nil:
		issuer, label = o.Name, acc.Username+"@"+o.ADDomain
	case !errors.Is(err, org.ErrNotConfigured):
		return TOTPEnrollment{}, err //nolint:wrapcheck // already wrapped.
	}
	return TOTPEnrollment{Secret: EncodeTOTPSecret(secret), URI: TOTPURI(issuer, label, secret)}, nil
}

// ConfirmTOTP verifies the first code from the authenticator, enables
// TOTP and returns fresh recovery codes (shown once, stored hashed). When
// the session was at StageEnroll it moves on; the new token is returned
// (empty if the session stage did not change).
func (s *Service) ConfirmTOTP(ctx context.Context, sess Session, acc Account, code string) ([]string, string, Session, error) {
	if acc.TOTPEnabled {
		return nil, "", Session{}, ErrTOTPEnabled
	}
	var (
		codes []string
		token string
		out   = sess
	)
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var sealed []byte
		var mustChange bool
		err := tx.QueryRow(ctx, `SELECT totp_secret, must_change_password FROM accounts WHERE id = $1 FOR UPDATE`, acc.ID).
			Scan(&sealed, &mustChange)
		if err != nil {
			return fmt.Errorf("load account: %w", err)
		}
		if sealed == nil {
			return ErrTOTPNotStarted
		}
		secret, err := s.box.Open(sealed, []byte(acc.ID))
		if err != nil {
			return fmt.Errorf("open totp secret: %w", err)
		}
		step, ok := VerifyTOTP(secret, code, s.now(), 0)
		if !ok {
			return ErrInvalidCode
		}
		if _, err := tx.Exec(ctx, `
UPDATE accounts SET totp_enabled = true, totp_last_step = $2, updated_at = now() WHERE id = $1`, acc.ID, step); err != nil {
			return fmt.Errorf("enable totp: %w", err)
		}
		codes, err = s.replaceRecoveryCodes(ctx, tx, acc.ID)
		if err != nil {
			return err
		}
		if err := audit.Record(ctx, tx, audit.Entry{
			Action: "auth.mfa.enroll", TargetType: "account", TargetID: acc.ID, TargetName: acc.Username,
			Before: map[string]bool{"totp_enabled": false}, After: map[string]bool{"totp_enabled": true},
		}); err != nil {
			return err
		}
		if sess.Stage == StageEnroll {
			next := stageAfterMFA(mustChange)
			token, out, err = s.promote(ctx, tx, sess, next)
			if err != nil {
				return err
			}
			if next == StageFull {
				return s.loginSuccess(ctx, tx, acc.ID, acc.Username, "totp")
			}
		}
		return nil
	})
	if err != nil {
		return nil, "", Session{}, err
	}
	return codes, token, out, nil
}

func (s *Service) replaceRecoveryCodes(ctx context.Context, tx pgx.Tx, accountID string) ([]string, error) {
	codes, err := NewRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE account_id = $1`, accountID); err != nil {
		return nil, fmt.Errorf("delete recovery codes: %w", err)
	}
	for _, c := range codes {
		if _, err := tx.Exec(ctx, `INSERT INTO recovery_codes (account_id, code_hash) VALUES ($1, $2)`, accountID, HashRecoveryCode(c)); err != nil {
			return nil, fmt.Errorf("store recovery code: %w", err)
		}
	}
	return codes, nil
}

// RegenerateRecoveryCodes replaces the recovery codes of a signed-in
// account that has TOTP enabled, once a current code (authenticator app
// or recovery code) proves the factor: an open session alone is not
// enough to take it over. ErrTooManyCodes: the caller ends the session.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, acc Account, current string) ([]string, error) {
	if !acc.TOTPEnabled {
		return nil, ErrTOTPNotStarted
	}
	if strings.TrimSpace(current) == "" {
		return nil, ErrInvalidCode
	}
	if _, err := s.VerifyAccountCode(ctx, acc.ID, current); err != nil {
		return nil, err
	}
	var codes []string
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		codes, err = s.replaceRecoveryCodes(ctx, tx, acc.ID)
		if err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "auth.mfa.recovery_codes", TargetType: "account", TargetID: acc.ID, TargetName: acc.Username,
		})
	})
	return codes, err
}

// RemainingRecoveryCodes counts unused recovery codes.
func (s *Service) RemainingRecoveryCodes(ctx context.Context, accountID string) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM recovery_codes WHERE account_id = $1 AND used_at IS NULL`, accountID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count recovery codes: %w", err)
	}
	return n, nil
}

// ChangePassword changes the signed-in account's own password after
// checking the current one, and signs out its other sessions. A session
// at StagePassword moves to StageFull; the new token is returned (empty
// if the stage did not change).
func (s *Service) ChangePassword(ctx context.Context, sess Session, acc Account, current, next string) (string, Session, error) {
	if sess.Stage != StagePassword && sess.Stage != StageFull {
		return "", Session{}, ErrWrongStage
	}
	var (
		token string
		out   = sess
	)
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var hash string
		if err := tx.QueryRow(ctx, `SELECT password_hash FROM accounts WHERE id = $1 FOR UPDATE`, acc.ID).Scan(&hash); err != nil {
			return fmt.Errorf("load account: %w", err)
		}
		ok, err := VerifyPassword(current, hash)
		if err != nil {
			return fmt.Errorf("verify password: %w", err)
		}
		if !ok {
			return ErrInvalidCredentials
		}
		if current == next {
			return &PolicyError{Problems: []PasswordProblem{"same_as_current"}}
		}
		if err := SetPassword(ctx, tx, acc.ID, acc.Username, next, false, s.cfg.MinPasswordLength); err != nil {
			return err
		}
		if err := RevokeSessions(ctx, tx, acc.ID, sess.ID); err != nil {
			return err
		}
		if err := audit.Record(ctx, tx, audit.Entry{
			Action: "auth.password.change", TargetType: "account", TargetID: acc.ID, TargetName: acc.Username,
		}); err != nil {
			return err
		}
		if sess.Stage == StagePassword {
			token, out, err = s.promote(ctx, tx, sess, StageFull)
			if err != nil {
				return err
			}
			return s.loginSuccess(ctx, tx, acc.ID, acc.Username, "password")
		}
		return nil
	})
	if err != nil {
		return "", Session{}, err
	}
	return token, out, nil
}

// PurgeExpiredSessions deletes expired and idle sessions.
func (s *Service) PurgeExpiredSessions(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
DELETE FROM sessions
WHERE expires_at < now()
   OR (stage = 'full' AND last_seen_at < now() - make_interval(secs => $1))`, s.Limits(ctx).IdleTimeout.Seconds())
	if err != nil {
		return 0, fmt.Errorf("purge sessions: %w", err)
	}
	return tag.RowsAffected(), nil
}

// orgAlias turns login@<AD domain>, login@<mail domain> and NETBIOS\login
// into login when the domain is the organisation's. ok is false for any
// other form, or before the organisation is configured.
func orgAlias(ctx context.Context, q pgx.Tx, username string) (string, bool, error) {
	var short, domain, netbios string
	if i := strings.LastIndexByte(username, '@'); i > 0 && i < len(username)-1 {
		short, domain = username[:i], username[i+1:]
	} else if i := strings.IndexByte(username, '\\'); i > 0 && i < len(username)-1 {
		netbios, short = username[:i], username[i+1:]
	} else {
		return "", false, nil
	}
	var ok bool
	err := q.QueryRow(ctx, `
SELECT EXISTS (SELECT 1 FROM organization
WHERE ($1 <> '' AND (lower(ad_domain) = $1 OR lower(mail_domain) = $1))
   OR ($2 <> '' AND lower(netbios_name) = $2))`, domain, netbios).Scan(&ok)
	if err != nil {
		return "", false, fmt.Errorf("check login domain: %w", err)
	}
	return short, ok, nil
}
