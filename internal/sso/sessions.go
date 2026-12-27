package sso

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// SessionCookie is the cookie of a directory user's sign-in session.
const SessionCookie = "libreds_sso"

// Session stages.
const (
	StageMFA      = "mfa"
	StageEnroll   = "enroll"
	StagePassword = "password"
	StageFull     = "full"
	// StageSetup: see tap.go.
)

// Authentication methods (OpenID Connect amr values).
const (
	MethodPassword = "pwd"
	MethodOTP      = "otp"
	MethodRecovery = "recovery"
)

// ErrSessionInvalid means no session, an expired or a revoked one.
var ErrSessionInvalid = errors.New("sso: session invalid")

const (
	sessionPrefix = "lds_ses_"
	sessionIDLen  = 12
	sessionSecLen = 32
	// A session not fully signed in lasts a quarter of an hour.
	partialTTL = 15 * time.Minute
)

// UserSession is a sign-in session of a directory user.
type UserSession struct {
	ID         string    `json:"id"`
	UserID     string    `json:"user_id"`
	Login      string    `json:"login"`
	Stage      string    `json:"stage"`
	Methods    []string  `json:"methods"`
	Apps       []string  `json:"apps"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
	// Current marks the session of the request.
	Current  bool   `json:"current"`
	hydraSID string `json:"-"`
	// token is the new cookie value after a change of stage.
	token string
}

// Token returns the session's new cookie value when its stage changed
// during the request (the former value no longer works), else "".
func (u *UserSession) Token() string { return u.token }

const sessionCols = `id, user_id::text, user_login, stage, methods, apps, created_at, last_seen_at, expires_at, ip, user_agent, hydra_sid`

func scanSession(row pgx.Row) (UserSession, error) {
	var u UserSession
	err := row.Scan(&u.ID, &u.UserID, &u.Login, &u.Stage, &u.Methods, &u.Apps, &u.CreatedAt, &u.LastSeenAt, &u.ExpiresAt, &u.IP, &u.UserAgent, &u.hydraSID)
	return u, err //nolint:wrapcheck // wrapped by callers.
}

func parseSessionToken(v string) (id, secret string, ok bool) {
	rest, found := strings.CutPrefix(v, sessionPrefix)
	if !found {
		return "", "", false
	}
	id, secret, found = strings.Cut(rest, "_")
	if !found || len(id) != sessionIDLen || len(secret) != sessionSecLen {
		return "", "", false
	}
	return id, secret, true
}

// newSession opens a session after the password (or a Kerberos ticket)
// was checked.
func (s *Service) newSession(ctx context.Context, u directory.User, stage string, ip, ua, method string) (string, UserSession, error) {
	id, secret := randomToken(sessionIDLen), randomToken(sessionSecLen)
	ttl := partialTTL
	if stage == StageFull {
		st, err := s.Settings(ctx)
		if err != nil {
			return "", UserSession{}, err
		}
		ttl = time.Duration(st.SessionHours) * time.Hour
	}
	if len(ua) > 300 {
		ua = ua[:300]
	}
	sess, err := scanSession(s.pool.QueryRow(ctx, `
INSERT INTO user_sessions (id, secret_hash, user_id, user_login, stage, methods, expires_at, ip, user_agent)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING `+sessionCols, id, hashSecret(secret), u.GUID, u.Login, stage, []string{method}, s.now().Add(ttl), ip, ua))
	if err != nil {
		return "", UserSession{}, fmt.Errorf("create user session: %w", err)
	}
	return sessionPrefix + id + "_" + secret, sess, nil
}

// Authenticate returns the session of a cookie value.
func (s *Service) Authenticate(ctx context.Context, token string) (UserSession, error) {
	id, secret, ok := parseSessionToken(token)
	if !ok {
		return UserSession{}, ErrSessionInvalid
	}
	var hash []byte
	row := s.pool.QueryRow(ctx, `SELECT `+sessionCols+`, secret_hash FROM user_sessions WHERE id = $1`, id)
	var sess UserSession
	err := row.Scan(&sess.ID, &sess.UserID, &sess.Login, &sess.Stage, &sess.Methods, &sess.Apps, &sess.CreatedAt, &sess.LastSeenAt,
		&sess.ExpiresAt, &sess.IP, &sess.UserAgent, &sess.hydraSID, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return UserSession{}, ErrSessionInvalid
	}
	if err != nil {
		return UserSession{}, fmt.Errorf("load user session: %w", err)
	}
	if subtle.ConstantTimeCompare(hash, hashSecret(secret)) != 1 || !s.now().Before(sess.ExpiresAt) {
		return UserSession{}, ErrSessionInvalid
	}
	if s.now().Sub(sess.LastSeenAt) > time.Minute {
		if _, err := s.pool.Exec(ctx, `UPDATE user_sessions SET last_seen_at = now() WHERE id = $1`, id); err != nil {
			s.log.Warn("sso: touch session", "err", err)
		}
	}
	sess.Current = true
	return sess, nil
}

// setStage moves a session to its next stage, adding a method; a session
// that becomes full gets the configured lifetime.
func (s *Service) setStage(ctx context.Context, sess *UserSession, stage, method string) error {
	if method != "" && !slices.Contains(sess.Methods, method) {
		sess.Methods = append(sess.Methods, method)
	}
	exp := sess.ExpiresAt
	if stage == StageFull && sess.Stage != StageFull {
		st, err := s.Settings(ctx)
		if err != nil {
			return err
		}
		exp = s.now().Add(time.Duration(st.SessionHours) * time.Hour)
	}
	// A new stage gets a new secret: a cookie value planted or seen before
	// the password, the second factor or the enrollment is worth nothing
	// after them (session fixation).
	if stage != sess.Stage {
		secret := randomToken(sessionSecLen)
		if _, err := s.pool.Exec(ctx, `UPDATE user_sessions SET stage = $2, methods = $3, expires_at = $4, secret_hash = $5 WHERE id = $1`,
			sess.ID, stage, sess.Methods, exp, hashSecret(secret)); err != nil {
			return fmt.Errorf("update user session: %w", err)
		}
		sess.token = sessionPrefix + sess.ID + "_" + secret
	} else if _, err := s.pool.Exec(ctx, `UPDATE user_sessions SET methods = $2, expires_at = $3 WHERE id = $1`,
		sess.ID, sess.Methods, exp); err != nil {
		return fmt.Errorf("update user session: %w", err)
	}
	sess.Stage, sess.ExpiresAt = stage, exp
	return nil
}

// Sessions lists the open sessions of a user.
func (s *Service) Sessions(ctx context.Context, userID string) ([]UserSession, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+sessionCols+` FROM user_sessions
WHERE user_id = $1 AND stage = 'full' AND expires_at > now() ORDER BY last_seen_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("list user sessions: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (UserSession, error) { return scanSession(r) })
	if err != nil {
		return nil, fmt.Errorf("list user sessions: %w", err)
	}
	return out, nil
}

// EndSession closes a session (sign-out) and the matching Hydra session.
func (s *Service) EndSession(ctx context.Context, sess UserSession) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM user_sessions WHERE id = $1`, sess.ID); err != nil {
		return fmt.Errorf("end user session: %w", err)
	}
	s.revokeHydraSession(ctx, sess.hydraSID)
	return nil
}

// DropSession forgets a session replaced by a new sign-in in the same
// browser (an application asked to sign in again), keeping its Hydra
// session: the pending request of the application goes on with the new
// one.
func (s *Service) DropSession(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM user_sessions WHERE id = $1`, id); err != nil {
		return fmt.Errorf("drop user session: %w", err)
	}
	return nil
}

func (s *Service) revokeHydraSession(ctx context.Context, sid string) {
	if sid == "" {
		return
	}
	if h, err := s.hydra(); err == nil {
		if err := h.RevokeLoginSessions(ctx, "", sid); err != nil {
			s.log.Warn("sso: end Hydra session", "err", err)
		}
	}
}

// RevokeSession closes one session of a user (from Mon espace).
func (s *Service) RevokeSession(ctx context.Context, userID, id string) error {
	sess, err := scanSession(s.pool.QueryRow(ctx, `DELETE FROM user_sessions WHERE id = $1 AND user_id = $2 RETURNING `+sessionCols, id, userID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("revoke user session: %w", err)
	}
	s.revokeHydraSession(ctx, sess.hydraSID)
	return audit.Record(ctx, s.pool, audit.Entry{
		Action: "sso.session.revoke", TargetType: "user", TargetID: userID, TargetName: sess.Login,
		Details: map[string]string{"session": id},
	})
}

// RevokeOthers closes every session of a user but keep.
func (s *Service) RevokeOthers(ctx context.Context, userID, keep string) (int, error) {
	rows, err := s.pool.Query(ctx, `DELETE FROM user_sessions WHERE user_id = $1 AND id <> $2 RETURNING hydra_sid`, userID, keep)
	if err != nil {
		return 0, fmt.Errorf("revoke user sessions: %w", err)
	}
	sids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("revoke user sessions: %w", err)
	}
	for _, sid := range sids {
		s.revokeHydraSession(ctx, sid)
	}
	return len(sids), nil
}

// RevokeUser ends everything a user is signed in to: LibreDS sessions,
// Hydra sessions and the applications' tokens (departure, password reset
// by an administrator, disabled account).
func (s *Service) RevokeUser(ctx context.Context, u directory.User) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM user_sessions WHERE user_id = $1`, u.GUID)
	if err != nil {
		return 0, fmt.Errorf("revoke user sessions: %w", err)
	}
	if h, err := s.hydra(); err == nil {
		if err := h.RevokeLoginSessions(ctx, u.GUID, ""); err != nil {
			s.log.Warn("sso: revoke Hydra sessions", "user", u.Login, "err", err)
		}
		if err := h.RevokeConsents(ctx, u.GUID, ""); err != nil {
			s.log.Warn("sso: revoke tokens", "user", u.Login, "err", err)
		}
	}
	return int(tag.RowsAffected()), nil
}

// PurgeSessions removes expired sessions.
func (s *Service) PurgeSessions(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM user_sessions WHERE expires_at < now()`)
	if err != nil {
		return 0, fmt.Errorf("purge user sessions: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM webauthn_ceremonies WHERE expires_at < now()`); err != nil {
		return tag.RowsAffected(), fmt.Errorf("purge passkey requests: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM temporary_access_passes WHERE expires_at < now()`); err != nil {
		return tag.RowsAffected(), fmt.Errorf("purge temporary access passes: %w", err)
	}
	if err := s.PurgeSAML(ctx); err != nil {
		return tag.RowsAffected(), err
	}
	return tag.RowsAffected(), nil
}
