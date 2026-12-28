package sso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/secretbox"
)

// Directory is what the SSO needs from the directory service.
type Directory interface {
	// FindUser returns the account a person signs in with (login, UPN or
	// e-mail address); directory.ErrNotFound for none, several, or the
	// accounts LibreDS does not let sign in.
	FindUser(ctx context.Context, name string) (directory.User, error)
	User(ctx context.Context, id string) (directory.User, error)
	CheckPassword(ctx context.Context, u directory.User, password string) (bool, error)
	// CheckTemporaryPassword checks a password the user must change.
	CheckTemporaryPassword(ctx context.Context, u directory.User, password string) (bool, error)
	// ChangeOwnPassword changes the user's password, knowing the current
	// one (directory.ErrInvalidCredentials when it is wrong).
	ChangeOwnPassword(ctx context.Context, u directory.User, current, next string) error
	// UserGroups returns the groups of a user, nested ones included.
	UserGroups(ctx context.Context, u directory.User) ([]directory.Group, error)
	// OUs lists the organisational units (service OUs).
	OUs(ctx context.Context) ([]directory.OU, error)
	// Users lists the accounts (signed out when their OU becomes a
	// service OU).
	Users(ctx context.Context) ([]directory.User, error)
}

// Errors.
var (
	ErrNotFound    = errors.New("sso: not found")
	ErrNotEnabled  = errors.New("sso: single sign-on is not enabled")
	ErrUnavailable = ErrHydraUnavailable
)

// FieldErrors maps an input field to a validation code.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

func (f FieldErrors) err() error {
	if len(f) == 0 {
		return nil
	}
	return f
}

// Service manages the SSO settings, the applications and the sign-in
// sessions of directory users.
type Service struct {
	pool   *pgxpool.Pool
	box    *secretbox.Box
	runner *Runner
	dir    Directory
	log    *slog.Logger
	now    func() time.Time
	// admin replaces the runner's Hydra client (tests).
	admin *Admin
	// linked gives the second factor of console administrators mirrored
	// in the directory (nil: none).
	linked LinkedMFA
	// krbDir manages the Kerberos service account (nil: no directory).
	krbDir func(ctx context.Context) (KerberosDirectory, error)
	// krbNames: the other names the single sign-on answers on.
	krbNames func(ctx context.Context) ([]string, error)
	krb      kerberosCache
	// challenges: when each login request was first seen (prompt=login).
	challenges challengeTimes
	// svcOUs: the DNs of the service OUs.
	svcOUs serviceOUCache
	// certVerify names the account of a sign-in certificate (nil: no
	// certificate sign-in).
	certVerify CertificateVerifier
	// caPending: the conditional access results of the login requests
	// answered, recorded with the application access at consent.
	caPending caChallenges
	// samlKeys: the signing key of the SAML identity provider.
	samlKeys samlKeyCache

	syncMu sync.Mutex
}

// New returns a Service. runner is nil where Hydra does not run (replica
// consoles): the settings and applications are then read-only data.
func New(pool *pgxpool.Pool, box *secretbox.Box, runner *Runner, dir Directory, log *slog.Logger) *Service {
	return &Service{pool: pool, box: box, runner: runner, dir: dir, log: log, now: time.Now}
}

// LinkedMFA is the second factor of the console account a directory
// account mirrors (auth.Service).
type LinkedMFA interface {
	LinkedMFA(ctx context.Context, directoryGUID string) (linked bool, recoveryCodes int, err error)
	VerifyLinkedCode(ctx context.Context, directoryGUID, code string) (string, error)
}

// SetLinkedMFA lets a console administrator mirrored in the directory
// sign in with the authenticator app of the console.
func (s *Service) SetLinkedMFA(l LinkedMFA) { s.linked = l }

func (s *Service) hydra() (*Admin, error) {
	if s.admin != nil {
		return s.admin, nil
	}
	if s.runner == nil || !s.runner.Ready() {
		return nil, ErrHydraUnavailable
	}
	return s.runner.Admin(), nil
}

// ------------------------------------------------------------ settings

// Settings are the SSO settings and the state of Hydra.
type Settings struct {
	Enabled      bool   `json:"enabled"`
	Issuer       string `json:"issuer"`
	RequireMFA   bool   `json:"require_mfa"`
	SessionHours int    `json:"session_hours"`
	// ServiceOUs are the GUIDs of the OUs of service accounts: their
	// members (sub-OUs included) never sign in to the single sign-on.
	ServiceOUs []string `json:"service_ous"`
	// Passkeys: users may register passkeys and sign in with them.
	Passkeys  bool      `json:"passkeys"`
	UpdatedAt time.Time `json:"updated_at"`
	// Installed: the libreds-hydra package is present.
	Installed bool `json:"installed"`
	// Running: Hydra answers.
	Running bool `json:"running"`
}

// SettingsUpdate changes the settings; nil fields are kept.
type SettingsUpdate struct {
	Enabled      *bool     `json:"enabled"`
	Issuer       *string   `json:"issuer"`
	RequireMFA   *bool     `json:"require_mfa"`
	SessionHours *int      `json:"session_hours"`
	ServiceOUs   *[]string `json:"service_ous"`
	Passkeys     *bool     `json:"passkeys"`
}

type secrets struct {
	System []string `json:"system"`
	Cookie []string `json:"cookie"`
}

type settingsRow struct {
	Settings
	sealed []byte
}

func (s *Service) loadSettings(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, lock bool) (settingsRow, error) {
	var r settingsRow
	sql := `SELECT enabled, issuer, require_mfa, session_hours, service_ous, passkeys, updated_at, secrets FROM sso_settings`
	if lock {
		sql += ` FOR UPDATE`
	}
	err := q.QueryRow(ctx, sql).Scan(&r.Enabled, &r.Issuer, &r.RequireMFA, &r.SessionHours, &r.ServiceOUs, &r.Passkeys, &r.UpdatedAt, &r.sealed)
	if err != nil {
		return settingsRow{}, fmt.Errorf("load sso settings: %w", err)
	}
	return r, nil
}

func (s *Service) status(st Settings) Settings {
	if s.runner != nil {
		st.Installed = s.runner.Installed()
		st.Running = s.runner.Ready()
	}
	if s.admin != nil {
		st.Installed, st.Running = true, true
	}
	return st
}

// Settings returns the SSO settings.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	r, err := s.loadSettings(ctx, s.pool, false)
	if err != nil {
		return Settings{}, err
	}
	return s.status(r.Settings), nil
}

// NormalizeIssuer checks an issuer: https://host[:port], without path.
func NormalizeIssuer(v string) (string, bool) {
	v = strings.TrimSuffix(strings.TrimSpace(v), "/")
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	host := u.Hostname()
	if host == "" || strings.ContainsAny(host, " _") {
		return "", false
	}
	return "https://" + strings.ToLower(u.Host), true
}

// UpdateSettings changes the settings and restarts Hydra if needed.
func (s *Service) UpdateSettings(ctx context.Context, in SettingsUpdate) (Settings, error) {
	fe := FieldErrors{}
	if in.Issuer != nil {
		if *in.Issuer == "" {
			// allowed while disabled; checked below
		} else if v, ok := NormalizeIssuer(*in.Issuer); ok {
			in.Issuer = &v
		} else {
			fe["issuer"] = "invalid"
		}
	}
	if in.SessionHours != nil && (*in.SessionHours < 1 || *in.SessionHours > 720) {
		fe["session_hours"] = "invalid"
	}
	if err := fe.err(); err != nil {
		return Settings{}, err
	}
	if in.ServiceOUs != nil {
		ids, err := s.normalizeServiceOUs(ctx, *in.ServiceOUs)
		if err != nil {
			return Settings{}, err
		}
		in.ServiceOUs = &ids
	}
	var after Settings
	var added []string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := s.loadSettings(ctx, tx, true)
		if err != nil {
			return err
		}
		next := before
		if in.Enabled != nil {
			next.Enabled = *in.Enabled
		}
		if in.Issuer != nil {
			next.Issuer = *in.Issuer
		}
		if in.RequireMFA != nil {
			next.RequireMFA = *in.RequireMFA
		}
		if in.SessionHours != nil {
			next.SessionHours = *in.SessionHours
		}
		if in.Passkeys != nil {
			next.Passkeys = *in.Passkeys
		}
		if in.ServiceOUs != nil {
			next.ServiceOUs = *in.ServiceOUs
			for _, id := range next.ServiceOUs {
				if !slices.Contains(before.ServiceOUs, id) {
					added = append(added, id)
				}
			}
		}
		if next.Enabled && next.Issuer == "" {
			return FieldErrors{"issuer": "required"}
		}
		if next.Enabled && next.sealed == nil {
			sec := secrets{System: []string{randomToken(48)}, Cookie: []string{randomToken(48)}}
			b, err := json.Marshal(sec)
			if err != nil {
				return fmt.Errorf("encode sso secrets: %w", err)
			}
			if next.sealed, err = s.box.Seal(b, []byte("sso.secrets")); err != nil {
				return fmt.Errorf("seal sso secrets: %w", err)
			}
		}
		if err := tx.QueryRow(ctx, `
UPDATE sso_settings SET enabled = $1, issuer = $2, require_mfa = $3, session_hours = $4, secrets = $5, service_ous = $6,
       passkeys = $7, updated_at = now()
RETURNING updated_at`, next.Enabled, next.Issuer, next.RequireMFA, next.SessionHours, next.sealed, next.ServiceOUs, next.Passkeys).Scan(&next.UpdatedAt); err != nil {
			return fmt.Errorf("update sso settings: %w", err)
		}
		after = next.Settings
		return audit.Record(ctx, tx, audit.Entry{
			Action: "sso.settings", TargetType: "sso", TargetName: "SSO",
			Before: before.Settings, After: after,
		})
	})
	if err != nil {
		return Settings{}, err //nolint:wrapcheck // wrapped above.
	}
	if err := s.Start(ctx); err != nil {
		s.log.Warn("sso: apply settings", "err", err)
	}
	s.revokeServiceOUs(ctx, added)
	return s.status(after), nil
}

// Start gives Hydra its configuration from the settings (or stops it
// when the SSO is disabled).
func (s *Service) Start(ctx context.Context) error {
	if s.runner == nil {
		return nil
	}
	r, err := s.loadSettings(ctx, s.pool, false)
	if err != nil {
		return err
	}
	if !r.Enabled || r.Issuer == "" || r.sealed == nil {
		s.runner.Apply(nil)
		return nil
	}
	plain, err := s.box.Open(r.sealed, []byte("sso.secrets"))
	if err != nil {
		return fmt.Errorf("open sso secrets: %w", err)
	}
	var sec secrets
	if err := json.Unmarshal(plain, &sec); err != nil {
		return fmt.Errorf("decode sso secrets: %w", err)
	}
	schema := s.runner.Schema
	if schema == "" {
		schema = Schema
	}
	if _, err := s.pool.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS `+pgx.Identifier{schema}.Sanitize()); err != nil {
		return fmt.Errorf("create schema %s: %w", schema, err)
	}
	s.runner.Apply(&RunConfig{Issuer: r.Issuer, SystemSecrets: sec.System, CookieSecrets: sec.Cookie})
	return nil
}

// enabled returns the settings when the SSO is on.
func (s *Service) enabled(ctx context.Context) (Settings, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return Settings{}, err
	}
	if !st.Enabled {
		return Settings{}, ErrNotEnabled
	}
	return st, nil
}

// ------------------------------------------------------------ helpers

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func randomToken(n int) string {
	var b strings.Builder
	limit := big.NewInt(int64(len(base62)))
	for range n {
		i, err := rand.Int(rand.Reader, limit)
		if err != nil {
			panic(fmt.Sprintf("crypto/rand: %v", err))
		}
		b.WriteByte(base62[i.Int64()])
	}
	return b.String()
}

func hashSecret(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// loopback reports whether a host is the local machine (http:// allowed
// for development).
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
