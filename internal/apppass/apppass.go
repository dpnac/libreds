// Package apppass manages application passwords and the servers allowed to
// check them (auth clients), and decides whether a login presented to a
// mail server is valid.
//
// An application password is a secondary, revocable password a directory
// user gives to one application that cannot do MFA or SSO. It is stored in
// LibreDS only (never in Samba), so it cannot open a workstation session
// nor obtain a Kerberos ticket. Its format makes it recognisable:
//
//	lds_app_<id>_<secret>
//
// so a check never falls back to the directory with it: a revoked
// application password retried by a client cannot lock the user's
// directory account.
package apppass

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/directory"
)

// Prefixes of the secrets this package issues.
const (
	PasswordPrefix = "lds_app_" //nolint:gosec // G101: a public prefix, not a credential.
	ClientPrefix   = "lds_svc_"
)

const (
	idLen     = 8
	secretLen = 24
	base62    = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	// MaxPerUser bounds the application passwords of one user.
	MaxPerUser = 25
	// MaxNameLen bounds names (characters).
	MaxNameLen = 64
)

// Usages an application password or an auth client can be limited to.
const (
	UsageIMAP = "imap"
	UsagePOP3 = "pop3"
	UsageSMTP = "smtp"
	UsageDAV  = "dav"
)

// Usages lists every usage, in display order.
var Usages = []string{UsageIMAP, UsageSMTP, UsagePOP3, UsageDAV}

// Errors.
var (
	ErrNotFound = errors.New("apppass: not found")
	ErrTooMany  = errors.New("apppass: too many application passwords for this user")
	ErrExists   = errors.New("apppass: name already used")
	// ErrInvalidToken: an auth client token that is malformed, unknown
	// or does not match.
	ErrInvalidToken = errors.New("apppass: invalid client token")
)

// FieldErrors maps an input field to a validation code.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

// Audit target types.
const (
	TargetAppPassword = "app_password"
	TargetAuthClient  = "auth_client"
)

// Password is an application password, without its secret.
type Password struct {
	ID              string     `json:"id"`
	UserID          string     `json:"user_id"`
	UserLogin       string     `json:"user_login"`
	Name            string     `json:"name"`
	Usages          []string   `json:"usages"`
	AllowedNetworks []string   `json:"allowed_networks"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	CreatedBy       string     `json:"created_by"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
	LastUsedIP      string     `json:"last_used_ip,omitempty"`
	LastUsedService string     `json:"last_used_service,omitempty"`
}

// Client is a server allowed to check credentials, without its token.
type Client struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	Usages            []string   `json:"usages"`
	DirectoryPassword bool       `json:"directory_password"`
	CreatedAt         time.Time  `json:"created_at"`
	CreatedBy         string     `json:"created_by"`
	LastUsedAt        *time.Time `json:"last_used_at,omitempty"`
	LastUsedIP        string     `json:"last_used_ip,omitempty"`
}

// Store persists application passwords and auth clients.
type Store struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// New returns a Store.
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool, now: time.Now}
}

// ------------------------------------------------------------ secrets

func randomString(n int) (string, error) {
	var b strings.Builder
	max := big.NewInt(int64(len(base62)))
	for range n {
		i, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("random: %w", err)
		}
		b.WriteByte(base62[i.Int64()])
	}
	return b.String(), nil
}

func hashSecret(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// newSecret returns an id, the full token to show once and the hash to
// store.
func newSecret(prefix string) (id, token string, hash []byte, err error) {
	if id, err = randomString(idLen); err != nil {
		return "", "", nil, err
	}
	secret, err := randomString(secretLen)
	if err != nil {
		return "", "", nil, err
	}
	return id, prefix + id + "_" + secret, hashSecret(secret), nil
}

// parseToken splits prefix<id>_<secret>. ok is false when the value does
// not have the shape of a token issued with that prefix.
func parseToken(prefix, v string) (id, secret string, ok bool) {
	rest, found := strings.CutPrefix(v, prefix)
	if !found {
		return "", "", false
	}
	id, secret, found = strings.Cut(rest, "_")
	if !found || len(id) != idLen || len(secret) != secretLen || !isBase62(id) || !isBase62(secret) {
		return "", "", false
	}
	return id, secret, true
}

func isBase62(s string) bool {
	for i := range len(s) {
		if !strings.ContainsRune(base62, rune(s[i])) {
			return false
		}
	}
	return true
}

// LooksLikePassword reports whether v has the application password prefix
// (a malformed one included): such a value is never checked against the
// directory.
// The test ignores case and surrounding spaces: a mistyped application
// password ("Lds_app_…" after a phone's auto-capitalisation) must still
// never be sent to the directory as a directory password.
func LooksLikePassword(v string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), PasswordPrefix)
}

// ------------------------------------------------------------ validation

func cleanName(name string, fe FieldErrors) string {
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		fe["name"] = "required"
	case utf8.RuneCountInString(name) > MaxNameLen:
		fe["name"] = "too_long"
	case strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		fe["name"] = "invalid"
	}
	return name
}

func cleanUsages(us []string, fe FieldErrors) []string {
	var out []string
	for _, u := range us {
		u = strings.ToLower(strings.TrimSpace(u))
		if !slices.Contains(Usages, u) {
			fe["usages"] = "invalid"
			return nil
		}
		if !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	if len(out) == 0 {
		fe["usages"] = "required"
	}
	slices.SortFunc(out, func(a, b string) int { return slices.Index(Usages, a) - slices.Index(Usages, b) })
	return out
}

func cleanNetworks(ns []string, fe FieldErrors) []string {
	out := []string{}
	for _, n := range ns {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		var p netip.Prefix
		var err error
		if strings.Contains(n, "/") {
			p, err = netip.ParsePrefix(n)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(n); err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil {
			fe["allowed_networks"] = "invalid"
			return nil
		}
		s := p.Masked().String()
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if len(out) > 32 {
		fe["allowed_networks"] = "too_many"
	}
	return out
}

func allowedFrom(networks []string, ip string) bool {
	if len(networks) == 0 {
		return true
	}
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, n := range networks {
		if p, err := netip.ParsePrefix(n); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------ passwords

// NewPassword is the input of Create.
type NewPassword struct {
	Name            string   `json:"name"`
	Usages          []string `json:"usages"`
	AllowedNetworks []string `json:"allowed_networks"`
	// ExpiresInDays is 0 for no expiry, at most 730.
	ExpiresInDays int `json:"expires_in_days"`
}

//nolint:gosec // G101: column names, not a credential.
const passwordCols = `id, user_id::text, user_login, name, usages, allowed_networks, expires_at,
created_at, created_by, last_used_at, last_used_ip, last_used_service`

func scanPassword(row pgx.Row) (Password, error) {
	var p Password
	err := row.Scan(&p.ID, &p.UserID, &p.UserLogin, &p.Name, &p.Usages, &p.AllowedNetworks, &p.ExpiresAt,
		&p.CreatedAt, &p.CreatedBy, &p.LastUsedAt, &p.LastUsedIP, &p.LastUsedService)
	return p, err //nolint:wrapcheck // wrapped by callers.
}

// Create issues an application password for user and returns it with the
// secret, shown once.
func (s *Store) Create(ctx context.Context, user directory.User, in NewPassword) (Password, string, error) {
	fe := FieldErrors{}
	name := cleanName(in.Name, fe)
	usages := cleanUsages(in.Usages, fe)
	nets := cleanNetworks(in.AllowedNetworks, fe)
	if in.ExpiresInDays < 0 || in.ExpiresInDays > 730 {
		fe["expires_in_days"] = "invalid"
	}
	if len(fe) > 0 {
		return Password{}, "", fe
	}
	var expires *time.Time
	if in.ExpiresInDays > 0 {
		t := s.now().Add(time.Duration(in.ExpiresInDays) * 24 * time.Hour)
		expires = &t
	}
	id, token, hash, err := newSecret(PasswordPrefix)
	if err != nil {
		return Password{}, "", err
	}
	actor := audit.ActorFrom(ctx)
	var p Password
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		// Serialise creations for this user to enforce the limits.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('app_passwords:' || $1))`, user.GUID); err != nil {
			return fmt.Errorf("lock: %w", err)
		}
		var n int
		var dup bool
		if err := tx.QueryRow(ctx, `SELECT count(*), coalesce(bool_or(lower(name) = lower($2)), false)
FROM app_passwords WHERE user_id = $1`, user.GUID, name).Scan(&n, &dup); err != nil {
			return fmt.Errorf("count: %w", err)
		}
		if dup {
			return ErrExists
		}
		if n >= MaxPerUser {
			return ErrTooMany
		}
		row := tx.QueryRow(ctx, `
INSERT INTO app_passwords (id, user_id, user_login, name, secret_hash, usages, allowed_networks, expires_at, created_by)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING `+passwordCols, id, user.GUID, user.Login, name, hash, usages, nets, expires, actor.Name)
		if p, err = scanPassword(row); err != nil {
			return fmt.Errorf("insert: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "app_passwords.create", TargetType: TargetAppPassword, TargetID: p.ID,
			TargetName: user.Login + " · " + p.Name, After: p,
		})
	})
	if err != nil {
		return Password{}, "", err //nolint:wrapcheck // sentinel errors and wrapped ones.
	}
	return p, token, nil
}

// List returns the application passwords of a user, or of every user when
// userID is empty, newest first.
func (s *Store) List(ctx context.Context, userID string) ([]Password, error) {
	q := `SELECT ` + passwordCols + ` FROM app_passwords`
	args := []any{}
	if userID != "" {
		q += ` WHERE user_id::text = $1`
		args = append(args, strings.ToLower(userID))
	}
	rows, err := s.pool.Query(ctx, q+` ORDER BY created_at DESC, id`, args...)
	if err != nil {
		return nil, fmt.Errorf("list app passwords: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Password, error) { return scanPassword(r) })
	if err != nil {
		return nil, fmt.Errorf("list app passwords: %w", err)
	}
	return out, nil
}

// Revoke deletes one application password of a user.
func (s *Store) Revoke(ctx context.Context, userID, id string) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		p, err := scanPassword(tx.QueryRow(ctx, `DELETE FROM app_passwords WHERE id = $1 AND user_id::text = $2 RETURNING `+passwordCols,
			id, strings.ToLower(userID)))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("revoke app password: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "app_passwords.revoke", TargetType: TargetAppPassword, TargetID: p.ID,
			TargetName: p.UserLogin + " · " + p.Name, Before: p,
		})
	})
}

// RevokeUser deletes every application password of a user (departure,
// deletion) and returns how many there were.
func (s *Store) RevokeUser(ctx context.Context, user directory.User) (int, error) {
	n := 0
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		// Same lock as Create: a creation running during a departure
		// cannot survive it.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('app_passwords:' || $1))`, user.GUID); err != nil {
			return fmt.Errorf("lock: %w", err)
		}
		rows, err := tx.Query(ctx, `DELETE FROM app_passwords WHERE user_id::text = $1 RETURNING `+passwordCols, strings.ToLower(user.GUID))
		if err != nil {
			return fmt.Errorf("revoke app passwords: %w", err)
		}
		gone, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Password, error) { return scanPassword(r) })
		if err != nil {
			return fmt.Errorf("revoke app passwords: %w", err)
		}
		n = len(gone)
		if n == 0 {
			return nil
		}
		names := make([]string, 0, n)
		for _, p := range gone {
			names = append(names, p.Name)
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "app_passwords.revoke_all", TargetType: "user", TargetID: user.GUID, TargetName: user.Login,
			Details: map[string]any{"revoked": names},
		})
	})
	return n, err //nolint:wrapcheck // wrapped inside.
}

// ------------------------------------------------------------ auth clients

// NewClient is the input of CreateClient.
type NewClient struct {
	Name              string   `json:"name"`
	Usages            []string `json:"usages"`
	DirectoryPassword bool     `json:"directory_password"`
}

// ClientUpdate changes an auth client; nil fields are left unchanged.
type ClientUpdate struct {
	Name              *string  `json:"name"`
	Usages            []string `json:"usages"`
	DirectoryPassword *bool    `json:"directory_password"`
}

const clientCols = `id, name, usages, directory_password, created_at, created_by, last_used_at, last_used_ip`

func scanClient(row pgx.Row) (Client, error) {
	var c Client
	err := row.Scan(&c.ID, &c.Name, &c.Usages, &c.DirectoryPassword, &c.CreatedAt, &c.CreatedBy, &c.LastUsedAt, &c.LastUsedIP)
	return c, err //nolint:wrapcheck // wrapped by callers.
}

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// CreateClient registers a server and returns its token, shown once.
func (s *Store) CreateClient(ctx context.Context, in NewClient) (Client, string, error) {
	fe := FieldErrors{}
	name := cleanName(in.Name, fe)
	usages := cleanUsages(in.Usages, fe)
	if len(fe) > 0 {
		return Client{}, "", fe
	}
	id, token, hash, err := newSecret(ClientPrefix)
	if err != nil {
		return Client{}, "", err
	}
	var c Client
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `INSERT INTO auth_clients (id, name, secret_hash, usages, directory_password, created_by)
VALUES ($1, $2, $3, $4, $5, $6) RETURNING `+clientCols, id, name, hash, usages, in.DirectoryPassword, audit.ActorFrom(ctx).Name)
		if c, err = scanClient(row); err != nil {
			if isUnique(err) {
				return ErrExists
			}
			return fmt.Errorf("insert auth client: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "auth_clients.create", TargetType: TargetAuthClient, TargetID: c.ID, TargetName: c.Name, After: c})
	})
	if err != nil {
		return Client{}, "", err //nolint:wrapcheck // sentinel errors and wrapped ones.
	}
	return c, token, nil
}

// Clients lists the auth clients by name.
func (s *Store) Clients(ctx context.Context) ([]Client, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+clientCols+` FROM auth_clients ORDER BY lower(name)`)
	if err != nil {
		return nil, fmt.Errorf("list auth clients: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Client, error) { return scanClient(r) })
	if err != nil {
		return nil, fmt.Errorf("list auth clients: %w", err)
	}
	return out, nil
}

// UpdateClient changes the name, usages or directory password setting.
func (s *Store) UpdateClient(ctx context.Context, id string, in ClientUpdate) (Client, error) {
	var after Client
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := scanClient(tx.QueryRow(ctx, `SELECT `+clientCols+` FROM auth_clients WHERE id = $1 FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read auth client: %w", err)
		}
		fe := FieldErrors{}
		name, usages, dirPw := before.Name, before.Usages, before.DirectoryPassword
		if in.Name != nil {
			name = cleanName(*in.Name, fe)
		}
		if in.Usages != nil {
			usages = cleanUsages(in.Usages, fe)
		}
		if in.DirectoryPassword != nil {
			dirPw = *in.DirectoryPassword
		}
		if len(fe) > 0 {
			return fe
		}
		after, err = scanClient(tx.QueryRow(ctx, `UPDATE auth_clients SET name = $2, usages = $3, directory_password = $4
WHERE id = $1 RETURNING `+clientCols, id, name, usages, dirPw))
		if isUnique(err) {
			return ErrExists
		}
		if err != nil {
			return fmt.Errorf("update auth client: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "auth_clients.update", TargetType: TargetAuthClient, TargetID: id, TargetName: after.Name, Before: before, After: after})
	})
	return after, err //nolint:wrapcheck // sentinel errors and wrapped ones.
}

// RotateClient replaces the token of an auth client and returns the new
// one, shown once.
func (s *Store) RotateClient(ctx context.Context, id string) (string, error) {
	_, token, _, err := newSecret(ClientPrefix)
	if err != nil {
		return "", err
	}
	// Keep the id: it is part of the token.
	_, secret, _ := parseToken(ClientPrefix, token)
	token = ClientPrefix + id + "_" + secret
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		c, err := scanClient(tx.QueryRow(ctx, `UPDATE auth_clients SET secret_hash = $2 WHERE id = $1 RETURNING `+clientCols, id, hashSecret(secret)))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("rotate auth client: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "auth_clients.rotate", TargetType: TargetAuthClient, TargetID: id, TargetName: c.Name})
	})
	if err != nil {
		return "", err //nolint:wrapcheck // sentinel errors and wrapped ones.
	}
	return token, nil
}

// DeleteClient removes an auth client: its token stops working at once.
func (s *Store) DeleteClient(ctx context.Context, id string) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		c, err := scanClient(tx.QueryRow(ctx, `DELETE FROM auth_clients WHERE id = $1 RETURNING `+clientCols, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("delete auth client: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "auth_clients.delete", TargetType: TargetAuthClient, TargetID: id, TargetName: c.Name, Before: c})
	})
}

// AuthenticateClient returns the client a bearer token belongs to.
func (s *Store) AuthenticateClient(ctx context.Context, token, ip string) (Client, error) {
	id, secret, ok := parseToken(ClientPrefix, token)
	if !ok {
		return Client{}, ErrInvalidToken
	}
	var hash []byte
	c, err := scanClientHash(s.pool.QueryRow(ctx, `SELECT `+clientCols+`, secret_hash FROM auth_clients WHERE id = $1`, id), &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		hashSecret(secret) // same work as a known client
		return Client{}, ErrInvalidToken
	}
	if err != nil {
		return Client{}, fmt.Errorf("read auth client: %w", err)
	}
	if subtle.ConstantTimeCompare(hashSecret(secret), hash) != 1 {
		return Client{}, ErrInvalidToken
	}
	// Last use, at most once a minute per client.
	if _, err := s.pool.Exec(ctx, `UPDATE auth_clients SET last_used_at = now(), last_used_ip = $2
WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute' OR last_used_ip <> $2)`, id, ip); err != nil {
		return Client{}, fmt.Errorf("touch auth client: %w", err)
	}
	return c, nil
}

func scanClientHash(row pgx.Row, hash *[]byte) (Client, error) {
	var c Client
	err := row.Scan(&c.ID, &c.Name, &c.Usages, &c.DirectoryPassword, &c.CreatedAt, &c.CreatedBy, &c.LastUsedAt, &c.LastUsedIP, hash)
	return c, err //nolint:wrapcheck // wrapped by the caller.
}
