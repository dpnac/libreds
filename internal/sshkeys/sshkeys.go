// Package sshkeys keeps the SSH public keys of directory accounts. The AD
// schema has no sshPublicKey attribute: LibreDS stores the keys and sends
// them to the Linux agents, which write them where sshd reads them
// (AuthorizedKeysFile). Whether the account may log in on a server stays
// decided by HBAC (SSSD).
package sshkeys

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ssh"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/sshalgo"
)

// Limits.
const (
	// MaxPerUser bounds the keys of one account.
	MaxPerUser = 20
	// MaxFrom bounds the entries of a from= restriction.
	MaxFrom = 20
	// MinRSABits is the smallest RSA key accepted.
	MinRSABits     = 2048
	maxCommentLen  = 100
	maxKeyInputLen = 16 << 10
	// TargetSSHKey is the audit target type of a key.
	TargetSSHKey = "ssh_key"
)

// Errors.
var (
	ErrNotFound = errors.New("sshkeys: not found")
	ErrExists   = errors.New("sshkeys: key already registered for this account")
	ErrTooMany  = errors.New("sshkeys: too many keys for this account")
)

// FieldErrors maps an input field to a validation code.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

// Key is a public key of an account.
type Key struct {
	ID        string `json:"id"`
	UserID    string `json:"user_id"`
	UserLogin string `json:"user_login"`
	// UserUPN is sent to the agents with the keys.
	UserUPN string `json:"-"`
	// PublicKey is "type base64", without options nor comment.
	PublicKey   string `json:"public_key"`
	Type        string `json:"type"`
	Bits        int    `json:"bits"`
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment"`
	// From restricts the addresses the key is accepted from; empty:
	// anywhere.
	From []string `json:"from"`
	// Suspended keys belong to a disabled account: not sent to servers.
	Suspended bool      `json:"suspended"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

// auditView is the key as recorded in audit: the fingerprint names it.
func (k Key) auditView() map[string]any {
	return map[string]any{"type": k.Type, "bits": k.Bits, "fingerprint": k.Fingerprint, "comment": k.Comment,
		"from": k.From, "suspended": k.Suspended}
}

// NewKey adds a key.
type NewKey struct {
	// PublicKey is one line of an authorized_keys file, without options
	// (id_ed25519.pub…).
	PublicKey string `json:"public_key"`
	// Comment names the key; empty: the comment of the line.
	Comment string   `json:"comment"`
	From    []string `json:"from"`
}

// KeyUpdate changes a key; nil fields are kept.
type KeyUpdate struct {
	Comment *string   `json:"comment"`
	From    *[]string `json:"from"`
}

// Store keeps the keys.
type Store struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// New returns a Store.
func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool, now: time.Now} }

// ------------------------------------------------------------ validation

// parsed is a checked public key.
type parsed struct {
	line, typ, fingerprint, comment string
	bits                            int
}

// allowedTypes are the key types sshd accepts by default today; DSA and
// certificates are refused.
var allowedTypes = []string{
	ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKECDSA256,
	ssh.KeyAlgoRSA,
}

// parseKey checks one authorized_keys line without options.
func parseKey(in string) (parsed, string) {
	in = strings.TrimSpace(in)
	if in == "" {
		return parsed{}, "required"
	}
	if len(in) > maxKeyInputLen {
		return parsed{}, "invalid"
	}
	if sshalgo.PostQuantum(in) {
		return parsed{}, "post_quantum"
	}
	pub, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(in))
	if err != nil {
		return parsed{}, "invalid"
	}
	if len(options) > 0 {
		return parsed{}, "options"
	}
	if len(strings.TrimSpace(string(rest))) > 0 {
		return parsed{}, "multiple"
	}
	if _, isCert := pub.(*ssh.Certificate); isCert {
		return parsed{}, "certificate"
	}
	if !slices.Contains(allowedTypes, pub.Type()) {
		return parsed{}, "type"
	}
	bits := 256
	if ck, ok := pub.(ssh.CryptoPublicKey); ok {
		switch k := ck.CryptoPublicKey().(type) {
		case *rsa.PublicKey:
			bits = k.N.BitLen()
		case *ecdsa.PublicKey:
			bits = k.Curve.Params().BitSize
		}
	}
	if pub.Type() == ssh.KeyAlgoRSA && bits < MinRSABits {
		return parsed{}, "too_short"
	}
	return parsed{
		line:        strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		typ:         pub.Type(),
		fingerprint: ssh.FingerprintSHA256(pub),
		comment:     comment,
		bits:        bits,
	}, ""
}

// cleanComment keeps a printable comment of at most maxCommentLen
// characters.
func cleanComment(c string) (string, bool) {
	c = strings.TrimSpace(c)
	if !utf8.ValidString(c) || utf8.RuneCountInString(c) > maxCommentLen {
		return "", false
	}
	return c, !strings.ContainsFunc(c, unicode.IsControl)
}

// hostPattern is a host name pattern of sshd (* and ? wildcards).
var hostPattern = regexp.MustCompile(`^[a-z0-9*?]([a-z0-9.*?-]{0,252})$`)

// cleanFrom checks a from= restriction: addresses, networks (CIDR) and
// host name patterns, each possibly negated with "!"; at least one entry
// must allow something (sshd refuses everything otherwise).
func cleanFrom(in []string) ([]string, string) {
	out := []string{}
	positive := false
	for _, e := range in {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		neg := strings.HasPrefix(e, "!")
		v := strings.TrimPrefix(e, "!")
		switch {
		case strings.Contains(v, "/"):
			p, err := netip.ParsePrefix(v)
			if err != nil {
				return nil, "invalid"
			}
			v = p.Masked().String()
		case strings.ContainsAny(v, ":"):
			a, err := netip.ParseAddr(v)
			if err != nil || a.Zone() != "" {
				return nil, "invalid"
			}
			v = a.String()
		default:
			if a, err := netip.ParseAddr(v); err == nil {
				v = a.String()
			} else if !hostPattern.MatchString(v) {
				return nil, "invalid"
			}
		}
		if neg {
			v = "!" + v
		} else {
			positive = true
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if len(out) > MaxFrom {
		return nil, "too_many"
	}
	if len(out) > 0 && !positive {
		return nil, "negations_only"
	}
	return out, ""
}

// AuthorizedLine is the authorized_keys line of a key: the from= option,
// the key and a comment made of safe characters.
func AuthorizedLine(k Key) string {
	var b strings.Builder
	if len(k.From) > 0 {
		b.WriteString(`from="` + strings.Join(k.From, ",") + `" `)
	}
	b.WriteString(k.PublicKey)
	if c := safeComment(k.Comment); c != "" {
		b.WriteString(" " + c)
	}
	return b.String()
}

// safeComment replaces what is not a plain ASCII letter, digit or one of
// ._@:+- with "_": the comment is informative only.
func safeComment(c string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x80 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._@:+-", r)):
			return r
		default:
			return '_'
		}
	}, c)
}

// ------------------------------------------------------------ store

const keyCols = `id, user_id::text, user_login, user_upn, public_key, key_type, bits, fingerprint, comment, from_hosts,
suspended, created_at, created_by, updated_at`

func scanKey(row pgx.Row) (Key, error) {
	var k Key
	err := row.Scan(&k.ID, &k.UserID, &k.UserLogin, &k.UserUPN, &k.PublicKey, &k.Type, &k.Bits, &k.Fingerprint, &k.Comment, &k.From,
		&k.Suspended, &k.CreatedAt, &k.CreatedBy, &k.UpdatedAt)
	return k, err //nolint:wrapcheck // wrapped by callers.
}

func collect(rows pgx.Rows, err error) ([]Key, error) {
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped by callers.
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Key, error) { return scanKey(r) }) //nolint:wrapcheck // idem.
}

func lockUser(ctx context.Context, tx pgx.Tx, userID string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('user_ssh_keys:' || $1))`, strings.ToLower(userID)); err != nil {
		return fmt.Errorf("lock: %w", err)
	}
	return nil
}

func targetName(k Key) string { return k.UserLogin + " · " + k.Fingerprint }

// usable tells whether an account may use its keys.
func usable(u directory.User, now time.Time) bool {
	return u.Enabled && (u.Expires == nil || u.Expires.IsZero() || u.Expires.After(now))
}

// Add registers a key for an account; the key of a disabled account is
// suspended at once.
func (s *Store) Add(ctx context.Context, u directory.User, in NewKey) (Key, error) {
	fe := FieldErrors{}
	p, code := parseKey(in.PublicKey)
	if code != "" {
		fe["public_key"] = code
	}
	comment := in.Comment
	if strings.TrimSpace(comment) == "" {
		comment = p.comment
	}
	comment, ok := cleanComment(comment)
	if !ok {
		fe["comment"] = "invalid"
	}
	from, code := cleanFrom(in.From)
	if code != "" {
		fe["from"] = code
	}
	if len(fe) > 0 {
		return Key{}, fe
	}
	actor := audit.ActorFrom(ctx)
	var k Key
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockUser(ctx, tx, u.GUID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM user_ssh_keys WHERE user_id::text = $1`, strings.ToLower(u.GUID)).Scan(&n); err != nil {
			return fmt.Errorf("count SSH keys: %w", err)
		}
		if n >= MaxPerUser {
			return ErrTooMany
		}
		var err error
		k, err = scanKey(tx.QueryRow(ctx, `
INSERT INTO user_ssh_keys (user_id, user_login, public_key, key_type, bits, fingerprint, comment, from_hosts, suspended, created_by, user_upn)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
RETURNING `+keyCols, u.GUID, strings.ToLower(u.Login), p.line, p.typ, p.bits, p.fingerprint, comment, from, !usable(u, s.now()), actor.Name, strings.ToLower(u.UPN)))
		if isUnique(err) {
			return ErrExists
		}
		if err != nil {
			return fmt.Errorf("insert SSH key: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ssh_keys.add", TargetType: TargetSSHKey, TargetID: k.ID,
			TargetName: targetName(k), After: k.auditView()})
	})
	if err != nil {
		return Key{}, err //nolint:wrapcheck // sentinel errors and wrapped ones.
	}
	return k, nil
}

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// List returns the keys of an account, oldest first.
func (s *Store) List(ctx context.Context, userID string) ([]Key, error) {
	ks, err := collect(s.pool.Query(ctx, `SELECT `+keyCols+` FROM user_ssh_keys WHERE user_id::text = $1 ORDER BY created_at, id`,
		strings.ToLower(userID)))
	if err != nil {
		return nil, fmt.Errorf("list SSH keys: %w", err)
	}
	return ks, nil
}

// Update changes the comment or the from= restriction of a key.
func (s *Store) Update(ctx context.Context, userID, id string, in KeyUpdate) (Key, error) {
	fe := FieldErrors{}
	var comment *string
	if in.Comment != nil {
		c, ok := cleanComment(*in.Comment)
		if !ok {
			fe["comment"] = "invalid"
		}
		comment = &c
	}
	var from *[]string
	if in.From != nil {
		f, code := cleanFrom(*in.From)
		if code != "" {
			fe["from"] = code
		}
		from = &f
	}
	if len(fe) > 0 {
		return Key{}, fe
	}
	if !validUUID(id) {
		return Key{}, ErrNotFound
	}
	var after Key
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := scanKey(tx.QueryRow(ctx, `SELECT `+keyCols+` FROM user_ssh_keys WHERE id = $1 AND user_id::text = $2 FOR UPDATE`,
			id, strings.ToLower(userID)))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read SSH key: %w", err)
		}
		if after, err = scanKey(tx.QueryRow(ctx, `UPDATE user_ssh_keys SET comment = COALESCE($2, comment),
from_hosts = COALESCE($3, from_hosts), updated_at = now() WHERE id = $1 RETURNING `+keyCols, id, comment, from)); err != nil {
			return fmt.Errorf("update SSH key: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ssh_keys.update", TargetType: TargetSSHKey, TargetID: id,
			TargetName: targetName(after), Before: before.auditView(), After: after.auditView()})
	})
	if err != nil {
		return Key{}, err //nolint:wrapcheck // wrapped inside.
	}
	return after, nil
}

// Delete removes a key of an account. It works without the directory: the
// key of an account deleted outside LibreDS must still be removable.
func (s *Store) Delete(ctx context.Context, userID, id string) error {
	if !validUUID(id) {
		return ErrNotFound
	}
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		k, err := scanKey(tx.QueryRow(ctx, `DELETE FROM user_ssh_keys WHERE id = $1 AND user_id::text = $2 RETURNING `+keyCols,
			id, strings.ToLower(userID)))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("delete SSH key: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ssh_keys.delete", TargetType: TargetSSHKey, TargetID: k.ID,
			TargetName: targetName(k), Before: k.auditView()})
	})
}

func validUUID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, r := range id {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
				return false
			}
		}
	}
	return true
}

// ------------------------------------------------------------ account life

// RevokeCertificates implements dirsvc.CertificateRevoker: the keys of a
// disabled account are suspended, those of a deleted account removed; a
// password reset changes nothing (a key is another credential).
func (s *Store) RevokeCertificates(ctx context.Context, u directory.User, reason string) (int, error) {
	switch reason {
	case "disabled":
		return s.setSuspended(ctx, u.GUID, u.Login, true, "account_disabled")
	case "deleted":
		return s.deleteUser(ctx, u.GUID, u.Login, "account_deleted")
	}
	return 0, nil
}

// RestoreCredentials implements dirsvc.CredentialRestorer: the keys of an
// account enabled again are sent to the servers again.
func (s *Store) RestoreCredentials(ctx context.Context, u directory.User) (int, error) {
	if !usable(u, s.now()) {
		return 0, nil
	}
	return s.setSuspended(ctx, u.GUID, u.Login, false, "account_enabled")
}

func (s *Store) setSuspended(ctx context.Context, userID, login string, suspended bool, reason string) (int, error) {
	n := 0
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockUser(ctx, tx, userID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE user_ssh_keys SET suspended = $2, updated_at = now()
WHERE user_id::text = $1 AND suspended <> $2`, strings.ToLower(userID), suspended)
		if err != nil {
			return fmt.Errorf("suspend SSH keys: %w", err)
		}
		if n = int(tag.RowsAffected()); n == 0 {
			return nil
		}
		action := map[bool]string{true: "ssh_keys.suspend_all", false: "ssh_keys.restore_all"}[suspended]
		return audit.Record(ctx, tx, audit.Entry{Action: action, TargetType: "user", TargetID: userID, TargetName: login,
			Details: map[string]any{"keys": n, "reason": reason}})
	})
	return n, err //nolint:wrapcheck // wrapped inside.
}

func (s *Store) deleteUser(ctx context.Context, userID, login, reason string) (int, error) {
	n := 0
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockUser(ctx, tx, userID); err != nil {
			return err
		}
		gone, err := collect(tx.Query(ctx, `DELETE FROM user_ssh_keys WHERE user_id::text = $1 RETURNING `+keyCols, strings.ToLower(userID)))
		if err != nil {
			return fmt.Errorf("delete SSH keys: %w", err)
		}
		if n = len(gone); n == 0 {
			return nil
		}
		fps := make([]string, 0, n)
		for _, k := range gone {
			fps = append(fps, k.Fingerprint)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ssh_keys.delete_all", TargetType: "user", TargetID: userID, TargetName: login,
			Details: map[string]any{"fingerprints": fps, "reason": reason}})
	})
	return n, err //nolint:wrapcheck // wrapped inside.
}

// UserLookup reads an account by objectGUID (dirsvc.Service).
type UserLookup interface {
	User(ctx context.Context, id string) (directory.User, error)
}

// Reconcile follows the changes made outside LibreDS (samba-tool, another
// console): keys of an account that no longer exists are removed (its
// login could be given to someone else), suspended while it is disabled
// or expired, and follow a renamed login. A directory that cannot answer
// changes nothing.
func (s *Store) Reconcile(ctx context.Context, dir UserLookup) error {
	rows, err := s.pool.Query(ctx, `SELECT user_id::text, min(user_login), bool_and(suspended), bool_or(suspended),
  min(user_upn), max(user_upn)
FROM user_ssh_keys GROUP BY user_id`)
	if err != nil {
		return fmt.Errorf("list SSH key owners: %w", err)
	}
	type owner struct {
		id, login     string
		allSuspended  bool
		someSuspended bool
		upnMin        string
		upnMax        string
	}
	owners, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (owner, error) {
		var o owner
		err := r.Scan(&o.id, &o.login, &o.allSuspended, &o.someSuspended, &o.upnMin, &o.upnMax)
		return o, err //nolint:wrapcheck // wrapped below.
	})
	if err != nil {
		return fmt.Errorf("list SSH key owners: %w", err)
	}
	for _, o := range owners {
		u, err := dir.User(ctx, o.id)
		switch {
		case errors.Is(err, directory.ErrNotFound):
			if _, err := s.deleteUser(ctx, o.id, o.login, "account_missing"); err != nil {
				return err
			}
			continue
		case err != nil:
			return fmt.Errorf("read account %s: %w", o.login, err)
		}
		if login := strings.ToLower(u.Login); login != "" && login != o.login {
			if err := s.rename(ctx, o.id, o.login, login); err != nil {
				return err
			}
		}
		// The UPN follows the directory: names the agents write the keys
		// under, not a credential (no audit entry).
		if upn := strings.ToLower(u.UPN); upn != o.upnMin || upn != o.upnMax {
			if _, err := s.pool.Exec(ctx, `UPDATE user_ssh_keys SET user_upn = $2 WHERE user_id::text = $1`, o.id, upn); err != nil {
				return fmt.Errorf("update SSH key owner UPN: %w", err)
			}
		}
		switch ok := usable(u, s.now()); {
		case !ok && !o.allSuspended:
			_, err = s.setSuspended(ctx, o.id, u.Login, true, "account_disabled")
		case ok && o.someSuspended:
			_, err = s.setSuspended(ctx, o.id, u.Login, false, "account_enabled")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) rename(ctx context.Context, userID, from, to string) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		if _, err := tx.Exec(ctx, `UPDATE user_ssh_keys SET user_login = $2, updated_at = now() WHERE user_id::text = $1`, userID, to); err != nil {
			return fmt.Errorf("rename SSH key owner: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ssh_keys.rename", TargetType: "user", TargetID: userID, TargetName: to,
			Before: map[string]string{"login": from}, After: map[string]string{"login": to}})
	})
}

// Run reconciles every interval until ctx ends.
func (s *Store) Run(ctx context.Context, dir UserLookup, interval time.Duration, logf func(msg string, args ...any)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := s.Reconcile(ctx, dir); err != nil && ctx.Err() == nil {
			logf("SSH keys reconciliation failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ------------------------------------------------------------ servers

// AuthorizedKeys returns the authorized_keys lines of the accounts whose
// keys are not suspended, sorted by login (agentproto.Policy.SSHKeys).
func (s *Store) AuthorizedKeys(ctx context.Context) ([]agentproto.SSHUserKeys, error) {
	ks, err := collect(s.pool.Query(ctx, `SELECT `+keyCols+` FROM user_ssh_keys WHERE NOT suspended ORDER BY user_login, created_at, id`))
	if err != nil {
		return nil, fmt.Errorf("list SSH keys: %w", err)
	}
	out := []agentproto.SSHUserKeys{}
	for _, k := range ks {
		if n := len(out); n == 0 || out[n-1].User != k.UserLogin {
			out = append(out, agentproto.SSHUserKeys{User: k.UserLogin, UPN: k.UserUPN})
		}
		last := &out[len(out)-1]
		last.Keys = append(last.Keys, AuthorizedLine(k))
	}
	return out, nil
}
