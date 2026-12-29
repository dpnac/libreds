// Package sshca is the SSH certificate authority of LibreDS: it signs
// short user certificates (from Mon espace or libreds-cli) and host
// certificates for the servers the agent manages. Its two Ed25519 keys
// (users, hosts) are generated when the authority is enabled and sealed
// with the master key.
package sshca

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ssh"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/sshalgo"
)

// Key kinds.
const (
	KindUser = "user"
	KindHost = "host"
)

const (
	// HostValidity is how long a host certificate is valid; the agent
	// gets a new one when less than hostRenew is left.
	HostValidity = 90 * 24 * time.Hour
	hostRenew    = 30 * 24 * time.Hour
	// clockSkew backdates certificates for clocks running late.
	clockSkew  = 5 * time.Minute
	minRSABits = 2048
)

// Errors.
var (
	// ErrDisabled: the authority is not enabled.
	ErrDisabled = errors.New("sshca: SSH certificate authority disabled")
	// ErrBadKey: the public key cannot be read or is not allowed.
	ErrBadKey = errors.New("sshca: invalid or unsupported public key")
	// ErrPostQuantumKey: a post-quantum key (ssh-mldsa…), not read yet.
	// It matches ErrBadKey.
	ErrPostQuantumKey = fmt.Errorf("%w: post-quantum key types are not supported yet", ErrBadKey)
	// ErrBadLogin: the account cannot get a certificate (system name).
	ErrBadLogin = errors.New("sshca: this account cannot get an SSH certificate")
)

// FieldErrors maps JSON fields to error codes.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

// Settings of the authority.
type Settings struct {
	Enabled bool `json:"enabled"`
	// UserValidityHours is the lifetime of user certificates.
	UserValidityHours int `json:"user_validity_hours"`
	// UserCA and HostCA are the public keys (authorized_keys format), set
	// once the authority was enabled.
	UserCA    string    `json:"user_ca,omitempty"`
	HostCA    string    `json:"host_ca,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	// Permit lists what user certificates allow (OpenSSH extensions).
	Permit Permit `json:"permit"`
}

// Permit is what a user certificate allows besides a session: each true
// field adds its OpenSSH extension (permit-…).
type Permit struct {
	PTY             bool `json:"pty"`
	AgentForwarding bool `json:"agent_forwarding"`
	PortForwarding  bool `json:"port_forwarding"`
	X11Forwarding   bool `json:"x11_forwarding"`
	UserRC          bool `json:"user_rc"`
}

// Extensions are the certificate extensions of p.
func (p Permit) Extensions() map[string]string {
	ext := map[string]string{}
	for name, on := range map[string]bool{
		"permit-pty": p.PTY, "permit-agent-forwarding": p.AgentForwarding, "permit-port-forwarding": p.PortForwarding,
		"permit-X11-forwarding": p.X11Forwarding, "permit-user-rc": p.UserRC,
	} {
		if on {
			ext[name] = ""
		}
	}
	return ext
}

// AuditView is what the audit records (public keys only).
func (s Settings) AuditView() map[string]any {
	return map[string]any{"enabled": s.Enabled, "user_validity_hours": s.UserValidityHours, "permit": s.Permit}
}

// SettingsInput changes some settings; nil fields are kept.
type SettingsInput struct {
	Enabled           *bool   `json:"enabled"`
	UserValidityHours *int    `json:"user_validity_hours"`
	Permit            *Permit `json:"permit"`
}

// Service implements the authority.
type Service struct {
	pool *pgxpool.Pool
	box  *secretbox.Box
	now  func() time.Time
}

// New returns a Service.
func New(pool *pgxpool.Pool, box *secretbox.Box) *Service {
	return &Service{pool: pool, box: box, now: time.Now}
}

func caAD(kind string) []byte { return []byte("ssh-ca:" + kind) }

func readSettings(ctx context.Context, q db.Querier) (Settings, error) {
	var st Settings
	if err := q.QueryRow(ctx, `
SELECT enabled, user_validity_hours, updated_at, updated_by,
       permit_pty, permit_agent_forwarding, permit_port_forwarding, permit_x11_forwarding, permit_user_rc
FROM ssh_settings`).Scan(&st.Enabled, &st.UserValidityHours, &st.UpdatedAt, &st.UpdatedBy,
		&st.Permit.PTY, &st.Permit.AgentForwarding, &st.Permit.PortForwarding, &st.Permit.X11Forwarding, &st.Permit.UserRC); err != nil {
		return st, fmt.Errorf("read SSH settings: %w", err)
	}
	rows, err := q.Query(ctx, `SELECT kind, public_key FROM ssh_ca_keys`)
	if err != nil {
		return st, fmt.Errorf("read SSH keys: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var kind, pub string
		if err := rows.Scan(&kind, &pub); err != nil {
			return st, fmt.Errorf("read SSH keys: %w", err)
		}
		if kind == KindUser {
			st.UserCA = pub
		} else {
			st.HostCA = pub
		}
	}
	return st, rows.Err() //nolint:wrapcheck // pgx rows error.
}

// Settings returns the settings and the public keys.
func (s *Service) Settings(ctx context.Context) (Settings, error) { return readSettings(ctx, s.pool) }

// UpdateSettings changes the settings; enabling creates the keys the first
// time (they are kept when the authority is disabled again).
func (s *Service) UpdateSettings(ctx context.Context, in SettingsInput) (Settings, error) {
	var after Settings
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := readSettings(ctx, tx)
		if err != nil {
			return err
		}
		after = before
		if in.Enabled != nil {
			after.Enabled = *in.Enabled
		}
		if in.UserValidityHours != nil {
			if *in.UserValidityHours < 1 || *in.UserValidityHours > 24 {
				return FieldErrors{"user_validity_hours": "out_of_range"}
			}
			after.UserValidityHours = *in.UserValidityHours
		}
		if in.Permit != nil {
			after.Permit = *in.Permit
		}
		if after.Enabled {
			for _, kind := range []string{KindUser, KindHost} {
				if err := s.ensureKey(ctx, tx, kind); err != nil {
					return err
				}
			}
		}
		after.UpdatedBy = audit.ActorFrom(ctx).Name
		p := after.Permit
		if _, err := tx.Exec(ctx, `
UPDATE ssh_settings SET enabled = $1, user_validity_hours = $2, updated_at = now(), updated_by = $3,
    permit_pty = $4, permit_agent_forwarding = $5, permit_port_forwarding = $6, permit_x11_forwarding = $7, permit_user_rc = $8`,
			after.Enabled, after.UserValidityHours, after.UpdatedBy, p.PTY, p.AgentForwarding, p.PortForwarding, p.X11Forwarding, p.UserRC); err != nil {
			return fmt.Errorf("update SSH settings: %w", err)
		}
		if after, err = readSettings(ctx, tx); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "ssh.settings_update", TargetType: "settings", TargetName: "ssh",
			Before: before.AuditView(), After: after.AuditView()})
	})
	if err != nil {
		return Settings{}, err //nolint:wrapcheck // wrapped inside.
	}
	return after, nil
}

// ensureKey creates the key of a kind if there is none.
func (s *Service) ensureKey(ctx context.Context, tx pgx.Tx, kind string) error {
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM ssh_ca_keys WHERE kind = $1`, kind).Scan(&n); err != nil {
		return fmt.Errorf("read SSH key: %w", err)
	}
	if n > 0 {
		return nil
	}
	if s.box == nil {
		return errors.New("sshca: no key to seal the authority")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate SSH key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return fmt.Errorf("SSH key: %w", err)
	}
	sealed, err := s.box.Seal(priv.Seed(), caAD(kind))
	if err != nil {
		return fmt.Errorf("seal SSH key: %w", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " libreds-" + kind + "-ca"
	if _, err := tx.Exec(ctx, `INSERT INTO ssh_ca_keys (kind, public_key, private) VALUES ($1, $2, $3)`, kind, line, sealed); err != nil {
		return fmt.Errorf("store SSH key: %w", err)
	}
	return nil
}

// signer opens the key of a kind; it fails when the authority is off.
func (s *Service) signer(ctx context.Context, q db.Querier, kind string) (ssh.Signer, Settings, error) {
	st, err := readSettings(ctx, q)
	if err != nil {
		return nil, st, err
	}
	if !st.Enabled {
		return nil, st, ErrDisabled
	}
	var sealed []byte
	if err := q.QueryRow(ctx, `SELECT private FROM ssh_ca_keys WHERE kind = $1`, kind).Scan(&sealed); err != nil {
		return nil, st, fmt.Errorf("read SSH key: %w", err)
	}
	if s.box == nil {
		return nil, st, errors.New("sshca: no key to open the authority")
	}
	seed, err := s.box.Open(sealed, caAD(kind))
	if err != nil {
		return nil, st, fmt.Errorf("open SSH key: %w", err)
	}
	sig, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		return nil, st, fmt.Errorf("SSH signer: %w", err)
	}
	return sig, st, nil
}

// ParsePublicKey reads a public key in authorized_keys format and checks
// that it may be certified: no certificate, no DSA, RSA of 2048 bits or
// more.
func ParsePublicKey(text string) (ssh.PublicKey, error) {
	text = strings.TrimSpace(text)
	if text == "" || len(text) > 16<<10 || strings.ContainsAny(text, "\r\n") {
		return nil, ErrBadKey
	}
	if sshalgo.PostQuantum(text) {
		return nil, ErrPostQuantumKey
	}
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil || len(rest) != 0 {
		return nil, ErrBadKey
	}
	if _, ok := key.(*ssh.Certificate); ok {
		return nil, ErrBadKey
	}
	switch key.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKECDSA256:
	case ssh.KeyAlgoRSA:
		ck, ok := key.(ssh.CryptoPublicKey)
		if !ok {
			return nil, ErrBadKey
		}
		type sizer interface{ Size() int }
		if rk, ok := ck.CryptoPublicKey().(sizer); !ok || rk.Size()*8 < minRSABits {
			return nil, ErrBadKey
		}
	default:
		return nil, ErrBadKey
	}
	return key, nil
}

// Fingerprint is the SHA256 fingerprint ssh-keygen shows.
func Fingerprint(k ssh.PublicKey) string { return ssh.FingerprintSHA256(k) }

func serial() (uint64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, fmt.Errorf("serial: %w", err)
	}
	return binary.BigEndian.Uint64(b[:]), nil
}

// UserCert is a signed user certificate.
type UserCert struct {
	Certificate string    `json:"certificate"` // authorized_keys format (-cert.pub file)
	Principals  []string  `json:"principals"`
	ValidBefore time.Time `json:"valid_before"`
	Serial      string    `json:"serial"`
	Fingerprint string    `json:"fingerprint"` // of the certified key
}

// UserRequest asks for a user certificate.
type UserRequest struct {
	PublicKey string
	// UserID and Login identify the account (sAMAccountName); Domain is
	// the AD domain, lower case.
	UserID, Login, Domain string
	// Source says where it came from: "account" (Mon espace) or "cli".
	Source string
	// Client names the computer of libreds-cli, if any.
	Client string
}

// Principals are the names a user certificate holds: the login alone (servers
// with short names) and login@domain. The servers accept a principal only
// for a directory account (libreds-agent ssh-principals).
func Principals(login, domain string) []string {
	login = strings.ToLower(login)
	p := []string{login}
	if domain != "" {
		p = append(p, login+"@"+strings.ToLower(domain))
	}
	return p
}

func (s *Service) signUser(ctx context.Context, q db.Querier, req UserRequest) (UserCert, error) {
	key, err := ParsePublicKey(req.PublicKey)
	if err != nil {
		return UserCert{}, err
	}
	login := strings.ToLower(req.Login)
	if login == "" || login == "root" || strings.ContainsAny(login, " @/\\:") {
		return UserCert{}, ErrBadLogin
	}
	sig, st, err := s.signer(ctx, q, KindUser)
	if err != nil {
		return UserCert{}, err
	}
	n, err := serial()
	if err != nil {
		return UserCert{}, err
	}
	now := s.now()
	principals := Principals(login, req.Domain)
	until := now.Add(time.Duration(st.UserValidityHours) * time.Hour).Truncate(time.Second)
	cert := &ssh.Certificate{
		Key: key, Serial: n, CertType: ssh.UserCert, KeyId: fmt.Sprintf("libreds:%s:%d", login, n),
		ValidPrincipals: principals, ValidAfter: uint64(now.Add(-clockSkew).Unix()), ValidBefore: uint64(until.Unix()), //nolint:gosec // positive times.
		Permissions: ssh.Permissions{Extensions: st.Permit.Extensions()},
	}
	if err := cert.SignCert(rand.Reader, sig); err != nil {
		return UserCert{}, fmt.Errorf("sign: %w", err)
	}
	// Kept until it expires, to be revoked with its account.
	if _, err := q.Exec(ctx, `
INSERT INTO ssh_user_certs (serial, user_id, login, fingerprint, source, valid_before) VALUES ($1, $2, $3, $4, $5, $6)`,
		strconv.FormatUint(n, 10), req.UserID, login, Fingerprint(key), req.Source, until); err != nil {
		return UserCert{}, fmt.Errorf("record SSH certificate: %w", err)
	}
	out := UserCert{Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))) + " " + login,
		Principals: principals, ValidBefore: until, Serial: fmt.Sprint(n), Fingerprint: Fingerprint(key)}
	details := map[string]any{"principals": principals, "fingerprint": out.Fingerprint, "serial": out.Serial,
		"valid_before": until, "source": req.Source}
	if req.Client != "" {
		details["client"] = req.Client
	}
	return out, audit.Record(ctx, q, audit.Entry{Action: "ssh.user_cert", TargetType: "user", TargetID: req.UserID, TargetName: login, Details: details})
}

// SignUser signs a certificate for a directory user.
func (s *Service) SignUser(ctx context.Context, req UserRequest) (UserCert, error) {
	var out UserCert
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		out, err = s.signUser(ctx, tx, req)
		return err
	})
	return out, err //nolint:wrapcheck // wrapped inside.
}

// UserCAKeys returns the user authority's public key for the servers, or
// nil when the authority is off.
func (s *Service) UserCAKeys(ctx context.Context) ([]string, error) {
	st, err := readSettings(ctx, s.pool)
	if err != nil || !st.Enabled || st.UserCA == "" {
		return nil, err
	}
	return []string{st.UserCA}, nil
}

// HostCertificate returns a new host certificate for a server when the one
// it has (current, possibly empty) is missing, for another key or other
// names, signed by another authority, or expires within 30 days; "" when
// it is still good or the authority is off.
func (s *Service) HostCertificate(ctx context.Context, deviceID, deviceName string, names []string, hostKey, current string) (string, error) {
	key, err := ParsePublicKey(hostKey)
	if err != nil {
		return "", err
	}
	names = slices.Clone(names)
	for i := range names {
		names[i] = strings.ToLower(names[i])
	}
	slices.Sort(names)
	names = slices.Compact(names)
	var out string
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		sig, _, err := s.signer(ctx, tx, KindHost)
		if errors.Is(err, ErrDisabled) {
			return nil
		}
		if err != nil {
			return err
		}
		now := s.now()
		if hostCertGood(current, key, sig.PublicKey(), names, now) {
			return nil
		}
		n, err := serial()
		if err != nil {
			return err
		}
		until := now.Add(HostValidity).Truncate(time.Second)
		cert := &ssh.Certificate{Key: key, Serial: n, CertType: ssh.HostCert, KeyId: "libreds-host:" + deviceName,
			ValidPrincipals: names, ValidAfter: uint64(now.Add(-clockSkew).Unix()), ValidBefore: uint64(until.Unix())} //nolint:gosec // positive times.
		if err := cert.SignCert(rand.Reader, sig); err != nil {
			return fmt.Errorf("sign: %w", err)
		}
		out = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
		return audit.Record(ctx, tx, audit.Entry{Action: "ssh.host_cert", TargetType: "device", TargetID: deviceID, TargetName: deviceName,
			Details: map[string]any{"principals": names, "fingerprint": Fingerprint(key), "serial": fmt.Sprint(n), "valid_before": until}})
	})
	return out, err //nolint:wrapcheck // wrapped inside.
}

func hostCertGood(current string, key, ca ssh.PublicKey, names []string, now time.Time) bool {
	if current == "" {
		return false
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(current))
	if err != nil {
		return false
	}
	c, ok := k.(*ssh.Certificate)
	if !ok || c.CertType != ssh.HostCert {
		return false
	}
	got := slices.Clone(c.ValidPrincipals)
	slices.Sort(got)
	return string(c.Key.Marshal()) == string(key.Marshal()) && string(c.SignatureKey.Marshal()) == string(ca.Marshal()) &&
		slices.Equal(got, names) && time.Unix(int64(c.ValidBefore), 0).Sub(now) > hostRenew //nolint:gosec // in range.
}

// certInfo describes a stored user certificate.
func certInfo(text string) (UserCert, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil {
		return UserCert{}, fmt.Errorf("stored certificate: %w", err)
	}
	c, ok := k.(*ssh.Certificate)
	if !ok {
		return UserCert{}, errors.New("stored certificate: not a certificate")
	}
	return UserCert{Certificate: text, Principals: c.ValidPrincipals, ValidBefore: time.Unix(int64(c.ValidBefore), 0).UTC(), //nolint:gosec // in range.
		Serial: fmt.Sprint(c.Serial), Fingerprint: Fingerprint(c.Key)}, nil
}
