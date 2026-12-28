// Package devices manages the Linux servers joined to the domain by
// libreds-agent: enrollment tokens, enrolled devices, and the rules the
// agent applies on each server (who may log in, who may use sudo, how
// accounts are named).
//
// Enrollment never needs a domain administrator password on the server:
// LibreDS creates the computer account with a one-time password, and the
// agent joins with it (adcli --one-time-password), which replaces it by a
// random machine password only the server knows.
package devices

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/samba"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/sshca"
)

// Directory is what the service needs from the directory connector.
type Directory interface {
	directory.ComputerProvider
	Groups(ctx context.Context) ([]directory.Group, error)
	OUs(ctx context.Context) ([]directory.OU, error)
	ComputersOU() string
	BaseDN() string
}

// ConnectFunc opens the directory; it fails while no domain is installed.
type ConnectFunc func(ctx context.Context) (Directory, error)

// DomainFunc returns the domain and its active controllers.
type DomainFunc func(ctx context.Context) (agentproto.Domain, error)

// Errors.
var (
	ErrNotFound = errors.New("devices: not found")
	// ErrInvalidToken: an enrollment token or device secret that is
	// malformed, unknown, expired, used up or does not match.
	ErrInvalidToken = errors.New("devices: invalid token")
	// ErrDeviceExists: a device with this name is already enrolled.
	ErrDeviceExists = errors.New("devices: a device with this name is already enrolled")
	// ErrComputerExists: the directory already has a computer account
	// with this name that LibreDS did not create for a device.
	ErrComputerExists = errors.New("devices: a computer account with this name already exists")
	ErrNameTaken      = errors.New("devices: name already used")
)

// FieldErrors maps an input field to a validation code.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

// Audit target types.
const (
	TargetDevice   = "device"
	TargetToken    = "device_token"
	TargetHBAC     = "hbac_rule"
	TargetSudo     = "sudo_rule"
	TargetSettings = "device_settings"
)

// Limits.
const (
	idLen         = 8
	secretLen     = 24
	base62        = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	maxNameLen    = 64
	maxGroups     = 50
	maxHosts      = 500
	maxTokenHours = 24 * 30
	maxTokenUses  = 1000
	maxErrorLen   = 2000
)

// Service stores devices and rules.
type Service struct {
	pool    *pgxpool.Pool
	connect ConnectFunc
	domain  DomainFunc
	now     func() time.Time
	// SmartCard gives the smart card authority and its CRL
	// (agentproto.Policy.SmartCard; nil: no smart cards).
	SmartCard SmartCardPolicy
	// TrustedCAs go to every computer (agentproto.Policy.TrustedCAs):
	// the console's internal CA. Set before use.
	TrustedCAs []string
	// IntegratedAuthHosts returns the names browsers may send Kerberos
	// tickets to (agentproto.Policy.IntegratedAuthHosts); nil: none.
	IntegratedAuthHosts func(ctx context.Context) ([]string, error)
	// Box seals the local administrator passwords (LAPS). Set before use.
	Box *secretbox.Box
	// SSH is the SSH certificate authority; nil: none.
	SSH SSHAuthority
	// SSHKeys gives the public keys of directory accounts
	// (agentproto.Policy.SSHKeys); nil: none.
	SSHKeys SSHKeySource
	// Elevations gives the temporary elevations in force
	// (agentproto.Policy.Elevations); nil: none.
	Elevations ElevationSource
	// Mail sends the e-mails asked for at enrollment (NewToken.NotifyEmail);
	// nil: none.
	Mail Mailer
	// ConsoleURL is the console's address, linked from those e-mails.
	ConsoleURL string
	// Version is the console's: the agents update to it (agent updates).
	Version string
	// Installer describes the Windows agent installer the console serves;
	// nil: none (Windows agents are not asked to update).
	Installer InstallerInfo

	notifying sync.WaitGroup
}

// SmartCardPolicy is what the devices need of the smart card authority
// (smartcard.Service).
type SmartCardPolicy interface {
	AgentPolicy(ctx context.Context) (*agentproto.SmartCardPolicy, error)
}

// SSHKeySource gives the SSH public keys of directory accounts
// (sshkeys.Store).
type SSHKeySource interface {
	AuthorizedKeys(ctx context.Context) ([]agentproto.SSHUserKeys, error)
}

// ElevationGrant is an approved elevation (elevation.Store).
type ElevationGrant struct {
	User       string // login, lower case
	NoPassword bool
	AllHosts   bool
	Hosts      []string // device ids
	Until      time.Time
}

// ElevationSource gives the elevations in force (elevation.Store).
type ElevationSource interface {
	ActiveGrants(ctx context.Context) ([]ElevationGrant, error)
}

// SSHAuthority is what the devices need of the SSH certificate authority.
type SSHAuthority interface {
	// UserCAKeys returns the keys sshd trusts for user certificates, nil
	// when the authority is off.
	UserCAKeys(ctx context.Context) ([]string, error)
	// RevokedSerials returns the serials of revoked user certificates
	// still valid.
	RevokedSerials(ctx context.Context) ([]uint64, error)
	// HostCertificate returns a new host certificate when current is not
	// good any more, "" otherwise.
	HostCertificate(ctx context.Context, deviceID, deviceName string, names []string, hostKey, current string) (string, error)
}

// New returns a Service.
func New(pool *pgxpool.Pool, connect ConnectFunc, domain DomainFunc) *Service {
	return &Service{pool: pool, connect: connect, domain: domain, now: time.Now}
}

// ------------------------------------------------------------ secrets

func randomString(n int, alphabet string) (string, error) {
	var b strings.Builder
	max := big.NewInt(int64(len(alphabet)))
	for range n {
		i, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("random: %w", err)
		}
		b.WriteByte(alphabet[i.Int64()])
	}
	return b.String(), nil
}

func hashSecret(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

func newSecret(prefix string) (id, token string, hash []byte, err error) {
	if id, err = randomString(idLen, base62); err != nil {
		return "", "", nil, err
	}
	secret, err := randomString(secretLen, base62)
	if err != nil {
		return "", "", nil, err
	}
	return id, prefix + id + "_" + secret, hashSecret(secret), nil
}

func parseToken(prefix, v string) (id, secret string, ok bool) {
	rest, found := strings.CutPrefix(strings.TrimSpace(v), prefix)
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

// oneTimePassword returns the computer account's first password: long,
// random and with every character class so that the domain's complexity
// rule accepts it.
func oneTimePassword() (string, error) {
	for {
		p, err := randomString(28, base62)
		if err != nil {
			return "", err
		}
		if strings.ContainsFunc(p, unicode.IsUpper) && strings.ContainsFunc(p, unicode.IsLower) && strings.ContainsFunc(p, unicode.IsDigit) {
			return p, nil
		}
	}
}

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

func (s *Service) record(ctx context.Context, q db.Querier, e audit.Entry) error {
	if err := audit.Record(ctx, q, e); err != nil {
		return fmt.Errorf("audit %s: %w", e.Action, err)
	}
	return nil
}

func cleanName(name string, fe FieldErrors) string {
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		fe["name"] = "required"
	case utf8.RuneCountInString(name) > maxNameLen:
		fe["name"] = "too_long"
	case strings.ContainsFunc(name, unicode.IsControl):
		fe["name"] = "invalid"
	}
	return name
}

func cleanDescription(d string, fe FieldErrors) string {
	d = strings.TrimSpace(d)
	if utf8.RuneCountInString(d) > 256 || strings.ContainsFunc(d, unicode.IsControl) {
		fe["description"] = "invalid"
	}
	return d
}

// ------------------------------------------------------------ tokens

// Token is an enrollment token, without its secret.
type Token struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	OU        string    `json:"ou"`
	ExpiresAt time.Time `json:"expires_at"`
	UsesLeft  int       `json:"uses_left"`
	Used      int       `json:"used"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
	// NotifyEmail receives an e-mail when a computer enrolled with this
	// token is ready, or reports an error; empty: none.
	NotifyEmail string `json:"notify_email"`
}

// NewToken is the input of CreateToken.
type NewToken struct {
	Name string `json:"name"`
	// OU is the DN where computer accounts are created; empty for the
	// domain's Computers container.
	OU string `json:"ou"`
	// ExpiresInHours is between 1 and 720 (default 24).
	ExpiresInHours int `json:"expires_in_hours"`
	// Uses is how many servers the token may enroll, 1 to 1000 (default 1).
	Uses int `json:"uses"`
	// NotifyEmail: see Token.NotifyEmail.
	NotifyEmail string `json:"notify_email"`
}

const tokenCols = `id, name, ou, expires_at, uses_left, used, created_at, created_by, notify_email` //nolint:gosec // G101: column names, not a credential.

func scanToken(row pgx.Row, extra ...any) (Token, error) {
	var t Token
	dest := append([]any{&t.ID, &t.Name, &t.OU, &t.ExpiresAt, &t.UsesLeft, &t.Used, &t.CreatedAt, &t.CreatedBy, &t.NotifyEmail}, extra...)
	err := row.Scan(dest...)
	return t, err //nolint:wrapcheck // wrapped by callers.
}

// Tokens lists the enrollment tokens, newest first.
func (s *Service) Tokens(ctx context.Context) ([]Token, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+tokenCols+` FROM device_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list device tokens: %w", err)
	}
	ts, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Token, error) { return scanToken(r) })
	if err != nil {
		return nil, fmt.Errorf("list device tokens: %w", err)
	}
	return ts, nil
}

// CreateToken creates an enrollment token and returns it with its value,
// shown once.
func (s *Service) CreateToken(ctx context.Context, in NewToken) (Token, string, error) {
	fe := FieldErrors{}
	name := cleanName(in.Name, fe)
	if in.ExpiresInHours == 0 {
		in.ExpiresInHours = 24
	}
	if in.ExpiresInHours < 1 || in.ExpiresInHours > maxTokenHours {
		fe["expires_in_hours"] = "invalid"
	}
	if in.Uses == 0 {
		in.Uses = 1
	}
	if in.Uses < 1 || in.Uses > maxTokenUses {
		fe["uses"] = "invalid"
	}
	ou := strings.TrimSpace(in.OU)
	notify := cleanNotifyEmail(in.NotifyEmail, fe)
	if len(fe) > 0 {
		return Token{}, "", fe
	}
	if ou != "" {
		d, err := s.connect(ctx)
		if err != nil {
			return Token{}, "", err
		}
		ous, err := d.OUs(ctx)
		if err != nil {
			return Token{}, "", fmt.Errorf("list OUs: %w", err)
		}
		i := slices.IndexFunc(ous, func(o directory.OU) bool { return strings.EqualFold(o.DN, ou) })
		switch {
		case strings.EqualFold(ou, d.ComputersOU()):
			ou = ""
		case i < 0:
			return Token{}, "", FieldErrors{"ou": "not_found"}
		default:
			ou = ous[i].DN
		}
	}
	id, token, hash, err := newSecret(agentproto.EnrollPrefix)
	if err != nil {
		return Token{}, "", err
	}
	expires := s.now().Add(time.Duration(in.ExpiresInHours) * time.Hour)
	actor := audit.ActorFrom(ctx)
	var t Token
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		t, err = scanToken(tx.QueryRow(ctx, `
INSERT INTO device_tokens (id, name, secret_hash, ou, expires_at, uses_left, created_by, notify_email)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING `+tokenCols,
			id, name, hash, ou, expires, in.Uses, actor.Name, notify))
		if err != nil {
			return fmt.Errorf("create device token: %w", err)
		}
		return s.record(ctx, tx, audit.Entry{Action: "device_token.create", TargetType: TargetToken, TargetID: t.ID, TargetName: t.Name, After: t})
	})
	if err != nil {
		return Token{}, "", err //nolint:wrapcheck // wrapped inside.
	}
	return t, token, nil
}

// DeleteToken revokes an enrollment token. Devices it enrolled stay.
func (s *Service) DeleteToken(ctx context.Context, id string) error {
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		t, err := scanToken(tx.QueryRow(ctx, `DELETE FROM device_tokens WHERE id = $1 RETURNING `+tokenCols, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("delete device token: %w", err)
		}
		return s.record(ctx, tx, audit.Entry{Action: "device_token.delete", TargetType: TargetToken, TargetID: t.ID, TargetName: t.Name, Before: t})
	})
	return err //nolint:wrapcheck // wrapped inside.
}

// ------------------------------------------------------------ devices

// Device is an enrolled server.
type Device struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	DNSHostName string           `json:"dns_host_name"`
	ComputerDN  string           `json:"computer_dn"`
	Facts       agentproto.Facts `json:"facts"`
	EnrolledAt  time.Time        `json:"enrolled_at"`
	LastSeenAt  *time.Time       `json:"last_seen_at,omitempty"`
	LastSeenIP  string           `json:"last_seen_ip,omitempty"`
	// Joined tells whether the agent ever applied a policy: false while
	// the join that follows enrollment has not completed.
	Joined bool `json:"joined"`
	// UpToDate tells whether the server applied the current policy.
	UpToDate  bool   `json:"up_to_date"`
	LastError string `json:"last_error,omitempty"`
	// LAPS describes the local administrator password.
	LAPS LAPSStatus `json:"laps"`
	// Update is where the agent's self-update stands.
	Update DeviceUpdate `json:"update"`

	appliedRevision string
}

// AuditView is the device as recorded in audit.
func (d Device) AuditView() map[string]any {
	return map[string]any{"name": d.Name, "dns_host_name": d.DNSHostName, "computer_dn": d.ComputerDN, "os": d.Facts.OS}
}

const deviceCols = `id, name, dns_host_name, computer_dn, facts, enrolled_at, last_seen_at, last_seen_ip, applied_revision, last_error, ` + updateCols

func scanDevice(row pgx.Row, extra ...any) (Device, error) {
	var d Device
	var facts []byte
	dest := append([]any{&d.ID, &d.Name, &d.DNSHostName, &d.ComputerDN, &facts, &d.EnrolledAt, &d.LastSeenAt,
		&d.LastSeenIP, &d.appliedRevision, &d.LastError}, append(d.Update.dest(), extra...)...)
	if err := row.Scan(dest...); err != nil {
		return d, err //nolint:wrapcheck // wrapped by callers.
	}
	_ = json.Unmarshal(facts, &d.Facts)
	d.Joined = d.appliedRevision != ""
	return d, nil
}

// List returns the enrolled devices by name.
func (s *Service) List(ctx context.Context) ([]Device, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+deviceCols+` FROM devices ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	ds, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Device, error) { return scanDevice(r) })
	if err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	if len(ds) == 0 {
		return ds, nil
	}
	in, err := s.policyInputs(ctx, s.pool)
	if err != nil {
		return nil, err
	}
	laps, err := s.lapsStatuses(ctx)
	if err != nil {
		return nil, err
	}
	for i := range ds {
		ds[i].UpToDate = ds[i].appliedRevision != "" && ds[i].appliedRevision == in.policy(ds[i].ID, ds[i].Facts).Revision
		s.describeUpdate(&ds[i].Update, ds[i].Facts)
		ds[i].LAPS = in.settings.status(laps[ds[i].ID], in.settings.lapsEnabled(ds[i].Facts), lapsSupported(ds[i].Facts))
	}
	return ds, nil
}

// Delete removes a device and its computer account: the server can no
// longer authenticate to the domain nor to LibreDS.
func (s *Service) Delete(ctx context.Context, id string) error {
	d, err := scanDevice(s.pool.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("read device: %w", err)
	}
	dir, err := s.connect(ctx)
	if err != nil {
		return err
	}
	if err := dir.DeleteComputer(ctx, d.Name); err != nil && !errors.Is(err, directory.ErrNotFound) {
		return fmt.Errorf("delete computer account: %w", err)
	}
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM devices WHERE id = $1`, id); err != nil {
			return fmt.Errorf("delete device: %w", err)
		}
		for _, table := range []string{"hbac_rules", "sudo_rules", "elevation_rules"} {
			if _, err := tx.Exec(ctx, `UPDATE `+table+` SET hosts = array_remove(hosts, $1) WHERE $1 = ANY(hosts)`, id); err != nil {
				return fmt.Errorf("update rules: %w", err)
			}
		}
		return s.record(ctx, tx, audit.Entry{Action: "device.delete", TargetType: TargetDevice, TargetID: d.ID, TargetName: d.Name, Before: d.AuditView()})
	})
	return err //nolint:wrapcheck // wrapped inside.
}

// Enroll creates the computer account of a new server with a one-time
// password, and the device that its agent will authenticate as.
func (s *Service) Enroll(ctx context.Context, req agentproto.EnrollRequest, ip string) (agentproto.EnrollResponse, error) {
	tokID, secret, ok := parseToken(agentproto.EnrollPrefix, req.Token)
	if !ok {
		return agentproto.EnrollResponse{}, ErrInvalidToken
	}
	var hash []byte
	t, err := scanToken(s.pool.QueryRow(ctx, `SELECT `+tokenCols+`, secret_hash FROM device_tokens WHERE id = $1`, tokID), &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		hashSecret(secret)
		return agentproto.EnrollResponse{}, ErrInvalidToken
	}
	if err != nil {
		return agentproto.EnrollResponse{}, fmt.Errorf("read device token: %w", err)
	}
	if subtle.ConstantTimeCompare(hashSecret(secret), hash) != 1 || t.UsesLeft < 1 || !s.now().Before(t.ExpiresAt) {
		return agentproto.EnrollResponse{}, ErrInvalidToken
	}

	name, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(req.Facts.Hostname)), ".")
	if !samba.ValidComputerName(name) {
		return agentproto.EnrollResponse{}, FieldErrors{"hostname": "invalid"}
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE name = $1)`, name).Scan(&exists); err != nil {
		return agentproto.EnrollResponse{}, fmt.Errorf("check device: %w", err)
	}
	if exists {
		return agentproto.EnrollResponse{}, ErrDeviceExists
	}
	dir, err := s.connect(ctx)
	if err != nil {
		return agentproto.EnrollResponse{}, err
	}
	ou := t.OU
	if ou == "" {
		ou = dir.ComputersOU()
	}
	otp, err := oneTimePassword()
	if err != nil {
		return agentproto.EnrollResponse{}, err
	}
	c, err := dir.CreateComputer(ctx, name, ou, otp)
	if errors.Is(err, directory.ErrExists) {
		return agentproto.EnrollResponse{}, ErrComputerExists
	}
	if err != nil {
		return agentproto.EnrollResponse{}, fmt.Errorf("create computer account: %w", err)
	}

	devID, devSecret, devHash, err := newSecret(agentproto.DevicePrefix)
	if err != nil {
		_ = dir.DeleteComputer(ctx, name)
		return agentproto.EnrollResponse{}, err
	}
	facts := req.Facts
	facts.Hostname = name
	factsJSON, err := json.Marshal(facts)
	if err != nil {
		_ = dir.DeleteComputer(ctx, name)
		return agentproto.EnrollResponse{}, fmt.Errorf("encode facts: %w", err)
	}
	dom, err := s.domain(ctx)
	if err != nil {
		_ = dir.DeleteComputer(ctx, name)
		return agentproto.EnrollResponse{}, err
	}
	dnsName := name + "." + dom.Name
	ctx = audit.WithActor(ctx, audit.Actor{Name: "agent " + name, IP: ip, RequestID: audit.ActorFrom(ctx).RequestID})
	var pol agentproto.Policy
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE device_tokens SET uses_left = uses_left - 1, used = used + 1
WHERE id = $1 AND uses_left > 0 AND expires_at > now()`, t.ID)
		if err != nil {
			return fmt.Errorf("use device token: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrInvalidToken
		}
		d, err := scanDevice(tx.QueryRow(ctx, `
INSERT INTO devices (id, name, dns_host_name, computer_dn, secret_hash, token_id, facts, last_seen_at, last_seen_ip, notify_email)
VALUES ($1, $2, $3, $4, $5, $6, $7, now(), $8, $9) RETURNING `+deviceCols,
			devID, name, dnsName, c.DN, devHash, t.ID, factsJSON, ip, t.NotifyEmail))
		if isUnique(err) {
			return ErrDeviceExists
		}
		if err != nil {
			return fmt.Errorf("create device: %w", err)
		}
		in, err := s.policyInputsWith(ctx, tx, dom)
		if err != nil {
			return err
		}
		pol = in.policy(d.ID, req.Facts)
		return s.record(ctx, tx, audit.Entry{Action: "device.enroll", TargetType: TargetDevice, TargetID: d.ID, TargetName: d.Name,
			After: d.AuditView(), Details: map[string]any{"token": t.Name, "token_id": t.ID}})
	})
	if err != nil {
		_ = dir.DeleteComputer(ctx, name)
		return agentproto.EnrollResponse{}, err //nolint:wrapcheck // wrapped inside.
	}
	return agentproto.EnrollResponse{
		DeviceID: devID, Secret: devSecret, ComputerName: strings.ToUpper(name), OneTimePassword: otp, Policy: pol,
	}, nil
}

// Authenticate returns the device a secret belongs to.
func (s *Service) Authenticate(ctx context.Context, token string) (Device, error) {
	id, secret, ok := parseToken(agentproto.DevicePrefix, token)
	if !ok {
		return Device{}, ErrInvalidToken
	}
	var hash []byte
	d, err := scanDevice(s.pool.QueryRow(ctx, `SELECT `+deviceCols+`, secret_hash FROM devices WHERE id = $1`, id), &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		hashSecret(secret)
		return Device{}, ErrInvalidToken
	}
	if err != nil {
		return Device{}, fmt.Errorf("read device: %w", err)
	}
	if subtle.ConstantTimeCompare(hashSecret(secret), hash) != 1 {
		return Device{}, ErrInvalidToken
	}
	return d, nil
}

// SyncResult is the answer to an agent's sync.
type SyncResult struct {
	Policy             agentproto.Policy
	LAPS               *agentproto.LAPSRequest
	LAPSAck            string
	SSHHostCertificate string
	Update             *agentproto.AgentUpdate
	UpdateAck          string
}

// Sync records what a device reports and returns its policy.
func (s *Service) Sync(ctx context.Context, d Device, req agentproto.SyncRequest, ip string) (SyncResult, error) {
	facts := req.Facts
	facts.Hostname = d.Name
	factsJSON, err := json.Marshal(facts)
	if err != nil {
		return SyncResult{}, fmt.Errorf("encode facts: %w", err)
	}
	msg := strings.ToValidUTF8(req.Error, "?")
	if len(msg) > maxErrorLen {
		msg = msg[:maxErrorLen]
	}
	rev := req.AppliedRevision
	if len(rev) > 64 {
		rev = rev[:64]
	}
	// An agent that just started has applied nothing yet in this run: what
	// it applied before stays in place (files, groups) until it does.
	// The row is locked first, so that one sync only moves the
	// notification state (notifyState) and sends its e-mail.
	var (
		applied, notifyEmail, oldState, tokenName, ou string
		enrolledAt                                    time.Time
		send                                          *notification
	)
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT d.notify_state, d.notify_email, d.computer_dn, d.enrolled_at, COALESCE(t.name, '')
FROM devices d LEFT JOIN device_tokens t ON t.id = d.token_id WHERE d.id = $1 FOR UPDATE OF d`, d.ID).Scan(&oldState, &notifyEmail, &ou, &enrolledAt, &tokenName)
		if err != nil {
			return fmt.Errorf("read device: %w", err)
		}
		if err := tx.QueryRow(ctx, `UPDATE devices SET facts = $2, last_seen_at = now(), last_seen_ip = $3,
applied_revision = COALESCE(NULLIF($4, ''), applied_revision), last_error = $5 WHERE id = $1 RETURNING applied_revision`,
			d.ID, factsJSON, ip, rev, msg).Scan(&applied); err != nil {
			return fmt.Errorf("update device: %w", err)
		}
		if notifyEmail == "" {
			return nil
		}
		if state := notifyState(oldState, applied, msg); state != oldState {
			if _, err := tx.Exec(ctx, `UPDATE devices SET notify_state = $2 WHERE id = $1`, d.ID, state); err != nil {
				return fmt.Errorf("update device: %w", err)
			}
			send = &notification{to: notifyEmail, state: state, device: d, facts: facts, tokenName: tokenName,
				ou: parentDN(ou), errMsg: msg, enrolledAt: enrolledAt, at: s.now()}
		}
		return nil
	})
	if err != nil {
		return SyncResult{}, err //nolint:wrapcheck // wrapped inside.
	}
	if send != nil {
		s.notify(ctx, *send, ip)
	}
	in, err := s.policyInputs(ctx, s.pool)
	if err != nil {
		return SyncResult{}, err
	}
	res := SyncResult{Policy: in.policy(d.ID, facts)}
	if res.LAPS, res.LAPSAck, err = s.syncLAPS(ctx, lapsSubject{deviceLAPS, d.ID, d.Name}, in.settings.lapsEnabled(facts) && lapsSupported(facts), req.LAPS, in.settings); err != nil {
		return SyncResult{}, err
	}
	if h := req.SSHHost; h != nil && h.PublicKey != "" && res.Policy.SSH != nil && s.SSH != nil {
		names := []string{d.Name}
		if d.DNSHostName != "" {
			names = append(names, d.DNSHostName)
		}
		cert, err := s.SSH.HostCertificate(ctx, d.ID, d.Name, names, h.PublicKey, h.Certificate)
		switch {
		case errors.Is(err, sshca.ErrBadKey):
			// A host key the authority does not sign (DSA): no certificate.
		case err != nil:
			return SyncResult{}, fmt.Errorf("SSH host certificate: %w", err)
		default:
			res.SSHHostCertificate = cert
		}
	}
	if res.Update, res.UpdateAck, err = s.syncUpdate(ctx, d, facts, applied, req.Update); err != nil {
		return SyncResult{}, err
	}
	return res, nil
}

// ------------------------------------------------------------ settings

// Settings apply to every server.
type Settings struct {
	// ShortNames: accounts are known by their name alone on servers.
	ShortNames bool `json:"short_names"`
	// LAPSWindows and LAPSLinux: the agent manages the password of the
	// built-in administrator (Windows) or of root (Linux).
	LAPSWindows bool `json:"laps_windows"`
	LAPSLinux   bool `json:"laps_linux"`
	// LAPSControllers: the libreds-dc companion manages the password of
	// root on the domain controllers' hosts.
	LAPSControllers bool `json:"laps_controllers"`
	// LAPSMaxAgeDays: the password changes after this many days.
	LAPSMaxAgeDays int `json:"laps_max_age_days"`
	// LAPSAfterReadHours: the password changes this many hours after it
	// was shown in the console; 0: it does not.
	LAPSAfterReadHours int `json:"laps_after_read_hours"`
}

// SettingsInput changes some settings; nil fields are kept.
type SettingsInput struct {
	ShortNames         *bool `json:"short_names"`
	LAPSWindows        *bool `json:"laps_windows"`
	LAPSLinux          *bool `json:"laps_linux"`
	LAPSControllers    *bool `json:"laps_controllers"`
	LAPSMaxAgeDays     *int  `json:"laps_max_age_days"`
	LAPSAfterReadHours *int  `json:"laps_after_read_hours"`
}

// Settings returns the server settings.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	return readSettings(ctx, s.pool)
}

func readSettings(ctx context.Context, q db.Querier) (Settings, error) {
	var st Settings
	if err := q.QueryRow(ctx, `SELECT short_names, laps_windows, laps_linux, laps_controllers, laps_max_age_days, laps_after_read_hours FROM device_settings`).
		Scan(&st.ShortNames, &st.LAPSWindows, &st.LAPSLinux, &st.LAPSControllers, &st.LAPSMaxAgeDays, &st.LAPSAfterReadHours); err != nil {
		return st, fmt.Errorf("read device settings: %w", err)
	}
	return st, nil
}

// UpdateSettings changes the server settings.
func (s *Service) UpdateSettings(ctx context.Context, in SettingsInput) (Settings, error) {
	var after Settings
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := readSettings(ctx, tx)
		if err != nil {
			return err
		}
		after = before
		set := func(dst *bool, v *bool) {
			if v != nil {
				*dst = *v
			}
		}
		set(&after.ShortNames, in.ShortNames)
		set(&after.LAPSWindows, in.LAPSWindows)
		set(&after.LAPSLinux, in.LAPSLinux)
		set(&after.LAPSControllers, in.LAPSControllers)
		fe := FieldErrors{}
		if in.LAPSMaxAgeDays != nil {
			if *in.LAPSMaxAgeDays < 1 || *in.LAPSMaxAgeDays > 365 {
				fe["laps_max_age_days"] = "out_of_range"
			}
			after.LAPSMaxAgeDays = *in.LAPSMaxAgeDays
		}
		if in.LAPSAfterReadHours != nil {
			if *in.LAPSAfterReadHours < 0 || *in.LAPSAfterReadHours > 168 {
				fe["laps_after_read_hours"] = "out_of_range"
			}
			after.LAPSAfterReadHours = *in.LAPSAfterReadHours
		}
		if len(fe) > 0 {
			return fe
		}
		if _, err := tx.Exec(ctx, `UPDATE device_settings SET short_names = $1, laps_windows = $2, laps_linux = $3,
laps_max_age_days = $4, laps_after_read_hours = $5, laps_controllers = $6, updated_at = now()`,
			after.ShortNames, after.LAPSWindows, after.LAPSLinux, after.LAPSMaxAgeDays, after.LAPSAfterReadHours, after.LAPSControllers); err != nil {
			return fmt.Errorf("update device settings: %w", err)
		}
		return s.record(ctx, tx, audit.Entry{Action: "device_settings.update", TargetType: TargetSettings, TargetName: "servers", Before: before, After: after})
	})
	if err != nil {
		return Settings{}, err //nolint:wrapcheck // wrapped inside.
	}
	return after, nil
}

// ------------------------------------------------------------ policy

type ruleRow struct {
	groups     []string
	allHosts   bool
	hosts      []string
	noPassword bool
}

type policyInputs struct {
	ssh      []string // user CA keys
	revoked  []uint64 // revoked user certificates
	cas      []string
	auth     []string
	sc       *agentproto.SmartCardPolicy
	keys     []agentproto.SSHUserKeys
	elev     []ElevationGrant
	domain   agentproto.Domain
	settings Settings
	hbac     []ruleRow
	sudo     []ruleRow
}

func (s *Service) policyInputs(ctx context.Context, q db.Querier) (policyInputs, error) {
	dom, err := s.domain(ctx)
	if err != nil {
		return policyInputs{}, err
	}
	return s.policyInputsWith(ctx, q, dom)
}

func (s *Service) policyInputsWith(ctx context.Context, q db.Querier, dom agentproto.Domain) (policyInputs, error) {
	in := policyInputs{domain: dom, cas: s.TrustedCAs}
	var err error
	if s.IntegratedAuthHosts != nil {
		if in.auth, err = s.IntegratedAuthHosts(ctx); err != nil {
			return in, fmt.Errorf("integrated authentication hosts: %w", err)
		}
	}
	if s.SSH != nil {
		if in.ssh, err = s.SSH.UserCAKeys(ctx); err != nil {
			return in, fmt.Errorf("SSH authority: %w", err)
		}
		if len(in.ssh) > 0 {
			if in.revoked, err = s.SSH.RevokedSerials(ctx); err != nil {
				return in, fmt.Errorf("SSH authority: %w", err)
			}
		}
	}
	if s.SSHKeys != nil {
		if in.keys, err = s.SSHKeys.AuthorizedKeys(ctx); err != nil {
			return in, fmt.Errorf("SSH keys: %w", err)
		}
	}
	if s.Elevations != nil {
		if in.elev, err = s.Elevations.ActiveGrants(ctx); err != nil {
			return in, fmt.Errorf("elevations: %w", err)
		}
	}
	if s.SmartCard != nil {
		if in.sc, err = s.SmartCard.AgentPolicy(ctx); err != nil {
			return in, fmt.Errorf("smart cards: %w", err)
		}
	}
	if in.settings, err = readSettings(ctx, q); err != nil {
		return in, err
	}
	load := func(query string) ([]ruleRow, error) {
		rows, err := q.Query(ctx, query)
		if err != nil {
			return nil, fmt.Errorf("load rules: %w", err)
		}
		out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ruleRow, error) {
			var rr ruleRow
			err := r.Scan(&rr.groups, &rr.allHosts, &rr.hosts, &rr.noPassword)
			return rr, err //nolint:wrapcheck // wrapped below.
		})
		if err != nil {
			return nil, fmt.Errorf("load rules: %w", err)
		}
		return out, nil
	}
	if in.hbac, err = load(`SELECT groups, all_hosts, hosts, false FROM hbac_rules WHERE enabled`); err != nil {
		return in, err
	}
	if in.sudo, err = load(`SELECT groups, all_hosts, hosts, no_password FROM sudo_rules WHERE enabled`); err != nil {
		return in, err
	}
	return in, nil
}

// sudoGrants merges the enabled sudo rules that apply, per group: a group
// needs no password if any of its rules says so.
func (in policyInputs) sudoGrants(applies func(ruleRow) bool) []agentproto.SudoGrant {
	nopw := map[string]bool{}
	for _, r := range in.sudo {
		if applies(r) {
			for _, g := range r.groups {
				g = strings.ToLower(g)
				nopw[g] = nopw[g] || r.noPassword
			}
		}
	}
	sudo := []agentproto.SudoGrant{}
	for g, np := range nopw {
		sudo = append(sudo, agentproto.SudoGrant{Group: g, NoPassword: np})
	}
	slices.SortFunc(sudo, func(a, b agentproto.SudoGrant) int { return strings.Compare(a.Group, b.Group) })
	return sudo
}

// ControllerSudo returns the sudo grants of the domain controllers: the
// enabled rules for all servers (a rule naming servers targets enrolled
// devices only).
func (s *Service) ControllerSudo(ctx context.Context) ([]agentproto.SudoGrant, error) {
	in, err := s.policyInputsWith(ctx, s.pool, agentproto.Domain{})
	if err != nil {
		return nil, err
	}
	return in.sudoGrants(func(r ruleRow) bool { return r.allHosts }), nil
}

// policy computes the policy of one device from what its agent reports.
// Group names are lower case: SSSD reports AD names in lower case.
func (in policyInputs) policy(deviceID string, facts agentproto.Facts) agentproto.Policy {
	applies := func(r ruleRow) bool { return r.allHosts || slices.Contains(r.hosts, deviceID) }
	login := []string{}
	for _, r := range in.hbac {
		if applies(r) {
			for _, g := range r.groups {
				login = append(login, strings.ToLower(g))
			}
		}
	}
	slices.Sort(login)
	login = slices.Compact(login)
	sudo := in.sudoGrants(applies)
	dom := in.domain
	if dom.Controllers == nil {
		dom.Controllers = []agentproto.Controller{}
	}
	p := agentproto.Policy{Domain: dom, ShortNames: in.settings.ShortNames, LoginGroups: login, Sudo: sudo, TrustedCAs: in.cas,
		IntegratedAuthHosts: in.auth, SmartCard: in.sc}
	if len(in.ssh) > 0 {
		p.SSH = &agentproto.SSHPolicy{UserCAKeys: in.ssh, RevokedSerials: in.revoked}
	}
	// Only to agents that write them: an older agent's policy, and its
	// revision, stay the same.
	if len(in.keys) > 0 && slices.Contains(facts.Features, agentproto.FeatureSSHKeys) {
		p.SSHKeys = in.keys
	}
	if slices.Contains(facts.Features, agentproto.FeatureElevation) {
		for _, g := range in.elev {
			if g.AllHosts || slices.Contains(g.Hosts, deviceID) {
				p.Elevations = append(p.Elevations, agentproto.Elevation{User: g.User, NoPassword: g.NoPassword,
					Until: g.Until.UTC().Truncate(time.Second).Format(time.RFC3339)})
			}
		}
		slices.SortFunc(p.Elevations, func(a, b agentproto.Elevation) int {
			return strings.Compare(a.User+" "+a.Until, b.User+" "+b.Until)
		})
		p.Elevations = slices.Compact(p.Elevations)
	}
	b, _ := json.Marshal(p) //nolint:errchkjson // plain struct.
	sum := sha256.Sum256(b)
	p.Revision = hex.EncodeToString(sum[:8])
	return p
}

// Directory opens the directory connector (for tests and tools).
func (s *Service) Directory(ctx context.Context) (Directory, error) { return s.connect(ctx) }

// Domain describes the domain and its active controllers, primary first.
func (s *Service) Domain(ctx context.Context) (agentproto.Domain, error) { return s.domain(ctx) }
