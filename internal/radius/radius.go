// Package radius configures RADIUS / 802.1X: FreeRADIUS runs on the domain
// controllers, set up by libreds-dc from the policy this package computes.
// LibreDS keeps the clients (access points, switches, VPN gateways) with
// their shared secrets sealed with the master key, and the rules giving
// access by group, with a VLAN. Users sign in with their directory
// password (PEAP-MSCHAPv2, PAP), checked by the controller's Samba.
package radius

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/selftls"
)

const (
	// eventRetention is how long authentications are kept.
	eventRetention = 90 * 24 * time.Hour
	// maxEvents is the most events taken from one report.
	maxEvents = 1000
	// certRenew: a server certificate expiring sooner is replaced.
	certRenew = 30 * 24 * time.Hour
	// membersTTL is how long the group members are cached (the two
	// controllers ask every minute).
	membersTTL = 30 * time.Second
	secretLen  = 24
	maxGroups  = 50
	maxClients = 500
)

// Errors.
var (
	ErrNotFound = errors.New("radius: not found")
	// ErrConflict: a client with this name or address exists.
	ErrConflict = errors.New("radius: already exists")
	// ErrInUse: the client is named by a rule.
	ErrInUse = errors.New("radius: client used by a rule")
)

// FieldErrors maps JSON fields to error codes.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

// Directory is what the rules need from the directory.
type Directory interface {
	Users(ctx context.Context) ([]directory.User, error)
	Groups(ctx context.Context) ([]directory.Group, error)
}

// Settings of RADIUS.
type Settings struct {
	Enabled bool `json:"enabled"`
	// EAPTLS accepts the certificates of the smart card authority (cards,
	// tokens) in EAP-TLS, beside PEAP.
	EAPTLS    bool      `json:"eap_tls"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// Client is a network device allowed to query the controllers.
type Client struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Address     string `json:"address"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	// RequireMessageAuthenticator drops the requests without a
	// Message-Authenticator attribute (BlastRADIUS); off, FreeRADIUS
	// requires it once the client has sent it.
	RequireMessageAuthenticator bool       `json:"require_message_authenticator"`
	SecretHint                  string     `json:"secret_hint"`
	CreatedAt                   time.Time  `json:"created_at"`
	CreatedBy                   string     `json:"created_by,omitempty"`
	UpdatedAt                   time.Time  `json:"updated_at"`
	LastSeenAt                  *time.Time `json:"last_seen_at,omitempty"`
}

// AuditView is what the audit records (never the secret).
func (c Client) AuditView() map[string]any {
	return map[string]any{"name": c.Name, "address": c.Address, "description": c.Description, "enabled": c.Enabled,
		"require_message_authenticator": c.RequireMessageAuthenticator}
}

// ClientInput creates or changes a client; nil fields are kept. Secret is
// only read at creation (empty: generated); see RotateSecret.
type ClientInput struct {
	Name        *string `json:"name"`
	Address     *string `json:"address"`
	Description *string `json:"description"`
	Enabled     *bool   `json:"enabled"`
	// RequireMessageAuthenticator defaults to true at creation.
	RequireMessageAuthenticator *bool   `json:"require_message_authenticator"`
	Secret                      *string `json:"secret"`
}

// Rule gives the members of some groups access through some clients.
type Rule struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Position int       `json:"position"`
	Groups   []string  `json:"groups"`
	Clients  []string  `json:"clients"` // client IDs; empty: all
	VLAN     string    `json:"vlan"`
	Enabled  bool      `json:"enabled"`
	Created  time.Time `json:"created_at"`
	Updated  time.Time `json:"updated_at"`
}

// AuditView is what the audit records.
func (r Rule) AuditView() map[string]any {
	return map[string]any{"name": r.Name, "groups": r.Groups, "clients": r.Clients, "vlan": r.VLAN, "enabled": r.Enabled, "position": r.Position}
}

// RuleInput creates or changes a rule; nil fields are kept.
type RuleInput struct {
	Name    *string   `json:"name"`
	Groups  *[]string `json:"groups"`
	Clients *[]string `json:"clients"`
	VLAN    *string   `json:"vlan"`
	Enabled *bool     `json:"enabled"`
}

// Event is an authentication reported by a controller.
type Event struct {
	ID           int64     `json:"id"`
	At           time.Time `json:"at"`
	ControllerID string    `json:"controller_id,omitempty"`
	Controller   string    `json:"controller"`
	ClientID     string    `json:"client_id,omitempty"`
	Client       string    `json:"client"`
	Username     string    `json:"username"`
	MAC          string    `json:"mac"`
	Method       string    `json:"method"`
	Result       string    `json:"result"`
	Reason       string    `json:"reason"`
	Rule         string    `json:"rule"`
	VLAN         string    `json:"vlan"`
}

// EventFilter selects events (newest first).
type EventFilter struct {
	User     string
	Result   string
	ClientID string
	Before   int64 // events with a smaller ID
	Limit    int
}

// ControllerState is FreeRADIUS on one controller.
type ControllerState struct {
	ControllerID string     `json:"controller_id"`
	Hostname     string     `json:"hostname"`
	Installed    bool       `json:"installed"`
	Running      bool       `json:"running"`
	Version      string     `json:"version"`
	Revision     string     `json:"revision"`
	Error        string     `json:"error,omitempty"`
	CertNotAfter *time.Time `json:"cert_not_after,omitempty"`
	CertSHA256   string     `json:"cert_sha256"`
	// SelfSigned: the controller presents its own certificate (the
	// console has no internal CA).
	SelfSigned bool      `json:"self_signed"`
	ReportedAt time.Time `json:"reported_at"`
}

// Controller identifies the controller asking for the policy.
type Controller struct {
	ID       string
	Hostname string
}

// Service implements RADIUS.
type Service struct {
	pool *pgxpool.Pool
	box  *secretbox.Box
	now  func() time.Time

	// Dir opens the directory (nil: rules have no members).
	Dir func(ctx context.Context) (Directory, error)
	// Sign issues a server certificate with the internal CA for a key
	// held by a controller, and CA returns that CA (PEM, SHA-256 of its
	// DER); both nil without an internal CA: the controllers then present
	// a self-signed certificate.
	Sign func(names []string, pub any) (selftls.Signed, error)
	CA   func() (pemText, sha string, err error)
	// Certificates returns the smart card authority and the certificates
	// EAP-TLS accepts (smartcard.Service.RADIUSCertificates); nil: none.
	Certificates func(ctx context.Context) (string, []dcproto.RADIUSCertificate, error)

	mu        sync.Mutex
	cachedAt  time.Time
	users     []directory.User
	groups    []directory.Group
	lastPurge time.Time
	// lastTPurge: the TACACS+ events' (tacacs.go).
	lastTPurge time.Time
}

// New returns a Service.
func New(pool *pgxpool.Pool, box *secretbox.Box) *Service {
	return &Service{pool: pool, box: box, now: time.Now}
}

func secretAD(id string) []byte { return []byte("radius-client:" + id) }

// ------------------------------------------------------------- settings

// Settings returns the settings.
func (s *Service) Settings(ctx context.Context) (Settings, error) { return readSettings(ctx, s.pool) }

func readSettings(ctx context.Context, q db.Querier) (Settings, error) {
	var st Settings
	if err := q.QueryRow(ctx, `SELECT enabled, eap_tls, updated_at, updated_by FROM radius_settings`).Scan(&st.Enabled, &st.EAPTLS, &st.UpdatedAt, &st.UpdatedBy); err != nil {
		return st, fmt.Errorf("read RADIUS settings: %w", err)
	}
	return st, nil
}

// SettingsInput changes the settings; nil fields are kept.
type SettingsInput struct {
	Enabled *bool `json:"enabled"`
	EAPTLS  *bool `json:"eap_tls"`
}

// SetEnabled turns RADIUS on or off on the controllers.
func (s *Service) SetEnabled(ctx context.Context, enabled bool) (Settings, error) {
	return s.UpdateSettings(ctx, SettingsInput{Enabled: &enabled})
}

// UpdateSettings changes the settings.
func (s *Service) UpdateSettings(ctx context.Context, in SettingsInput) (Settings, error) {
	var after Settings
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := readSettings(ctx, tx)
		if err != nil {
			return err
		}
		next := before
		if in.Enabled != nil {
			next.Enabled = *in.Enabled
		}
		if in.EAPTLS != nil {
			next.EAPTLS = *in.EAPTLS
		}
		if _, err := tx.Exec(ctx, `UPDATE radius_settings SET enabled = $1, eap_tls = $2, updated_at = now(), updated_by = $3`,
			next.Enabled, next.EAPTLS, audit.ActorFrom(ctx).Name); err != nil {
			return fmt.Errorf("update RADIUS settings: %w", err)
		}
		if after, err = readSettings(ctx, tx); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "radius.settings_update", TargetType: "settings", TargetName: "radius",
			Before: map[string]any{"enabled": before.Enabled, "eap_tls": before.EAPTLS},
			After:  map[string]any{"enabled": after.Enabled, "eap_tls": after.EAPTLS}})
	})
	if err != nil {
		return Settings{}, err //nolint:wrapcheck // wrapped inside.
	}
	return after, nil
}

// -------------------------------------------------------------- clients

const clientCols = `id, name, address, description, enabled, require_message_authenticator, secret_hint, created_at, created_by, updated_at, last_seen_at`

func scanClient(row pgx.Row) (Client, error) {
	var c Client
	err := row.Scan(&c.ID, &c.Name, &c.Address, &c.Description, &c.Enabled, &c.RequireMessageAuthenticator, &c.SecretHint, &c.CreatedAt, &c.CreatedBy, &c.UpdatedAt, &c.LastSeenAt)
	return c, err //nolint:wrapcheck // callers wrap.
}

// Clients lists the clients by name.
func (s *Service) Clients(ctx context.Context) ([]Client, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+clientCols+` FROM radius_clients ORDER BY lower(name)`)
	if err != nil {
		return nil, fmt.Errorf("list RADIUS clients: %w", err)
	}
	defer rows.Close()
	out := []Client{}
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, fmt.Errorf("list RADIUS clients: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx rows error.
}

func getClient(ctx context.Context, q db.Querier, id string) (Client, error) {
	if !validUUID(id) {
		return Client{}, ErrNotFound
	}
	c, err := scanClient(q.QueryRow(ctx, `SELECT `+clientCols+` FROM radius_clients WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	if err != nil {
		return Client{}, fmt.Errorf("read RADIUS client: %w", err)
	}
	return c, nil
}

// CreateClient adds a client. The secret (generated when none is given)
// is returned once; it is stored sealed.
func (s *Service) CreateClient(ctx context.Context, in ClientInput) (Client, string, error) {
	fe := FieldErrors{}
	name, addr, desc := "", "", ""
	if in.Name != nil {
		name = strings.TrimSpace(*in.Name)
	}
	if in.Address != nil {
		addr = *in.Address
	}
	if in.Description != nil {
		desc = strings.TrimSpace(*in.Description)
	}
	checkName(fe, "name", name)
	addr = checkAddress(fe, addr)
	checkDescription(fe, desc)
	secret := ""
	if in.Secret != nil {
		secret = *in.Secret
	}
	if secret == "" {
		secret = newSecret()
	} else if !validSecret(secret) {
		fe["secret"] = "invalid"
	}
	if len(fe) > 0 {
		return Client{}, "", fe
	}
	enabled := in.Enabled == nil || *in.Enabled
	requireMA := in.RequireMessageAuthenticator == nil || *in.RequireMessageAuthenticator
	var c Client
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM radius_clients`).Scan(&n); err != nil {
			return fmt.Errorf("count RADIUS clients: %w", err)
		}
		if n >= maxClients {
			return FieldErrors{"name": "too_many"}
		}
		if err := checkUnique(ctx, tx, "", name, addr); err != nil {
			return err
		}
		var id string
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()`).Scan(&id); err != nil {
			return fmt.Errorf("new RADIUS client: %w", err)
		}
		sealed, err := s.seal(secret, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO radius_clients (id, name, address, description, enabled, require_message_authenticator, secret, secret_hint, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, id, name, addr, desc, enabled, requireMA, sealed, hint(secret), audit.ActorFrom(ctx).Name); err != nil {
			return uniqueErr(err, "create RADIUS client")
		}
		if c, err = getClient(ctx, tx, id); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "radius.client_create", TargetType: "radius_client", TargetID: id, TargetName: name, After: c.AuditView()})
	})
	if err != nil {
		return Client{}, "", err //nolint:wrapcheck // wrapped inside.
	}
	return c, secret, nil
}

// UpdateClient changes a client (not its secret).
func (s *Service) UpdateClient(ctx context.Context, id string, in ClientInput) (Client, error) {
	var after Client
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := getClient(ctx, tx, id)
		if err != nil {
			return err
		}
		after = before
		fe := FieldErrors{}
		if in.Name != nil {
			after.Name = strings.TrimSpace(*in.Name)
			checkName(fe, "name", after.Name)
		}
		if in.Address != nil {
			after.Address = checkAddress(fe, *in.Address)
		}
		if in.Description != nil {
			after.Description = strings.TrimSpace(*in.Description)
			checkDescription(fe, after.Description)
		}
		if in.Enabled != nil {
			after.Enabled = *in.Enabled
		}
		if in.RequireMessageAuthenticator != nil {
			after.RequireMessageAuthenticator = *in.RequireMessageAuthenticator
		}
		if in.Secret != nil {
			fe["secret"] = "read_only"
		}
		if len(fe) > 0 {
			return fe
		}
		if err := checkUnique(ctx, tx, id, after.Name, after.Address); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE radius_clients SET name = $2, address = $3, description = $4, enabled = $5,
			require_message_authenticator = $6, updated_at = now() WHERE id = $1`,
			id, after.Name, after.Address, after.Description, after.Enabled, after.RequireMessageAuthenticator); err != nil {
			return uniqueErr(err, "update RADIUS client")
		}
		if after, err = getClient(ctx, tx, id); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "radius.client_update", TargetType: "radius_client", TargetID: id, TargetName: after.Name,
			Before: before.AuditView(), After: after.AuditView()})
	})
	if err != nil {
		return Client{}, err //nolint:wrapcheck // wrapped inside.
	}
	return after, nil
}

// RotateSecret gives a client a new secret (generated when empty),
// returned once.
func (s *Service) RotateSecret(ctx context.Context, id, secret string) (Client, string, error) {
	if secret == "" {
		secret = newSecret()
	} else if !validSecret(secret) {
		return Client{}, "", FieldErrors{"secret": "invalid"}
	}
	var c Client
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if c, err = getClient(ctx, tx, id); err != nil {
			return err
		}
		sealed, err := s.seal(secret, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE radius_clients SET secret = $2, secret_hint = $3, updated_at = now() WHERE id = $1`, id, sealed, hint(secret)); err != nil {
			return fmt.Errorf("update RADIUS secret: %w", err)
		}
		if c, err = getClient(ctx, tx, id); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "radius.client_secret", TargetType: "radius_client", TargetID: id, TargetName: c.Name})
	})
	if err != nil {
		return Client{}, "", err //nolint:wrapcheck // wrapped inside.
	}
	return c, secret, nil
}

// DeleteClient removes a client that no rule names.
func (s *Service) DeleteClient(ctx context.Context, id string) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		c, err := getClient(ctx, tx, id)
		if err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM radius_rules WHERE $1 = ANY(clients))`, id).Scan(&used); err != nil {
			return fmt.Errorf("read RADIUS rules: %w", err)
		}
		if used {
			return ErrInUse
		}
		if _, err := tx.Exec(ctx, `DELETE FROM radius_clients WHERE id = $1`, id); err != nil {
			return fmt.Errorf("delete RADIUS client: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "radius.client_delete", TargetType: "radius_client", TargetID: id, TargetName: c.Name, Before: c.AuditView()})
	})
}

func (s *Service) seal(secret, id string) ([]byte, error) {
	if s.box == nil {
		return nil, errors.New("radius: no key to seal the secrets")
	}
	b, err := s.box.Seal([]byte(secret), secretAD(id))
	if err != nil {
		return nil, fmt.Errorf("seal RADIUS secret: %w", err)
	}
	return b, nil
}

func checkUnique(ctx context.Context, tx pgx.Tx, id, name, addr string) error {
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM radius_clients WHERE ($1 = '' OR id::text <> $1) AND (lower(name) = lower($2) OR address = $3)`,
		id, name, addr).Scan(&n); err != nil {
		return fmt.Errorf("check RADIUS client: %w", err)
	}
	if n > 0 {
		return ErrConflict
	}
	return nil
}

func uniqueErr(err error, what string) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return ErrConflict
	}
	return fmt.Errorf("%s: %w", what, err)
}

// ---------------------------------------------------------------- rules

const ruleCols = `id, name, position, groups, clients::text[], vlan, enabled, created_at, updated_at`

func scanRule(row pgx.Row) (Rule, error) {
	var r Rule
	err := row.Scan(&r.ID, &r.Name, &r.Position, &r.Groups, &r.Clients, &r.VLAN, &r.Enabled, &r.Created, &r.Updated)
	if r.Groups == nil {
		r.Groups = []string{}
	}
	if r.Clients == nil {
		r.Clients = []string{}
	}
	return r, err //nolint:wrapcheck // callers wrap.
}

// Rules lists the rules in evaluation order.
func (s *Service) Rules(ctx context.Context) ([]Rule, error) { return listRules(ctx, s.pool) }

func listRules(ctx context.Context, q db.Querier) ([]Rule, error) {
	rows, err := q.Query(ctx, `SELECT `+ruleCols+` FROM radius_rules ORDER BY position, created_at`)
	if err != nil {
		return nil, fmt.Errorf("list RADIUS rules: %w", err)
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, fmt.Errorf("list RADIUS rules: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx rows error.
}

func getRule(ctx context.Context, q db.Querier, id string) (Rule, error) {
	if !validUUID(id) {
		return Rule{}, ErrNotFound
	}
	r, err := scanRule(q.QueryRow(ctx, `SELECT `+ruleCols+` FROM radius_rules WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Rule{}, ErrNotFound
	}
	if err != nil {
		return Rule{}, fmt.Errorf("read RADIUS rule: %w", err)
	}
	return r, nil
}

// CreateRule adds a rule at the end.
func (s *Service) CreateRule(ctx context.Context, in RuleInput) (Rule, error) {
	r := Rule{Enabled: true, Groups: []string{}, Clients: []string{}}
	if in.Name == nil || in.Groups == nil {
		fe := FieldErrors{}
		if in.Name == nil {
			fe["name"] = "required"
		}
		if in.Groups == nil {
			fe["groups"] = "required"
		}
		return Rule{}, fe
	}
	var out Rule
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := s.applyRule(ctx, tx, &r, in); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO radius_rules (name, position, groups, clients, vlan, enabled)
			VALUES ($1, (SELECT coalesce(max(position), 0) + 1 FROM radius_rules), $2, $3::uuid[], $4, $5) RETURNING id`,
			r.Name, r.Groups, r.Clients, r.VLAN, r.Enabled).Scan(&r.ID); err != nil {
			return fmt.Errorf("create RADIUS rule: %w", err)
		}
		var err error
		if out, err = getRule(ctx, tx, r.ID); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "radius.rule_create", TargetType: "radius_rule", TargetID: out.ID, TargetName: out.Name, After: out.AuditView()})
	})
	if err != nil {
		return Rule{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

// UpdateRule changes a rule.
func (s *Service) UpdateRule(ctx context.Context, id string, in RuleInput) (Rule, error) {
	var after Rule
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := getRule(ctx, tx, id)
		if err != nil {
			return err
		}
		r := before
		if err := s.applyRule(ctx, tx, &r, in); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE radius_rules SET name = $2, groups = $3, clients = $4::uuid[], vlan = $5, enabled = $6, updated_at = now() WHERE id = $1`,
			id, r.Name, r.Groups, r.Clients, r.VLAN, r.Enabled); err != nil {
			return fmt.Errorf("update RADIUS rule: %w", err)
		}
		if after, err = getRule(ctx, tx, id); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "radius.rule_update", TargetType: "radius_rule", TargetID: id, TargetName: after.Name,
			Before: before.AuditView(), After: after.AuditView()})
	})
	if err != nil {
		return Rule{}, err //nolint:wrapcheck // wrapped inside.
	}
	return after, nil
}

// applyRule validates the input into r: group names are checked against
// the directory (and take its spelling), clients must exist.
func (s *Service) applyRule(ctx context.Context, tx pgx.Tx, r *Rule, in RuleInput) error {
	fe := FieldErrors{}
	if in.Name != nil {
		r.Name = strings.TrimSpace(*in.Name)
		checkName(fe, "name", r.Name)
	}
	if in.VLAN != nil {
		r.VLAN = strings.TrimSpace(*in.VLAN)
		if !validVLAN(r.VLAN) {
			fe["vlan"] = "invalid"
		}
	}
	if in.Enabled != nil {
		r.Enabled = *in.Enabled
	}
	if in.Clients != nil {
		ids := slices.Clone(*in.Clients)
		slices.Sort(ids)
		ids = slices.Compact(ids)
		for _, id := range ids {
			if _, err := getClient(ctx, tx, id); errors.Is(err, ErrNotFound) {
				fe["clients"] = "unknown"
			} else if err != nil {
				return err
			}
		}
		r.Clients = ids
	}
	if in.Groups != nil {
		names, err := s.groupNames(ctx, *in.Groups)
		switch {
		case errors.Is(err, errUnknownGroup):
			fe["groups"] = "unknown"
		case err != nil:
			return err
		case len(names) == 0:
			fe["groups"] = "required"
		case len(names) > maxGroups:
			fe["groups"] = "too_many"
		}
		r.Groups = names
	}
	if len(fe) > 0 {
		return fe
	}
	return nil
}

var errUnknownGroup = errors.New("radius: unknown group")

// groupNames checks names against the directory and returns them with
// its spelling, without duplicates.
func (s *Service) groupNames(ctx context.Context, in []string) ([]string, error) {
	_, groups, err := s.directory(ctx, true)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, n := range in {
		n = strings.TrimSpace(n)
		i := slices.IndexFunc(groups, func(g directory.Group) bool { return strings.EqualFold(g.Name, n) })
		if i < 0 {
			return nil, errUnknownGroup
		}
		if !slices.Contains(out, groups[i].Name) {
			out = append(out, groups[i].Name)
		}
	}
	return out, nil
}

// DeleteRule removes a rule.
func (s *Service) DeleteRule(ctx context.Context, id string) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		r, err := getRule(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM radius_rules WHERE id = $1`, id); err != nil {
			return fmt.Errorf("delete RADIUS rule: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "radius.rule_delete", TargetType: "radius_rule", TargetID: id, TargetName: r.Name, Before: r.AuditView()})
	})
}

// OrderRules sets the evaluation order: ids must name every rule once.
func (s *Service) OrderRules(ctx context.Context, ids []string) ([]Rule, error) {
	var out []Rule
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := listRules(ctx, tx)
		if err != nil {
			return err
		}
		have := make([]string, 0, len(before))
		for _, r := range before {
			have = append(have, r.ID)
		}
		want := slices.Clone(ids)
		slices.Sort(have)
		slices.Sort(want)
		if !slices.Equal(have, want) {
			return FieldErrors{"ids": "invalid"}
		}
		for i, id := range ids {
			if _, err := tx.Exec(ctx, `UPDATE radius_rules SET position = $2 WHERE id = $1`, id, i+1); err != nil {
				return fmt.Errorf("order RADIUS rules: %w", err)
			}
		}
		if out, err = listRules(ctx, tx); err != nil {
			return err
		}
		names := func(rs []Rule) []string {
			n := make([]string, 0, len(rs))
			for _, r := range rs {
				n = append(n, r.Name)
			}
			return n
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "radius.rules_order", TargetType: "radius_rule", TargetName: "order",
			Before: names(before), After: names(out)})
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

// ------------------------------------------------------- controller sync

// Sync records a controller's report (state, events) and returns the
// configuration it must apply: nil when RADIUS is off or the companion
// does not configure FreeRADIUS.
func (s *Service) Sync(ctx context.Context, c Controller, domain string, features []string, rep *dcproto.RADIUSReport) (*dcproto.RADIUS, error) {
	if rep != nil {
		if err := s.record(ctx, c, rep); err != nil {
			return nil, err
		}
	}
	if !slices.Contains(features, dcproto.FeatureRADIUS) {
		return nil, nil //nolint:nilnil // nothing to apply.
	}
	st, err := s.Settings(ctx)
	if err != nil || !st.Enabled {
		return nil, err
	}
	p, err := s.config(ctx, domain, st)
	if err != nil {
		return nil, err
	}
	if rep != nil && s.Sign != nil && s.CA != nil && rep.PublicKey != "" {
		if err := s.certificate(ctx, c, domain, rep, p); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// config computes the clients and rules (with their members).
func (s *Service) config(ctx context.Context, domain string, st Settings) (*dcproto.RADIUS, error) {
	p := &dcproto.RADIUS{Domain: strings.ToLower(domain), Clients: []dcproto.RADIUSClient{}, Rules: []dcproto.RADIUSRule{}}
	rows, err := s.pool.Query(ctx, `SELECT id, name, address, require_message_authenticator, secret FROM radius_clients WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("read RADIUS clients: %w", err)
	}
	type sealedClient struct {
		dcproto.RADIUSClient
		sealed []byte
	}
	var cs []sealedClient
	for rows.Next() {
		var c sealedClient
		if err := rows.Scan(&c.ID, &c.Name, &c.Address, &c.RequireMessageAuthenticator, &c.sealed); err != nil {
			rows.Close()
			return nil, fmt.Errorf("read RADIUS clients: %w", err)
		}
		cs = append(cs, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read RADIUS clients: %w", err)
	}
	enabled := map[string]bool{}
	for _, c := range cs {
		if s.box == nil {
			return nil, errors.New("radius: no key to open the secrets")
		}
		secret, err := s.box.Open(c.sealed, secretAD(c.ID))
		if err != nil {
			return nil, fmt.Errorf("open RADIUS secret of %s: %w", c.Name, err)
		}
		c.Secret = string(secret)
		p.Clients = append(p.Clients, c.RADIUSClient)
		enabled[c.ID] = true
	}
	rules, err := s.Rules(ctx)
	if err != nil {
		return nil, err
	}
	var members func(groups []string) []string
	if slices.ContainsFunc(rules, func(r Rule) bool { return r.Enabled }) {
		users, groups, err := s.directory(ctx, false)
		if err != nil {
			return nil, err
		}
		members = memberIndex(users, groups)
	}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		clients := []string{}
		for _, id := range r.Clients {
			if enabled[id] {
				clients = append(clients, id)
			}
		}
		// A rule naming only disabled clients applies to none (not all).
		if len(r.Clients) > 0 && len(clients) == 0 {
			continue
		}
		p.Rules = append(p.Rules, dcproto.RADIUSRule{Name: r.Name, Clients: clients, Members: members(r.Groups), VLAN: r.VLAN})
	}
	if st.EAPTLS && s.Certificates != nil {
		ca, certs, err := s.Certificates(ctx)
		if err != nil {
			return nil, err
		}
		if ca != "" {
			p.ClientCA, p.Certificates = ca, certs
		}
	}
	b, _ := json.Marshal(p) //nolint:errchkjson // plain struct.
	sum := sha256.Sum256(b)
	p.Revision = hex.EncodeToString(sum[:8])
	return p, nil
}

// directory returns the users and groups, cached for membersTTL (fresh
// reads bypass the cache).
func (s *Service) directory(ctx context.Context, fresh bool) ([]directory.User, []directory.Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !fresh && s.groups != nil && s.now().Sub(s.cachedAt) < membersTTL {
		return s.users, s.groups, nil
	}
	if s.Dir == nil {
		return nil, nil, fmt.Errorf("radius: %w", directory.ErrUnavailable)
	}
	d, err := s.Dir(ctx)
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // directory errors are mapped by the API.
	}
	users, err := d.Users(ctx)
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // idem.
	}
	groups, err := d.Groups(ctx)
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // idem.
	}
	s.users, s.groups, s.cachedAt = users, groups, s.now()
	return users, groups, nil
}

// domainUsers is the group every account belongs to through its primary
// group (not listed in member).
const domainUsers = "domain users"

// memberIndex returns a function giving the logins (lower case, sorted)
// of the enabled accounts in groups, nested groups included.
func memberIndex(users []directory.User, groups []directory.Group) func([]string) []string {
	byDN := map[string]directory.Group{}
	for _, g := range groups {
		byDN[strings.ToLower(g.DN)] = g
	}
	userByDN := map[string]directory.User{}
	for _, u := range users {
		if u.Enabled && !u.Builtin {
			userByDN[strings.ToLower(u.DN)] = u
		}
	}
	return func(names []string) []string {
		set := map[string]bool{}
		seen := map[string]bool{}
		var walk func(g directory.Group)
		walk = func(g directory.Group) {
			dn := strings.ToLower(g.DN)
			if seen[dn] {
				return
			}
			seen[dn] = true
			if strings.EqualFold(g.Name, domainUsers) {
				for _, u := range userByDN {
					set[strings.ToLower(u.Login)] = true
				}
			}
			for _, m := range g.Members {
				m = strings.ToLower(m)
				if u, ok := userByDN[m]; ok {
					set[strings.ToLower(u.Login)] = true
				} else if sub, ok := byDN[m]; ok {
					walk(sub)
				}
			}
		}
		for _, n := range names {
			for _, g := range groups {
				if strings.EqualFold(g.Name, n) {
					walk(g)
				}
			}
		}
		out := make([]string, 0, len(set))
		for l := range set {
			out = append(out, l)
		}
		slices.Sort(out)
		return out
	}
}

// certificate signs a server certificate for the controller's key when
// it has none from the internal CA, or one expiring soon.
func (s *Service) certificate(ctx context.Context, c Controller, domain string, rep *dcproto.RADIUSReport, p *dcproto.RADIUS) error {
	caPEM, caSHA, err := s.CA()
	if err != nil {
		return fmt.Errorf("internal CA: %w", err)
	}
	p.CA = caPEM
	if rep.CertCA == caSHA && rep.CertNotAfter != nil && rep.CertNotAfter.Sub(s.now()) > certRenew {
		return nil
	}
	pub, err := parsePublicKey(rep.PublicKey)
	if err != nil {
		return nil //nolint:nilerr // a bad key is the companion's to report, not fatal here.
	}
	names := ServerNames(c.Hostname, domain)
	signed, err := s.Sign(names, pub)
	if err != nil {
		return fmt.Errorf("sign RADIUS certificate: %w", err)
	}
	p.Certificate = signed.CertPEM
	return audit.Record(ctx, s.pool, audit.Entry{Action: "radius.server_cert", TargetType: "controller", TargetID: c.ID, TargetName: c.Hostname,
		After: map[string]any{"names": names, "not_after": signed.NotAfter}})
}

// ServerNames are the names of a controller's RADIUS certificate.
func ServerNames(hostname, domain string) []string {
	return dcproto.RADIUSServerNames(hostname, domain)
}

func parsePublicKey(s string) (any, error) {
	b, _ := pem.Decode([]byte(s))
	if b == nil || b.Type != "PUBLIC KEY" {
		return nil, errors.New("radius: not a PEM public key")
	}
	k, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("radius: public key: %w", err)
	}
	return k, nil
}

// record stores the controller's state and its events.
func (s *Service) record(ctx context.Context, c Controller, rep *dcproto.RADIUSReport) error {
	errText := rep.Error
	if utf8.RuneCountInString(errText) > 500 {
		errText = string([]rune(errText)[:500])
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO radius_controllers (controller_id, installed, running, version, revision, error, cert_not_after, cert_sha256, reported_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
		ON CONFLICT (controller_id) DO UPDATE SET installed = $2, running = $3, version = $4, revision = $5, error = $6,
			cert_not_after = $7, cert_sha256 = $8, reported_at = now()`,
		c.ID, rep.Installed, rep.Running, clip(rep.Version, 100), clip(rep.Revision, 64), errText, rep.CertNotAfter, clip(rep.CertSHA256, 64)); err != nil {
		return fmt.Errorf("record RADIUS state: %w", err)
	}
	events := rep.Events
	if len(events) > maxEvents {
		events = events[len(events)-maxEvents:]
	}
	if len(events) > 0 {
		names := map[string]string{}
		rows, err := s.pool.Query(ctx, `SELECT id::text, name FROM radius_clients`)
		if err != nil {
			return fmt.Errorf("read RADIUS clients: %w", err)
		}
		for rows.Next() {
			var id, name string
			if err := rows.Scan(&id, &name); err == nil {
				names[id] = name
			}
		}
		rows.Close()
		batch := &pgx.Batch{}
		seen := map[string]time.Time{}
		for _, e := range events {
			if e.Result != dcproto.RADIUSAccept && e.Result != dcproto.RADIUSReject {
				continue
			}
			var clientID any
			if _, ok := names[e.Client]; ok {
				clientID = e.Client
				if e.At.After(seen[e.Client]) {
					seen[e.Client] = e.At
				}
			}
			batch.Queue(`INSERT INTO radius_events (at, controller_id, controller, client_id, client, username, mac, method, result, reason, rule, vlan)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
				e.At, c.ID, c.Hostname, clientID, names[e.Client], clip(e.User, 256), clip(e.MAC, 64), clip(e.Method, 16), e.Result,
				clip(e.Reason, 64), clip(e.Rule, 128), clip(e.VLAN, 32))
		}
		for id, at := range seen {
			batch.Queue(`UPDATE radius_clients SET last_seen_at = greatest(coalesce(last_seen_at, $2), $2) WHERE id = $1`, id, at)
		}
		if err := s.pool.SendBatch(ctx, batch).Close(); err != nil {
			return fmt.Errorf("record RADIUS events: %w", err)
		}
	}
	return s.purge(ctx)
}

// purge deletes old events, at most hourly.
func (s *Service) purge(ctx context.Context) error {
	s.mu.Lock()
	due := s.now().Sub(s.lastPurge) > time.Hour
	if due {
		s.lastPurge = s.now()
	}
	s.mu.Unlock()
	if !due {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM radius_events WHERE at < $1`, s.now().Add(-eventRetention)); err != nil {
		return fmt.Errorf("purge RADIUS events: %w", err)
	}
	return nil
}

// Events lists authentications, newest first.
func (s *Service) Events(ctx context.Context, f EventFilter) ([]Event, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 100
	}
	clientID := any(nil)
	if f.ClientID != "" {
		if !validUUID(f.ClientID) {
			return []Event{}, nil
		}
		clientID = f.ClientID
	}
	rows, err := s.pool.Query(ctx, `SELECT id, at, coalesce(controller_id::text, ''), controller, coalesce(client_id::text, ''), client, username, mac, method, result, reason, rule, vlan
		FROM radius_events
		WHERE ($1 = '' OR lower(username) LIKE '%' || lower($1) || '%' OR lower(mac) LIKE '%' || lower($1) || '%')
		  AND ($2 = '' OR result = $2) AND ($3::uuid IS NULL OR client_id = $3::uuid) AND ($4 = 0 OR id < $4)
		ORDER BY id DESC LIMIT $5`, f.User, f.Result, clientID, f.Before, f.Limit)
	if err != nil {
		return nil, fmt.Errorf("list RADIUS events: %w", err)
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.ID, &e.At, &e.ControllerID, &e.Controller, &e.ClientID, &e.Client, &e.Username, &e.MAC, &e.Method, &e.Result, &e.Reason, &e.Rule, &e.VLAN); err != nil {
			return nil, fmt.Errorf("list RADIUS events: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx rows error.
}

// Controllers returns the state of FreeRADIUS on each controller that
// reported it.
func (s *Service) Controllers(ctx context.Context) ([]ControllerState, error) {
	rows, err := s.pool.Query(ctx, `SELECT r.controller_id, d.hostname, r.installed, r.running, r.version, r.revision, r.error, r.cert_not_after, r.cert_sha256, r.reported_at
		FROM radius_controllers r JOIN domain_controllers d ON d.id = r.controller_id ORDER BY d.hostname`)
	if err != nil {
		return nil, fmt.Errorf("list RADIUS controllers: %w", err)
	}
	defer rows.Close()
	out := []ControllerState{}
	for rows.Next() {
		var c ControllerState
		if err := rows.Scan(&c.ControllerID, &c.Hostname, &c.Installed, &c.Running, &c.Version, &c.Revision, &c.Error, &c.CertNotAfter, &c.CertSHA256, &c.ReportedAt); err != nil {
			return nil, fmt.Errorf("list RADIUS controllers: %w", err)
		}
		c.SelfSigned = c.CertSHA256 != "" && s.CA == nil
		out = append(out, c)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx rows error.
}

// ----------------------------------------------------------- validation

func checkName(fe FieldErrors, field, s string) {
	n := utf8.RuneCountInString(s)
	switch {
	case n == 0:
		fe[field] = "required"
	case n > 64:
		fe[field] = "too_long"
	case strings.ContainsFunc(s, unicode.IsControl):
		fe[field] = "invalid"
	}
}

func checkDescription(fe FieldErrors, s string) {
	if utf8.RuneCountInString(s) > 256 || strings.ContainsFunc(s, unicode.IsControl) {
		fe["description"] = "invalid"
	}
}

// checkAddress returns the canonical form of an IPv4 address or network.
func checkAddress(fe FieldErrors, s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		fe["address"] = "required"
		return s
	}
	// FreeRADIUS listens on IPv4 only (a host without IPv6 would not
	// start it otherwise).
	if a, err := netip.ParseAddr(s); err == nil {
		if a = a.Unmap(); !a.Is4() {
			fe["address"] = "ipv4_only"
			return s
		}
		return a.String()
	}
	p, err := netip.ParsePrefix(s)
	if err == nil && !p.Addr().Is4() {
		fe["address"] = "ipv4_only"
		return s
	}
	if err != nil || p.Bits() == 0 {
		fe["address"] = "invalid"
		return s
	}
	p = p.Masked()
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// validSecret accepts the printable ASCII characters FreeRADIUS takes in
// a quoted string, but the quote and the backslash.
func validSecret(s string) bool {
	if len(s) < 8 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		// $ starts FreeRADIUS' expansions (${...}, $ENV{...}).
		if r < 0x21 || r > 0x7e || r == '"' || r == '\\' || r == '$' {
			return false
		}
	}
	return true
}

// validVLAN accepts a VLAN number (1–4094) or a VLAN name.
func validVLAN(s string) bool {
	if s == "" {
		return true
	}
	if len(s) > 32 {
		return false
	}
	digits := true
	for _, r := range s {
		if r < '0' || r > '9' {
			digits = false
		}
		if (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && !strings.ContainsRune("_.-", r) {
			return false
		}
	}
	if digits {
		n := 0
		for _, r := range s {
			n = n*10 + int(r-'0')
			if n > 4094 {
				return false
			}
		}
		return n >= 1 && s[0] != '0'
	}
	return true
}

const secretAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

func newSecret() string {
	b := make([]byte, secretLen)
	max := big.NewInt(int64(len(secretAlphabet)))
	for i := range b {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			panic(err) // crypto/rand does not fail
		}
		b[i] = secretAlphabet[n.Int64()]
	}
	return string(b)
}

func hint(secret string) string {
	if len(secret) <= 4 {
		return ""
	}
	return secret[len(secret)-4:]
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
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
