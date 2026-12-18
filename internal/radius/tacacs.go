package radius

// TACACS+: administration of network devices (switches, routers,
// firewalls) served by libreds-dc on the controllers. LibreDS keeps the
// devices with their shared secrets sealed with the master key, and the
// rules giving the members of some groups a privilege level and the
// commands they may run; administrators sign in with their directory
// password, checked by the controller's Samba.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/dcproto"
)

// maxDevices bounds the TACACS+ devices.
const maxDevices = 1000

// TACACS+ errors.
var (
	// ErrDeviceConflict: a device with this name or address exists.
	ErrDeviceConflict = errors.New("tacacs: device already exists")
	// ErrDeviceInUse: the device is named by a rule.
	ErrDeviceInUse = errors.New("tacacs: device used by a rule")
)

// Device is a network device administrators sign in to.
type Device struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Address     string     `json:"address"`
	Description string     `json:"description"`
	Enabled     bool       `json:"enabled"`
	SecretHint  string     `json:"secret_hint"`
	CreatedAt   time.Time  `json:"created_at"`
	CreatedBy   string     `json:"created_by,omitempty"`
	UpdatedAt   time.Time  `json:"updated_at"`
	LastSeenAt  *time.Time `json:"last_seen_at,omitempty"`
}

// AuditView is what the audit records (never the secret).
func (d Device) AuditView() map[string]any {
	return map[string]any{"name": d.Name, "address": d.Address, "description": d.Description, "enabled": d.Enabled}
}

// DeviceInput creates or changes a device, like ClientInput.
type DeviceInput = ClientInput

// TACACSRule gives the members of some groups a privilege level and
// commands on some devices.
type TACACSRule struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Position  int       `json:"position"`
	Groups    []string  `json:"groups"`
	Devices   []string  `json:"devices"` // device IDs; empty: all
	Privilege int       `json:"privilege"`
	Allow     []string  `json:"allow_commands"`
	Deny      []string  `json:"deny_commands"`
	Enabled   bool      `json:"enabled"`
	Created   time.Time `json:"created_at"`
	Updated   time.Time `json:"updated_at"`
}

// AuditView is what the audit records.
func (r TACACSRule) AuditView() map[string]any {
	return map[string]any{"name": r.Name, "groups": r.Groups, "devices": r.Devices, "privilege": r.Privilege,
		"allow_commands": r.Allow, "deny_commands": r.Deny, "enabled": r.Enabled, "position": r.Position}
}

// TACACSRuleInput creates or changes a rule; nil fields are kept.
type TACACSRuleInput struct {
	Name      *string   `json:"name"`
	Groups    *[]string `json:"groups"`
	Devices   *[]string `json:"devices"`
	Privilege *int      `json:"privilege"`
	Allow     *[]string `json:"allow_commands"`
	Deny      *[]string `json:"deny_commands"`
	Enabled   *bool     `json:"enabled"`
}

// TACACSEvent is a sign-in, command or accounting record.
type TACACSEvent struct {
	ID           int64     `json:"id"`
	At           time.Time `json:"at"`
	ControllerID string    `json:"controller_id,omitempty"`
	Controller   string    `json:"controller"`
	DeviceID     string    `json:"device_id,omitempty"`
	Device       string    `json:"device"`
	Username     string    `json:"username"`
	Remote       string    `json:"remote"`
	Kind         string    `json:"kind"`
	Result       string    `json:"result"`
	Reason       string    `json:"reason"`
	Rule         string    `json:"rule"`
	Privilege    int       `json:"privilege"`
	Command      string    `json:"command"`
}

// TACACSEventFilter selects events (newest first).
type TACACSEventFilter struct {
	Query    string // user, command or remote address
	Kind     string
	Result   string
	DeviceID string
	Before   int64
	Limit    int
}

// TACACSControllerState is the TACACS+ server of one controller.
type TACACSControllerState struct {
	ControllerID string    `json:"controller_id"`
	Hostname     string    `json:"hostname"`
	Running      bool      `json:"running"`
	Revision     string    `json:"revision"`
	Error        string    `json:"error,omitempty"`
	ReportedAt   time.Time `json:"reported_at"`
}

func deviceSecretAD(id string) []byte { return []byte("tacacs-device:" + id) }

// ------------------------------------------------------------- settings

// TACACSSettings returns the TACACS+ settings.
func (s *Service) TACACSSettings(ctx context.Context) (Settings, error) {
	return readTACACSSettings(ctx, s.pool)
}

func readTACACSSettings(ctx context.Context, q db.Querier) (Settings, error) {
	var st Settings
	if err := q.QueryRow(ctx, `SELECT enabled, updated_at, updated_by FROM tacacs_settings`).Scan(&st.Enabled, &st.UpdatedAt, &st.UpdatedBy); err != nil {
		return st, fmt.Errorf("read TACACS+ settings: %w", err)
	}
	return st, nil
}

// SetTACACSEnabled turns TACACS+ on or off on the controllers.
func (s *Service) SetTACACSEnabled(ctx context.Context, enabled bool) (Settings, error) {
	var after Settings
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := readTACACSSettings(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tacacs_settings SET enabled = $1, updated_at = now(), updated_by = $2`, enabled, audit.ActorFrom(ctx).Name); err != nil {
			return fmt.Errorf("update TACACS+ settings: %w", err)
		}
		if after, err = readTACACSSettings(ctx, tx); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "tacacs.settings_update", TargetType: "settings", TargetName: "tacacs",
			Before: map[string]any{"enabled": before.Enabled}, After: map[string]any{"enabled": after.Enabled}})
	})
	if err != nil {
		return Settings{}, err //nolint:wrapcheck // wrapped inside.
	}
	return after, nil
}

// -------------------------------------------------------------- devices

const deviceCols = `id, name, address, description, enabled, secret_hint, created_at, created_by, updated_at, last_seen_at`

func scanDevice(row pgx.Row) (Device, error) {
	var d Device
	err := row.Scan(&d.ID, &d.Name, &d.Address, &d.Description, &d.Enabled, &d.SecretHint, &d.CreatedAt, &d.CreatedBy, &d.UpdatedAt, &d.LastSeenAt)
	return d, err //nolint:wrapcheck // callers wrap.
}

// Devices lists the TACACS+ devices by name.
func (s *Service) Devices(ctx context.Context) ([]Device, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+deviceCols+` FROM tacacs_devices ORDER BY lower(name)`)
	if err != nil {
		return nil, fmt.Errorf("list TACACS+ devices: %w", err)
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, fmt.Errorf("list TACACS+ devices: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx rows error.
}

func getDevice(ctx context.Context, q db.Querier, id string) (Device, error) {
	if !validUUID(id) {
		return Device{}, ErrNotFound
	}
	d, err := scanDevice(q.QueryRow(ctx, `SELECT `+deviceCols+` FROM tacacs_devices WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Device{}, ErrNotFound
	}
	if err != nil {
		return Device{}, fmt.Errorf("read TACACS+ device: %w", err)
	}
	return d, nil
}

// CreateDevice adds a device. The secret (generated when none is given)
// is returned once; it is stored sealed.
func (s *Service) CreateDevice(ctx context.Context, in DeviceInput) (Device, string, error) {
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
	addr = checkAnyAddress(fe, addr)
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
		return Device{}, "", fe
	}
	enabled := in.Enabled == nil || *in.Enabled
	var d Device
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tacacs_devices`).Scan(&n); err != nil {
			return fmt.Errorf("count TACACS+ devices: %w", err)
		}
		if n >= maxDevices {
			return FieldErrors{"name": "too_many"}
		}
		if err := checkDeviceUnique(ctx, tx, "", name, addr); err != nil {
			return err
		}
		var id string
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()`).Scan(&id); err != nil {
			return fmt.Errorf("new TACACS+ device: %w", err)
		}
		sealed, err := s.sealAD(secret, deviceSecretAD(id))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tacacs_devices (id, name, address, description, enabled, secret, secret_hint, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, id, name, addr, desc, enabled, sealed, hint(secret), audit.ActorFrom(ctx).Name); err != nil {
			return deviceUniqueErr(err, "create TACACS+ device")
		}
		if d, err = getDevice(ctx, tx, id); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "tacacs.device_create", TargetType: "tacacs_device", TargetID: id, TargetName: name, After: d.AuditView()})
	})
	if err != nil {
		return Device{}, "", err //nolint:wrapcheck // wrapped inside.
	}
	return d, secret, nil
}

// UpdateDevice changes a device (not its secret).
func (s *Service) UpdateDevice(ctx context.Context, id string, in DeviceInput) (Device, error) {
	var after Device
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := getDevice(ctx, tx, id)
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
			after.Address = checkAnyAddress(fe, *in.Address)
		}
		if in.Description != nil {
			after.Description = strings.TrimSpace(*in.Description)
			checkDescription(fe, after.Description)
		}
		if in.Enabled != nil {
			after.Enabled = *in.Enabled
		}
		if in.Secret != nil {
			fe["secret"] = "read_only"
		}
		if len(fe) > 0 {
			return fe
		}
		if err := checkDeviceUnique(ctx, tx, id, after.Name, after.Address); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tacacs_devices SET name = $2, address = $3, description = $4, enabled = $5, updated_at = now() WHERE id = $1`,
			id, after.Name, after.Address, after.Description, after.Enabled); err != nil {
			return deviceUniqueErr(err, "update TACACS+ device")
		}
		if after, err = getDevice(ctx, tx, id); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "tacacs.device_update", TargetType: "tacacs_device", TargetID: id, TargetName: after.Name,
			Before: before.AuditView(), After: after.AuditView()})
	})
	if err != nil {
		return Device{}, err //nolint:wrapcheck // wrapped inside.
	}
	return after, nil
}

// RotateDeviceSecret gives a device a new secret (generated when empty),
// returned once.
func (s *Service) RotateDeviceSecret(ctx context.Context, id, secret string) (Device, string, error) {
	if secret == "" {
		secret = newSecret()
	} else if !validSecret(secret) {
		return Device{}, "", FieldErrors{"secret": "invalid"}
	}
	var d Device
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if d, err = getDevice(ctx, tx, id); err != nil {
			return err
		}
		sealed, err := s.sealAD(secret, deviceSecretAD(id))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tacacs_devices SET secret = $2, secret_hint = $3, updated_at = now() WHERE id = $1`, id, sealed, hint(secret)); err != nil {
			return fmt.Errorf("update TACACS+ secret: %w", err)
		}
		if d, err = getDevice(ctx, tx, id); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "tacacs.device_secret", TargetType: "tacacs_device", TargetID: id, TargetName: d.Name})
	})
	if err != nil {
		return Device{}, "", err //nolint:wrapcheck // wrapped inside.
	}
	return d, secret, nil
}

// DeleteDevice removes a device that no rule names.
func (s *Service) DeleteDevice(ctx context.Context, id string) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		d, err := getDevice(ctx, tx, id)
		if err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tacacs_rules WHERE $1 = ANY(devices))`, id).Scan(&used); err != nil {
			return fmt.Errorf("read TACACS+ rules: %w", err)
		}
		if used {
			return ErrDeviceInUse
		}
		if _, err := tx.Exec(ctx, `DELETE FROM tacacs_devices WHERE id = $1`, id); err != nil {
			return fmt.Errorf("delete TACACS+ device: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "tacacs.device_delete", TargetType: "tacacs_device", TargetID: id, TargetName: d.Name, Before: d.AuditView()})
	})
}

func (s *Service) sealAD(secret string, ad []byte) ([]byte, error) {
	if s.box == nil {
		return nil, errors.New("tacacs: no key to seal the secrets")
	}
	b, err := s.box.Seal([]byte(secret), ad)
	if err != nil {
		return nil, fmt.Errorf("seal secret: %w", err)
	}
	return b, nil
}

func checkDeviceUnique(ctx context.Context, tx pgx.Tx, id, name, addr string) error {
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM tacacs_devices WHERE ($1 = '' OR id::text <> $1) AND (lower(name) = lower($2) OR address = $3)`,
		id, name, addr).Scan(&n); err != nil {
		return fmt.Errorf("check TACACS+ device: %w", err)
	}
	if n > 0 {
		return ErrDeviceConflict
	}
	return nil
}

func deviceUniqueErr(err error, what string) error {
	if errors.Is(uniqueErr(err, what), ErrConflict) {
		return ErrDeviceConflict
	}
	return fmt.Errorf("%s: %w", what, err)
}

// checkAnyAddress returns the canonical form of an IPv4 or IPv6 address
// or network.
func checkAnyAddress(fe FieldErrors, s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		fe["address"] = "required"
		return s
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.Unmap().String()
	}
	p, err := netip.ParsePrefix(s)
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

// ---------------------------------------------------------------- rules

const tacacsRuleCols = `id, name, position, groups, devices::text[], privilege, allow_commands, deny_commands, enabled, created_at, updated_at`

func scanTACACSRule(row pgx.Row) (TACACSRule, error) {
	var r TACACSRule
	err := row.Scan(&r.ID, &r.Name, &r.Position, &r.Groups, &r.Devices, &r.Privilege, &r.Allow, &r.Deny, &r.Enabled, &r.Created, &r.Updated)
	for _, l := range []*[]string{&r.Groups, &r.Devices, &r.Allow, &r.Deny} {
		if *l == nil {
			*l = []string{}
		}
	}
	return r, err //nolint:wrapcheck // callers wrap.
}

// TACACSRules lists the rules in evaluation order.
func (s *Service) TACACSRules(ctx context.Context) ([]TACACSRule, error) {
	return listTACACSRules(ctx, s.pool)
}

func listTACACSRules(ctx context.Context, q db.Querier) ([]TACACSRule, error) {
	rows, err := q.Query(ctx, `SELECT `+tacacsRuleCols+` FROM tacacs_rules ORDER BY position, created_at`)
	if err != nil {
		return nil, fmt.Errorf("list TACACS+ rules: %w", err)
	}
	defer rows.Close()
	out := []TACACSRule{}
	for rows.Next() {
		r, err := scanTACACSRule(rows)
		if err != nil {
			return nil, fmt.Errorf("list TACACS+ rules: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx rows error.
}

func getTACACSRule(ctx context.Context, q db.Querier, id string) (TACACSRule, error) {
	if !validUUID(id) {
		return TACACSRule{}, ErrNotFound
	}
	r, err := scanTACACSRule(q.QueryRow(ctx, `SELECT `+tacacsRuleCols+` FROM tacacs_rules WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return TACACSRule{}, ErrNotFound
	}
	if err != nil {
		return TACACSRule{}, fmt.Errorf("read TACACS+ rule: %w", err)
	}
	return r, nil
}

// CreateTACACSRule adds a rule at the end (privilege 15 unless given).
func (s *Service) CreateTACACSRule(ctx context.Context, in TACACSRuleInput) (TACACSRule, error) {
	r := TACACSRule{Enabled: true, Privilege: 15, Groups: []string{}, Devices: []string{}, Allow: []string{}, Deny: []string{}}
	if in.Name == nil || in.Groups == nil {
		fe := FieldErrors{}
		if in.Name == nil {
			fe["name"] = "required"
		}
		if in.Groups == nil {
			fe["groups"] = "required"
		}
		return TACACSRule{}, fe
	}
	var out TACACSRule
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := s.applyTACACSRule(ctx, tx, &r, in); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO tacacs_rules (name, position, groups, devices, privilege, allow_commands, deny_commands, enabled)
			VALUES ($1, (SELECT coalesce(max(position), 0) + 1 FROM tacacs_rules), $2, $3::uuid[], $4, $5, $6, $7) RETURNING id`,
			r.Name, r.Groups, r.Devices, r.Privilege, r.Allow, r.Deny, r.Enabled).Scan(&r.ID); err != nil {
			return fmt.Errorf("create TACACS+ rule: %w", err)
		}
		var err error
		if out, err = getTACACSRule(ctx, tx, r.ID); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "tacacs.rule_create", TargetType: "tacacs_rule", TargetID: out.ID, TargetName: out.Name, After: out.AuditView()})
	})
	if err != nil {
		return TACACSRule{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

// UpdateTACACSRule changes a rule.
func (s *Service) UpdateTACACSRule(ctx context.Context, id string, in TACACSRuleInput) (TACACSRule, error) {
	var after TACACSRule
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := getTACACSRule(ctx, tx, id)
		if err != nil {
			return err
		}
		r := before
		if err := s.applyTACACSRule(ctx, tx, &r, in); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tacacs_rules SET name = $2, groups = $3, devices = $4::uuid[], privilege = $5, allow_commands = $6,
			deny_commands = $7, enabled = $8, updated_at = now() WHERE id = $1`,
			id, r.Name, r.Groups, r.Devices, r.Privilege, r.Allow, r.Deny, r.Enabled); err != nil {
			return fmt.Errorf("update TACACS+ rule: %w", err)
		}
		if after, err = getTACACSRule(ctx, tx, id); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "tacacs.rule_update", TargetType: "tacacs_rule", TargetID: id, TargetName: after.Name,
			Before: before.AuditView(), After: after.AuditView()})
	})
	if err != nil {
		return TACACSRule{}, err //nolint:wrapcheck // wrapped inside.
	}
	return after, nil
}

func (s *Service) applyTACACSRule(ctx context.Context, tx pgx.Tx, r *TACACSRule, in TACACSRuleInput) error {
	fe := FieldErrors{}
	if in.Name != nil {
		r.Name = strings.TrimSpace(*in.Name)
		checkName(fe, "name", r.Name)
	}
	if in.Privilege != nil {
		r.Privilege = *in.Privilege
		if r.Privilege < 0 || r.Privilege > 15 {
			fe["privilege"] = "out_of_range"
		}
	}
	if in.Enabled != nil {
		r.Enabled = *in.Enabled
	}
	for _, l := range []struct {
		field string
		in    *[]string
		out   *[]string
	}{{"allow_commands", in.Allow, &r.Allow}, {"deny_commands", in.Deny, &r.Deny}} {
		if l.in == nil {
			continue
		}
		ps, code := commandPatterns(*l.in)
		if code != "" {
			fe[l.field] = code
		}
		*l.out = ps
	}
	if in.Devices != nil {
		ids := slices.Clone(*in.Devices)
		slices.Sort(ids)
		ids = slices.Compact(ids)
		for _, id := range ids {
			if _, err := getDevice(ctx, tx, id); errors.Is(err, ErrNotFound) {
				fe["devices"] = "unknown"
			} else if err != nil {
				return err
			}
		}
		r.Devices = ids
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

// commandPatterns checks and normalizes command patterns, without
// duplicates; the code is a field error.
func commandPatterns(in []string) ([]string, string) {
	out := []string{}
	for _, p := range in {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if !dcproto.ValidTACACSPattern(p) {
			return out, "invalid"
		}
		if n := dcproto.NormalizeTACACSPattern(p); !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if len(out) > dcproto.MaxTACACSPatterns {
		return out, "too_many"
	}
	return out, ""
}

// DeleteTACACSRule removes a rule.
func (s *Service) DeleteTACACSRule(ctx context.Context, id string) error {
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		r, err := getTACACSRule(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM tacacs_rules WHERE id = $1`, id); err != nil {
			return fmt.Errorf("delete TACACS+ rule: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "tacacs.rule_delete", TargetType: "tacacs_rule", TargetID: id, TargetName: r.Name, Before: r.AuditView()})
	})
}

// OrderTACACSRules sets the evaluation order: ids must name every rule
// once.
func (s *Service) OrderTACACSRules(ctx context.Context, ids []string) ([]TACACSRule, error) {
	var out []TACACSRule
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := listTACACSRules(ctx, tx)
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
			if _, err := tx.Exec(ctx, `UPDATE tacacs_rules SET position = $2 WHERE id = $1`, id, i+1); err != nil {
				return fmt.Errorf("order TACACS+ rules: %w", err)
			}
		}
		if out, err = listTACACSRules(ctx, tx); err != nil {
			return err
		}
		names := func(rs []TACACSRule) []string {
			n := make([]string, 0, len(rs))
			for _, r := range rs {
				n = append(n, r.Name)
			}
			return n
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "tacacs.rules_order", TargetType: "tacacs_rule", TargetName: "order",
			Before: names(before), After: names(out)})
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

// ------------------------------------------------------- controller sync

// SyncTACACS records a controller's TACACS+ report and returns the
// configuration it must apply: nil when TACACS+ is off or the companion
// does not serve it.
func (s *Service) SyncTACACS(ctx context.Context, c Controller, domain string, features []string, rep *dcproto.TACACSReport) (*dcproto.TACACS, error) {
	if rep != nil {
		if err := s.recordTACACS(ctx, c, rep); err != nil {
			return nil, err
		}
	}
	if !slices.Contains(features, dcproto.FeatureTACACS) {
		return nil, nil //nolint:nilnil // nothing to apply.
	}
	st, err := s.TACACSSettings(ctx)
	if err != nil || !st.Enabled {
		return nil, err
	}
	return s.tacacsConfig(ctx, domain)
}

func (s *Service) tacacsConfig(ctx context.Context, domain string) (*dcproto.TACACS, error) {
	p := &dcproto.TACACS{Domain: strings.ToLower(domain), Devices: []dcproto.TACACSDevice{}, Rules: []dcproto.TACACSRule{}}
	rows, err := s.pool.Query(ctx, `SELECT id, name, address, secret FROM tacacs_devices WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("read TACACS+ devices: %w", err)
	}
	type sealedDevice struct {
		dcproto.TACACSDevice
		sealed []byte
	}
	var ds []sealedDevice
	for rows.Next() {
		var d sealedDevice
		if err := rows.Scan(&d.ID, &d.Name, &d.Address, &d.sealed); err != nil {
			rows.Close()
			return nil, fmt.Errorf("read TACACS+ devices: %w", err)
		}
		ds = append(ds, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read TACACS+ devices: %w", err)
	}
	enabled := map[string]bool{}
	for _, d := range ds {
		if s.box == nil {
			return nil, errors.New("tacacs: no key to open the secrets")
		}
		secret, err := s.box.Open(d.sealed, deviceSecretAD(d.ID))
		if err != nil {
			return nil, fmt.Errorf("open TACACS+ secret of %s: %w", d.Name, err)
		}
		d.Secret = string(secret)
		p.Devices = append(p.Devices, d.TACACSDevice)
		enabled[d.ID] = true
	}
	rules, err := s.TACACSRules(ctx)
	if err != nil {
		return nil, err
	}
	var members func(groups []string) []string
	if slices.ContainsFunc(rules, func(r TACACSRule) bool { return r.Enabled }) {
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
		devices := []string{}
		for _, id := range r.Devices {
			if enabled[id] {
				devices = append(devices, id)
			}
		}
		// A rule naming only disabled devices applies to none (not all).
		if len(r.Devices) > 0 && len(devices) == 0 {
			continue
		}
		p.Rules = append(p.Rules, dcproto.TACACSRule{Name: r.Name, Devices: devices, Members: members(r.Groups),
			Privilege: r.Privilege, Allow: r.Allow, Deny: r.Deny})
	}
	b, _ := json.Marshal(p) //nolint:errchkjson // plain struct.
	sum := sha256.Sum256(b)
	p.Revision = hex.EncodeToString(sum[:8])
	return p, nil
}

var tacacsResults = map[string][]string{
	dcproto.TACACSLogin:      {dcproto.RADIUSAccept, dcproto.RADIUSReject},
	dcproto.TACACSCommand:    {dcproto.RADIUSAccept, dcproto.RADIUSReject},
	dcproto.TACACSAccounting: {dcproto.TACACSStart, dcproto.TACACSStop, dcproto.TACACSUpdate},
}

// recordTACACS stores the controller's state and its events.
func (s *Service) recordTACACS(ctx context.Context, c Controller, rep *dcproto.TACACSReport) error {
	errText := rep.Error
	if utf8.RuneCountInString(errText) > 500 {
		errText = string([]rune(errText)[:500])
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO tacacs_controllers (controller_id, running, revision, error, reported_at)
		VALUES ($1, $2, $3, $4, now())
		ON CONFLICT (controller_id) DO UPDATE SET running = $2, revision = $3, error = $4, reported_at = now()`,
		c.ID, rep.Running, clip(rep.Revision, 64), errText); err != nil {
		return fmt.Errorf("record TACACS+ state: %w", err)
	}
	events := rep.Events
	if len(events) > maxEvents {
		events = events[len(events)-maxEvents:]
	}
	if len(events) > 0 {
		names := map[string]string{}
		rows, err := s.pool.Query(ctx, `SELECT id::text, name FROM tacacs_devices`)
		if err != nil {
			return fmt.Errorf("read TACACS+ devices: %w", err)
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
			if !slices.Contains(tacacsResults[e.Kind], e.Result) {
				continue
			}
			var deviceID any
			if _, ok := names[e.Device]; ok {
				deviceID = e.Device
				if e.At.After(seen[e.Device]) {
					seen[e.Device] = e.At
				}
			}
			priv := min(max(e.Privilege, 0), 15)
			batch.Queue(`INSERT INTO tacacs_events (at, controller_id, controller, device_id, device, username, remote, kind, result, reason, rule, privilege, command)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
				e.At, c.ID, c.Hostname, deviceID, names[e.Device], clip(e.User, 256), clip(e.Remote, 128), e.Kind, e.Result,
				clip(e.Reason, 64), clip(e.Rule, 128), priv, clip(e.Command, 1024))
		}
		for id, at := range seen {
			batch.Queue(`UPDATE tacacs_devices SET last_seen_at = greatest(coalesce(last_seen_at, $2), $2) WHERE id = $1`, id, at)
		}
		if err := s.pool.SendBatch(ctx, batch).Close(); err != nil {
			return fmt.Errorf("record TACACS+ events: %w", err)
		}
	}
	return s.purgeTACACS(ctx)
}

func (s *Service) purgeTACACS(ctx context.Context) error {
	s.mu.Lock()
	due := s.now().Sub(s.lastTPurge) > time.Hour
	if due {
		s.lastTPurge = s.now()
	}
	s.mu.Unlock()
	if !due {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM tacacs_events WHERE at < $1`, s.now().Add(-eventRetention)); err != nil {
		return fmt.Errorf("purge TACACS+ events: %w", err)
	}
	return nil
}

// TACACSEvents lists events, newest first.
func (s *Service) TACACSEvents(ctx context.Context, f TACACSEventFilter) ([]TACACSEvent, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 100
	}
	deviceID := any(nil)
	if f.DeviceID != "" {
		if !validUUID(f.DeviceID) {
			return []TACACSEvent{}, nil
		}
		deviceID = f.DeviceID
	}
	rows, err := s.pool.Query(ctx, `SELECT id, at, coalesce(controller_id::text, ''), controller, coalesce(device_id::text, ''), device, username, remote,
			kind, result, reason, rule, privilege, command
		FROM tacacs_events
		WHERE ($1 = '' OR lower(username) LIKE '%' || lower($1) || '%' OR lower(command) LIKE '%' || lower($1) || '%' OR remote LIKE '%' || $1 || '%')
		  AND ($2 = '' OR kind = $2) AND ($3 = '' OR result = $3) AND ($4::uuid IS NULL OR device_id = $4::uuid) AND ($5 = 0 OR id < $5)
		ORDER BY id DESC LIMIT $6`, f.Query, f.Kind, f.Result, deviceID, f.Before, f.Limit)
	if err != nil {
		return nil, fmt.Errorf("list TACACS+ events: %w", err)
	}
	defer rows.Close()
	out := []TACACSEvent{}
	for rows.Next() {
		var e TACACSEvent
		if err := rows.Scan(&e.ID, &e.At, &e.ControllerID, &e.Controller, &e.DeviceID, &e.Device, &e.Username, &e.Remote,
			&e.Kind, &e.Result, &e.Reason, &e.Rule, &e.Privilege, &e.Command); err != nil {
			return nil, fmt.Errorf("list TACACS+ events: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx rows error.
}

// TACACSControllers returns the state of the TACACS+ server on each
// controller that reported it.
func (s *Service) TACACSControllers(ctx context.Context) ([]TACACSControllerState, error) {
	rows, err := s.pool.Query(ctx, `SELECT t.controller_id, d.hostname, t.running, t.revision, t.error, t.reported_at
		FROM tacacs_controllers t JOIN domain_controllers d ON d.id = t.controller_id ORDER BY d.hostname`)
	if err != nil {
		return nil, fmt.Errorf("list TACACS+ controllers: %w", err)
	}
	defer rows.Close()
	out := []TACACSControllerState{}
	for rows.Next() {
		var c TACACSControllerState
		if err := rows.Scan(&c.ControllerID, &c.Hostname, &c.Running, &c.Revision, &c.Error, &c.ReportedAt); err != nil {
			return nil, fmt.Errorf("list TACACS+ controllers: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx rows error.
}
