// Package rbac defines administrator permissions and built-in roles, and
// resolves what an account may do.
package rbac

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/db"
)

// Permission is a dotted capability such as "audit.read".
type Permission string

// Permissions checked by the API. Later phases add their own.
const (
	SystemRead Permission = "system.read"
	AuditRead  Permission = "audit.read"
	TasksRead  Permission = "tasks.read"
	// TasksWrite acknowledges failed tasks.
	TasksWrite  Permission = "tasks.write"
	AdminsRead  Permission = "admins.read"
	AdminsWrite Permission = "admins.write"
	RolesRead   Permission = "roles.read"
	RolesAssign Permission = "roles.assign"
	// Directory: users, groups, organisational units and templates.
	UsersRead     Permission = "users.read"
	UsersWrite    Permission = "users.write"
	UsersPassword Permission = "users.password"
	GroupsWrite   Permission = "groups.write"
	DNSRead       Permission = "dns.read"
	DNSWrite      Permission = "dns.write"
	// Devices: servers joined by libreds-agent, enrollment tokens;
	// policies: who may log in and use sudo on them.
	DevicesRead  Permission = "devices.read"
	DevicesWrite Permission = "devices.write"
	// DevicesEnroll creates and revokes enrollment tokens only: for a
	// script or an agent that joins servers. DevicesWrite implies it.
	DevicesEnroll Permission = "devices.enroll"
	// DevicesSecrets shows and changes the local administrator
	// passwords (LAPS).
	DevicesSecrets Permission = "devices.secrets"
	PoliciesWrite  Permission = "policies.write"
	// ElevationApprove accepts, refuses and ends the temporary elevations
	// asked for from Mon espace (the rules: PoliciesWrite).
	ElevationApprove Permission = "elevation.approve"
	// ControllersSecrets shows and changes the root password of the
	// controllers' hosts: the whole domain (and the master key on the
	// primary). Only "*" grants it: no built-in role but the global
	// administrator, never a service account.
	ControllersSecrets Permission = "controllers.secrets"
	// BackupsWrite changes the backups (encryption keys, destinations),
	// starts one and downloads the archives: a copy of everything. Only
	// "*" grants it, like ControllersSecrets.
	BackupsWrite Permission = "backups.write"
	// WebhooksWrite manages the webhooks, which send the audit events out
	// of LibreDS. Only "*" grants it, like BackupsWrite.
	WebhooksWrite Permission = "webhooks.write"
	// RecycleBinPurge removes objects from the recycle bin for good (with
	// a code of the second factor). Only "*" grants it, like
	// WebhooksWrite.
	RecycleBinPurge Permission = "recycle_bin.purge"
	// MonitoringExport changes the export of the events to a GELF server
	// (Graylog), which sends the audit and the sign-ins out of LibreDS.
	// Only "*" grants it, like WebhooksWrite.
	MonitoringExport Permission = "monitoring.export"
	// UpdatesInstall installs a new version of LibreDS from the console
	// (console and controllers, with a code of the second factor). Only "*"
	// grants it, like BackupsWrite.
	UpdatesInstall Permission = "updates.install"
	// PrivacyManage handles the requests of the persons (GDPR): their
	// names, an export of their data, the erasure of what LibreDS keeps
	// about them (with a code of the second factor). Only "*" grants it,
	// like BackupsWrite.
	PrivacyManage Permission = "privacy.manage"
	// UsersMFA resets the second factor of a directory user.
	UsersMFA Permission = "users.mfa"
	// Single sign-on: applications, service accounts and SSO settings.
	SSORead  Permission = "sso.read"
	SSOWrite Permission = "sso.write"
	// Smart cards: list the cards, give codes to enroll one, suspend,
	// resume and revoke them (the authority's settings: SettingsWrite).
	SmartcardsRead  Permission = "smartcards.read"
	SmartcardsWrite Permission = "smartcards.write"
	// SettingsWrite covers instance settings and the domain controllers.
	SettingsWrite Permission = "settings.write"
)

// Known lists the permissions the API checks: the scopes a service
// account can be given.
func Known() []Permission {
	return []Permission{
		SystemRead, AuditRead, TasksRead, TasksWrite, AdminsRead, RolesRead,
		UsersRead, UsersWrite, UsersPassword, UsersMFA, GroupsWrite, DNSRead, DNSWrite,
		DevicesRead, DevicesWrite, DevicesEnroll, DevicesSecrets, PoliciesWrite, ElevationApprove, SSORead,
		SmartcardsRead, SmartcardsWrite,
	}
}

// All grants every permission.
const All Permission = "*"

// Role is a named set of permissions.
type Role struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Builtin     bool         `json:"builtin"`
	Permissions []Permission `json:"permissions"`
}

// GlobalAdmin is the role given to the first administrator.
const GlobalAdmin = "global_admin"

// Builtin returns the roles shipped with LibreDS (names in French, the
// console language; i18n will key on the ID).
func Builtin() []Role {
	return []Role{
		{ID: GlobalAdmin, Name: "Administrateur global", Description: "Tous les droits sur l’instance.", Builtin: true,
			Permissions: []Permission{All}},
		{ID: "helpdesk", Name: "Helpdesk", Description: "Consultation des utilisateurs, réinitialisation des mots de passe et de la MFA, cartes à puce.", Builtin: true,
			Permissions: []Permission{UsersRead, UsersPassword, UsersMFA, SmartcardsRead, SmartcardsWrite, AuditRead}},
		{ID: "dns_admin", Name: "Administrateur DNS", Description: "Gestion des zones et enregistrements DNS.", Builtin: true,
			Permissions: []Permission{DNSRead, DNSWrite, AuditRead}},
		{ID: "device_admin", Name: "Administrateur des appareils", Description: "Appareils, actions à distance, secrets, politiques et approbation des élévations.", Builtin: true,
			Permissions: []Permission{DevicesRead, DevicesWrite, "devices.actions", DevicesSecrets, PoliciesWrite, ElevationApprove, UsersRead, AuditRead}},
		{ID: "app_admin", Name: "Administrateur des applications", Description: "Applications SSO, comptes de service et réglages de l’authentification unique.", Builtin: true,
			Permissions: []Permission{SSORead, SSOWrite, UsersRead, AuditRead}},
		{ID: "read_only", Name: "Lecture seule", Description: "Consultation sans modification.", Builtin: true,
			Permissions: []Permission{UsersRead, DNSRead, AuditRead, SystemRead, TasksRead, AdminsRead, RolesRead, DevicesRead, SSORead, SmartcardsRead}},
	}
}

// Set is the effective permission set of an account.
type Set struct {
	perms []Permission
}

// NewSet builds a Set from granted permissions.
func NewSet(perms []Permission) Set {
	p := slices.Clone(perms)
	slices.Sort(p)
	return Set{perms: slices.Compact(p)}
}

// implied lists the permissions granted with a wider one.
var implied = map[Permission]Permission{
	DevicesEnroll: DevicesWrite,
}

// Has reports whether the set grants p. A grant of "*" covers everything,
// "users.*" covers every "users." permission and a wider permission
// covers the ones it implies.
func (s Set) Has(p Permission) bool {
	if wider, ok := implied[p]; ok && s.Has(wider) {
		return true
	}
	for _, g := range s.perms {
		if g == All || g == p {
			return true
		}
		if prefix, ok := strings.CutSuffix(string(g), ".*"); ok && strings.HasPrefix(string(p), prefix+".") {
			return true
		}
	}
	return false
}

// List returns the granted permissions, sorted.
func (s Set) List() []Permission {
	return slices.Clone(s.perms)
}

// SyncBuiltins writes the built-in roles to the database so that permission
// changes shipped in a new version take effect without a migration.
func SyncBuiltins(ctx context.Context, q db.Querier) error {
	for _, r := range Builtin() {
		_, err := q.Exec(ctx, `
INSERT INTO roles (id, name, description, builtin, permissions)
VALUES ($1, $2, $3, true, $4)
ON CONFLICT (id) DO UPDATE
SET name = EXCLUDED.name, description = EXCLUDED.description,
    builtin = true, permissions = EXCLUDED.permissions`,
			r.ID, r.Name, r.Description, toStrings(r.Permissions))
		if err != nil {
			return fmt.Errorf("sync role %s: %w", r.ID, err)
		}
	}
	return nil
}

// ListRoles returns every role with its permissions.
func ListRoles(ctx context.Context, q db.Querier) ([]Role, error) {
	rows, err := q.Query(ctx, `SELECT id, name, description, builtin, permissions FROM roles ORDER BY builtin DESC, id <> 'global_admin', name`)
	if err != nil {
		return nil, fmt.Errorf("list roles: %w", err)
	}
	roles, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Role, error) {
		var r Role
		var perms []string
		if err := row.Scan(&r.ID, &r.Name, &r.Description, &r.Builtin, &perms); err != nil {
			return Role{}, err //nolint:wrapcheck // wrapped by the caller below.
		}
		r.Permissions = fromStrings(perms)
		return r, nil
	})
	if err != nil {
		return nil, fmt.Errorf("list roles: %w", err)
	}
	return roles, nil
}

// AccountPermissions returns the union of permissions of the account's roles.
func AccountPermissions(ctx context.Context, q db.Querier, accountID string) (Set, error) {
	rows, err := q.Query(ctx, `
SELECT DISTINCT unnest(r.permissions)
FROM role_assignments ra JOIN roles r ON r.id = ra.role_id
WHERE ra.account_id = $1`, accountID)
	if err != nil {
		return Set{}, fmt.Errorf("load permissions: %w", err)
	}
	perms, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return Set{}, fmt.Errorf("load permissions: %w", err)
	}
	return NewSet(fromStrings(perms)), nil
}

// AccountRoles returns the role IDs assigned to an account.
func AccountRoles(ctx context.Context, q db.Querier, accountID string) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT role_id FROM role_assignments WHERE account_id = $1 ORDER BY role_id`, accountID)
	if err != nil {
		return nil, fmt.Errorf("load roles: %w", err)
	}
	roles, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("load roles: %w", err)
	}
	return roles, nil
}

// SetAccountRoles replaces the account's directory-wide role assignments.
// It returns an error naming the first unknown role.
func SetAccountRoles(ctx context.Context, tx pgx.Tx, accountID string, roleIDs []string, by string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM role_assignments WHERE account_id = $1 AND scope = '*'`, accountID); err != nil {
		return fmt.Errorf("clear roles: %w", err)
	}
	for _, id := range roleIDs {
		var byArg any
		if by != "" {
			byArg = by
		}
		tag, err := tx.Exec(ctx, `
INSERT INTO role_assignments (account_id, role_id, scope, created_by)
SELECT $1, id, '*', $3 FROM roles WHERE id = $2
ON CONFLICT DO NOTHING`, accountID, id, byArg)
		if err != nil {
			return fmt.Errorf("assign role %s: %w", id, err)
		}
		if tag.RowsAffected() == 0 {
			return &UnknownRoleError{ID: id}
		}
	}
	return nil
}

// CountGlobalAdmins returns the number of enabled accounts holding the
// global administrator role, to refuse removing the last one.
func CountGlobalAdmins(ctx context.Context, q db.Querier) (int, error) {
	var n int
	err := q.QueryRow(ctx, `
SELECT count(DISTINCT a.id) FROM accounts a
JOIN role_assignments ra ON ra.account_id = a.id
WHERE ra.role_id = $1 AND NOT a.disabled`, GlobalAdmin).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count global admins: %w", err)
	}
	return n, nil
}

// UnknownRoleError reports a role ID that does not exist.
type UnknownRoleError struct{ ID string }

func (e *UnknownRoleError) Error() string { return fmt.Sprintf("unknown role %q", e.ID) }

func toStrings(p []Permission) []string {
	out := make([]string, len(p))
	for i, v := range p {
		out[i] = string(v)
	}
	return out
}

func fromStrings(s []string) []Permission {
	out := make([]Permission, len(s))
	for i, v := range s {
		out[i] = Permission(v)
	}
	return out
}
