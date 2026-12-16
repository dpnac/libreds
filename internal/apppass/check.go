package apppass

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/directory"
)

// Directory is what Check needs from the directory service.
type Directory interface {
	// FindUser returns the user whose login, UPN or e-mail address is
	// name; directory.ErrNotFound when there is none (or several), and
	// for accounts LibreDS does not let sign in (built-in, internal).
	FindUser(ctx context.Context, name string) (directory.User, error)
	// CheckPassword checks the user's directory password. A wrong
	// password is (false, nil).
	CheckPassword(ctx context.Context, u directory.User, password string) (bool, error)
}

// Methods a check can succeed with.
const (
	MethodAppPassword       = "app_password"
	MethodDirectoryPassword = "directory_password"
)

// Reasons a check is denied. They are returned to the auth client (which
// only logs them) and never shown to the person signing in.
const (
	ReasonInvalidCredentials = "invalid_credentials" //nolint:gosec // G101: a reason code, not a credential.
	ReasonUsageNotAllowed    = "usage_not_allowed"   // not allowed for this password
	ReasonClientNotAllowed   = "client_not_allowed"  // the auth client may not check this usage
	ReasonNetworkNotAllowed  = "network_not_allowed" // remote address outside the allowed networks
	ReasonExpired            = "expired"             // application password past its expiry
	ReasonAccountDisabled    = "account_disabled"    // disabled or expired directory account
	ReasonDirectoryPassword  = "directory_password_not_allowed"
	ReasonUnknownUsage       = "unknown_usage"
)

// CheckRequest is a login presented to an auth client.
type CheckRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// Usage is imap, pop3, smtp or dav.
	Usage string `json:"usage"`
	// RemoteIP is the address of the application signing in, as the
	// mail server sees it.
	RemoteIP string `json:"remote_ip"`
}

// CheckedUser identifies the account a successful check signed in.
type CheckedUser struct {
	ID    string `json:"id"`
	Login string `json:"login"`
	UPN   string `json:"upn"`
	Mail  string `json:"mail"`
}

// CheckResult is the outcome of Check.
type CheckResult struct {
	OK     bool         `json:"ok"`
	Method string       `json:"method,omitempty"`
	Reason string       `json:"reason,omitempty"`
	User   *CheckedUser `json:"user,omitempty"`
	// AppPassword names the application password used.
	AppPassword *PasswordRef `json:"app_password,omitempty"`
}

// PasswordRef names an application password.
type PasswordRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func deny(reason string) CheckResult { return CheckResult{Reason: reason} }

// Check decides whether req is a valid login for client:
//
//   - a value with the application password prefix is checked against
//     LibreDS only (usage, expiry, allowed networks, account enabled), and
//     never against the directory;
//   - any other value is the directory password, checked against Samba
//     only when the client accepts directory passwords.
func (s *Store) Check(ctx context.Context, dir Directory, client Client, req CheckRequest) (CheckResult, error) {
	usage := strings.ToLower(strings.TrimSpace(req.Usage))
	if !slices.Contains(Usages, usage) {
		return deny(ReasonUnknownUsage), nil
	}
	if !slices.Contains(client.Usages, usage) {
		return deny(ReasonClientNotAllowed), nil
	}
	name := strings.TrimSpace(req.Username)
	if name == "" || req.Password == "" || len(name) > 256 || len(req.Password) > 512 {
		return deny(ReasonInvalidCredentials), nil
	}

	if LooksLikePassword(req.Password) {
		return s.checkAppPassword(ctx, dir, usage, name, req)
	}

	if !client.DirectoryPassword {
		return deny(ReasonDirectoryPassword), nil
	}
	u, err := dir.FindUser(ctx, name)
	if errors.Is(err, directory.ErrNotFound) {
		return deny(ReasonInvalidCredentials), nil
	}
	if err != nil {
		return CheckResult{}, fmt.Errorf("find user: %w", err)
	}
	// The password first: the state of an account is only told to whoever
	// knows its password (Samba refuses the bind of a disabled account).
	ok, err := dir.CheckPassword(ctx, u, req.Password)
	if err != nil {
		return CheckResult{}, fmt.Errorf("check directory password: %w", err)
	}
	if !ok {
		return deny(ReasonInvalidCredentials), nil
	}
	if !accountUsable(u, s.now) {
		return deny(ReasonAccountDisabled), nil
	}
	return CheckResult{OK: true, Method: MethodDirectoryPassword, User: checked(u)}, nil
}

func (s *Store) checkAppPassword(ctx context.Context, dir Directory, usage, name string, req CheckRequest) (CheckResult, error) {
	id, secret, ok := parseToken(PasswordPrefix, strings.TrimSpace(req.Password))
	if !ok {
		return deny(ReasonInvalidCredentials), nil
	}
	var p Password
	var hash []byte
	err := s.pool.QueryRow(ctx, `SELECT `+passwordCols+`, secret_hash FROM app_passwords WHERE id = $1`, id).Scan(
		&p.ID, &p.UserID, &p.UserLogin, &p.Name, &p.Usages, &p.AllowedNetworks, &p.ExpiresAt,
		&p.CreatedAt, &p.CreatedBy, &p.LastUsedAt, &p.LastUsedIP, &p.LastUsedService, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		hashSecret(secret) // same work as a known id
		return deny(ReasonInvalidCredentials), nil
	}
	if err != nil {
		return CheckResult{}, fmt.Errorf("read app password: %w", err)
	}
	if subtle.ConstantTimeCompare(hashSecret(secret), hash) != 1 {
		return deny(ReasonInvalidCredentials), nil
	}
	// The password must belong to the account named: the mail server
	// opens the mailbox of the username it was given.
	u, err := dir.FindUser(ctx, name)
	if errors.Is(err, directory.ErrNotFound) {
		return deny(ReasonInvalidCredentials), nil
	}
	if err != nil {
		return CheckResult{}, fmt.Errorf("find user: %w", err)
	}
	if !strings.EqualFold(u.GUID, p.UserID) {
		return deny(ReasonInvalidCredentials), nil
	}
	switch {
	case p.ExpiresAt != nil && !s.now().Before(*p.ExpiresAt):
		return deny(ReasonExpired), nil
	case !slices.Contains(p.Usages, usage):
		return deny(ReasonUsageNotAllowed), nil
	case !allowedFrom(p.AllowedNetworks, req.RemoteIP):
		return deny(ReasonNetworkNotAllowed), nil
	case !accountUsable(u, s.now):
		return deny(ReasonAccountDisabled), nil
	}
	// Last use, written at most once a minute unless the address or
	// usage changes, so that busy clients do not write on every login.
	if _, err := s.pool.Exec(ctx, `UPDATE app_passwords SET last_used_at = now(), last_used_ip = $2, last_used_service = $3
WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute' OR last_used_ip <> $2 OR last_used_service <> $3)`,
		p.ID, strings.TrimSpace(req.RemoteIP), usage); err != nil {
		return CheckResult{}, fmt.Errorf("touch app password: %w", err)
	}
	return CheckResult{OK: true, Method: MethodAppPassword, User: checked(u), AppPassword: &PasswordRef{ID: p.ID, Name: p.Name}}, nil
}

func accountUsable(u directory.User, now func() time.Time) bool {
	if !u.Enabled {
		return false
	}
	return u.Expires == nil || now().Before(*u.Expires)
}

func checked(u directory.User) *CheckedUser {
	return &CheckedUser{ID: u.GUID, Login: u.Login, UPN: u.UPN, Mail: u.Mail}
}
