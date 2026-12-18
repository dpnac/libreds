package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dpnac/libreds/internal/db"
)

// Account is an administrator account as exposed by the API. It never
// carries secrets.
type Account struct {
	ID                 string     `json:"id"`
	Username           string     `json:"username"`
	DisplayName        string     `json:"display_name"`
	GivenName          string     `json:"given_name"`
	FamilyName         string     `json:"family_name"`
	Email              string     `json:"email"`
	Source             string     `json:"source"`
	TOTPEnabled        bool       `json:"totp_enabled"`
	MustChangePassword bool       `json:"must_change_password"`
	Disabled           bool       `json:"disabled"`
	LockedUntil        *time.Time `json:"locked_until,omitempty"`
	LastLoginAt        *time.Time `json:"last_login_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	Roles              []string   `json:"roles"`
}

// AuditView is the subset of an account recorded in audit before/after.
func (a Account) AuditView() map[string]any {
	return map[string]any{
		"username":             a.Username,
		"display_name":         a.DisplayName,
		"given_name":           a.GivenName,
		"family_name":          a.FamilyName,
		"email":                a.Email,
		"totp_enabled":         a.TOTPEnabled,
		"must_change_password": a.MustChangePassword,
		"disabled":             a.Disabled,
		"roles":                a.Roles,
	}
}

// Errors returned by account operations.
var (
	ErrNotFound         = errors.New("account not found")
	ErrUsernameTaken    = errors.New("username already exists")
	ErrInvalidUsername  = errors.New("invalid username")
	ErrInvalidEmail     = errors.New("invalid e-mail address")
	ErrPasswordRejected = errors.New("password does not meet the policy")
)

// PolicyError lists password policy problems.
type PolicyError struct{ Problems []PasswordProblem }

func (e *PolicyError) Error() string { return fmt.Sprintf("password policy: %v", e.Problems) }

// Unwrap lets callers test errors.Is(err, ErrPasswordRejected).
func (e *PolicyError) Unwrap() error { return ErrPasswordRejected }

var (
	usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
	emailRe    = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
)

// NormalizeUsername lowercases and trims a username.
func NormalizeUsername(u string) string { return strings.ToLower(strings.TrimSpace(u)) }

// NewAccount describes an account to create.
type NewAccount struct {
	Username           string
	DisplayName        string
	GivenName          string
	FamilyName         string
	Email              string
	Password           string
	MustChangePassword bool
}

const accountColumns = `a.id, a.username, a.display_name, a.given_name, a.family_name, a.email, a.source, a.totp_enabled,
    a.must_change_password, a.disabled, a.locked_until, a.last_login_at, a.created_at,
    coalesce((SELECT array_agg(role_id ORDER BY role_id) FROM role_assignments ra WHERE ra.account_id = a.id), '{}')`

func scanAccount(row pgx.Row) (Account, error) {
	var a Account
	err := row.Scan(&a.ID, &a.Username, &a.DisplayName, &a.GivenName, &a.FamilyName, &a.Email, &a.Source, &a.TOTPEnabled,
		&a.MustChangePassword, &a.Disabled, &a.LockedUntil, &a.LastLoginAt, &a.CreatedAt, &a.Roles)
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	if err != nil {
		return Account{}, fmt.Errorf("scan account: %w", err)
	}
	return a, nil
}

// CreateAccount validates and inserts an account.
func CreateAccount(ctx context.Context, q db.Querier, n NewAccount, minPasswordLength int) (Account, error) {
	n.Username = NormalizeUsername(n.Username)
	n.Email = strings.TrimSpace(n.Email)
	n.DisplayName = strings.TrimSpace(n.DisplayName)
	n.GivenName = strings.TrimSpace(n.GivenName)
	n.FamilyName = strings.TrimSpace(n.FamilyName)
	if n.DisplayName == "" {
		n.DisplayName = strings.TrimSpace(n.GivenName + " " + n.FamilyName)
	}
	if !usernameRe.MatchString(n.Username) {
		return Account{}, ErrInvalidUsername
	}
	if n.Email != "" && !emailRe.MatchString(n.Email) {
		return Account{}, ErrInvalidEmail
	}
	if probs := CheckPassword(n.Password, n.Username, minPasswordLength); len(probs) > 0 {
		return Account{}, &PolicyError{Problems: probs}
	}
	hash, err := HashPassword(n.Password)
	if err != nil {
		return Account{}, err
	}
	var id string
	err = q.QueryRow(ctx, `
INSERT INTO accounts (username, display_name, given_name, family_name, email, password_hash, must_change_password)
VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
		n.Username, n.DisplayName, n.GivenName, n.FamilyName, n.Email, hash, n.MustChangePassword).Scan(&id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return Account{}, ErrUsernameTaken
		}
		return Account{}, fmt.Errorf("insert account: %w", err)
	}
	return GetAccount(ctx, q, id)
}

// GetAccount returns one account by ID.
func GetAccount(ctx context.Context, q db.Querier, id string) (Account, error) {
	return scanAccount(q.QueryRow(ctx, `SELECT `+accountColumns+` FROM accounts a WHERE a.id::text = $1`, id))
}

// GetAccountByUsername returns one account by username.
func GetAccountByUsername(ctx context.Context, q db.Querier, username string) (Account, error) {
	return scanAccount(q.QueryRow(ctx, `SELECT `+accountColumns+` FROM accounts a WHERE a.username = $1`, NormalizeUsername(username)))
}

// ListAccounts returns every administrator account.
func ListAccounts(ctx context.Context, q db.Querier) ([]Account, error) {
	rows, err := q.Query(ctx, `SELECT `+accountColumns+` FROM accounts a ORDER BY a.username`)
	if err != nil {
		return nil, fmt.Errorf("list accounts: %w", err)
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list accounts: %w", err)
	}
	return out, nil
}

// CountAccounts returns the number of accounts.
func CountAccounts(ctx context.Context, q db.Querier) (int, error) {
	var n int
	if err := q.QueryRow(ctx, `SELECT count(*) FROM accounts`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count accounts: %w", err)
	}
	return n, nil
}

// AccountUpdate holds optional changes; nil fields are left untouched.
type AccountUpdate struct {
	DisplayName *string
	Email       *string
	Disabled    *bool
}

// UpdateAccount applies u and returns the updated account.
func UpdateAccount(ctx context.Context, q db.Querier, id string, u AccountUpdate) (Account, error) {
	if u.Email != nil {
		e := strings.TrimSpace(*u.Email)
		if e != "" && !emailRe.MatchString(e) {
			return Account{}, ErrInvalidEmail
		}
		u.Email = &e
	}
	if u.DisplayName != nil {
		d := strings.TrimSpace(*u.DisplayName)
		u.DisplayName = &d
	}
	tag, err := q.Exec(ctx, `
UPDATE accounts SET
    display_name = coalesce($2, display_name),
    email = coalesce($3, email),
    disabled = coalesce($4, disabled),
    updated_at = now()
WHERE id::text = $1`, id, u.DisplayName, u.Email, u.Disabled)
	if err != nil {
		return Account{}, fmt.Errorf("update account: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return Account{}, ErrNotFound
	}
	if u.Disabled != nil && *u.Disabled {
		if err := RevokeSessions(ctx, q, id, ""); err != nil {
			return Account{}, err
		}
	}
	return GetAccount(ctx, q, id)
}

// SetPassword stores a new password hash after checking the policy.
// mustChange forces a change at next sign-in (one-time passwords).
func SetPassword(ctx context.Context, q db.Querier, id, username, password string, mustChange bool, minLength int) error {
	if probs := CheckPassword(password, username, minLength); len(probs) > 0 {
		return &PolicyError{Problems: probs}
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `
UPDATE accounts SET password_hash = $2, must_change_password = $3, password_changed_at = now(),
    failed_logins = 0, locked_until = NULL, updated_at = now()
WHERE id::text = $1`, id, hash, mustChange)
	if err != nil {
		return fmt.Errorf("set password: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	// A new password lifts the sign-in blocks of the account (throttle.go).
	if _, err := q.Exec(ctx, `DELETE FROM login_throttle WHERE username = $1`, username); err != nil {
		return fmt.Errorf("lift sign-in blocks: %w", err)
	}
	if _, err := q.Exec(ctx, `DELETE FROM login_failures WHERE username = $1`, username); err != nil {
		return fmt.Errorf("lift sign-in blocks: %w", err)
	}
	return nil
}

// ResetMFA removes the account's TOTP authenticator and recovery codes and
// signs it out everywhere; it must enroll again at next sign-in.
func ResetMFA(ctx context.Context, q db.Querier, id string) error {
	tag, err := q.Exec(ctx, `
UPDATE accounts SET totp_secret = NULL, totp_enabled = false, totp_last_step = 0, mfa_failures = 0, updated_at = now()
WHERE id::text = $1`, id)
	if err != nil {
		return fmt.Errorf("reset mfa: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if _, err := q.Exec(ctx, `DELETE FROM recovery_codes WHERE account_id::text = $1`, id); err != nil {
		return fmt.Errorf("delete recovery codes: %w", err)
	}
	return RevokeSessions(ctx, q, id, "")
}
