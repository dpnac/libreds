package sso

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/directory"
)

// UserMFA is the second factor of a directory user, for the overview of
// the console (MFA page).
type UserMFA struct {
	ID          string `json:"id"`
	Login       string `json:"login"`
	DisplayName string `json:"display_name"`
	Enabled     bool   `json:"enabled"`
	Builtin     bool   `json:"builtin"`
	// Service: a service account, which never signs in to the single
	// sign-on (no second factor asked).
	Service bool `json:"service"`
	// TOTP: an authenticator app (its own, or the console's for an
	// administrator mirrored in the directory: Console).
	TOTP          bool       `json:"totp"`
	Console       bool       `json:"console,omitempty"`
	RecoveryCodes int        `json:"recovery_codes"`
	EnabledAt     *time.Time `json:"enabled_at,omitempty"`
	LockedUntil   *time.Time `json:"locked_until,omitempty"`
	// Passkeys counts the passkeys of the current SSO address.
	Passkeys int `json:"passkeys"`
	// Cards counts the active smart cards by kind (piv, token, file).
	Cards        map[string]int `json:"cards"`
	LastSignInAt *time.Time     `json:"last_sign_in_at,omitempty"`
}

// Strong reports whether the user has a second factor: an authenticator
// app, a passkey, or a smart card or token (a .p12 file is one factor
// only).
func (u UserMFA) Strong() bool {
	return u.TOTP || u.Passkeys > 0 || u.Cards["piv"] > 0 || u.Cards["token"] > 0
}

// linkedLister lists the directory accounts using the console's second
// factor (auth.Service).
type linkedLister interface {
	LinkedMFAAll(ctx context.Context) (map[string]int, error)
}

// MFAOverview returns the second factor of each user.
func (s *Service) MFAOverview(ctx context.Context, users []directory.User) ([]UserMFA, error) {
	type own struct {
		totp      bool
		codes     int
		enabledAt *time.Time
		locked    *time.Time
	}
	owns := map[string]own{}
	rows, err := s.pool.Query(ctx, `SELECT lower(user_id::text), totp_enabled, cardinality(recovery_codes), enabled_at, locked_until FROM user_mfa`)
	if err != nil {
		return nil, fmt.Errorf("load users mfa: %w", err)
	}
	for rows.Next() {
		var (
			id string
			o  own
		)
		if err := rows.Scan(&id, &o.totp, &o.codes, &o.enabledAt, &o.locked); err != nil {
			rows.Close()
			return nil, fmt.Errorf("load users mfa: %w", err)
		}
		owns[id] = o
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load users mfa: %w", err)
	}

	cards := map[string]map[string]int{}
	rows, err = s.pool.Query(ctx, `SELECT lower(user_id), card_kind, count(*) FROM smartcards WHERE status = 'active' GROUP BY 1, 2`)
	if err != nil {
		return nil, fmt.Errorf("count smart cards: %w", err)
	}
	for rows.Next() {
		var (
			id, kind string
			n        int
		)
		if err := rows.Scan(&id, &kind, &n); err != nil {
			rows.Close()
			return nil, fmt.Errorf("count smart cards: %w", err)
		}
		if cards[id] == nil {
			cards[id] = map[string]int{}
		}
		cards[id][kind] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("count smart cards: %w", err)
	}

	passkeys := map[string]int{}
	rows, err = s.pool.Query(ctx, `
SELECT lower(p.user_id::text), count(*) FROM user_passkeys p, sso_settings st
WHERE st.passkeys AND st.issuer <> '' AND p.rp_id = split_part(split_part(st.issuer, '://', 2), ':', 1) GROUP BY 1`)
	if err != nil {
		return nil, fmt.Errorf("count passkeys: %w", err)
	}
	for rows.Next() {
		var (
			id string
			n  int
		)
		if err := rows.Scan(&id, &n); err != nil {
			rows.Close()
			return nil, fmt.Errorf("count passkeys: %w", err)
		}
		passkeys[id] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("count passkeys: %w", err)
	}

	last := map[string]time.Time{}
	rows, err = s.pool.Query(ctx, `
SELECT lower(target_id), max(occurred_at) FROM audit_events
WHERE action = 'sso.sign_in' AND outcome = 'success' GROUP BY 1`)
	if err != nil {
		return nil, fmt.Errorf("last sign-ins: %w", err)
	}
	for rows.Next() {
		var (
			id string
			at time.Time
		)
		if err := rows.Scan(&id, &at); err != nil {
			rows.Close()
			return nil, fmt.Errorf("last sign-ins: %w", err)
		}
		last[id] = at
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("last sign-ins: %w", err)
	}

	linked := map[string]int{}
	if l, ok := s.linked.(linkedLister); ok {
		if linked, err = l.LinkedMFAAll(ctx); err != nil {
			return nil, err //nolint:wrapcheck // wrapped by auth.
		}
	}

	st, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	svcDNs, err := s.serviceOUDNs(ctx, st.ServiceOUs)
	if err != nil {
		return nil, err
	}

	out := make([]UserMFA, 0, len(users))
	for _, u := range users {
		id := strings.ToLower(u.GUID)
		m := UserMFA{
			ID: u.GUID, Login: u.Login, DisplayName: u.DisplayName, Enabled: usable(u, s.now()), Builtin: u.Builtin,
			Cards: map[string]int{}, Service: inServiceOU(svcDNs, u),
		}
		if n, ok := linked[id]; ok {
			m.TOTP, m.Console, m.RecoveryCodes = true, true, n
		} else if o, ok := owns[id]; ok && o.totp {
			m.TOTP, m.RecoveryCodes, m.EnabledAt = true, o.codes, o.enabledAt
		}
		if o, ok := owns[id]; ok && o.locked != nil && o.locked.After(s.now()) {
			m.LockedUntil = o.locked
		}
		m.Passkeys = passkeys[id]
		for k, n := range cards[id] {
			m.Cards[k] = n
		}
		if at, ok := last[id]; ok {
			m.LastSignInAt = &at
		}
		out = append(out, m)
	}
	return out, nil
}
