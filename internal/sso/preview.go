package sso

import (
	"context"
	"errors"
	"slices"

	"github.com/dpnac/libreds/internal/directory"
)

// TokenPreview is what an application would receive in its ID token for a
// user, without signing anything in.
type TokenPreview struct {
	// Allowed tells whether the user may sign in to the application now
	// (enabled account, member of an allowed group).
	Allowed bool     `json:"allowed"`
	Scopes  []string `json:"scopes"`
	// Claims are those of the ID token (and /userinfo), without the times
	// and identifiers Hydra adds (exp, iat, jti, sid…).
	Claims map[string]any `json:"claims"`
}

// PreviewToken returns the ID token claims an application would receive
// for a user (login, UPN, e-mail address or identifier) with the given
// scopes (default: openid profile email).
func (s *Service) PreviewToken(ctx context.Context, clientID, user string, scopes []string) (TokenPreview, error) {
	c, err := s.Client(ctx, clientID)
	if err != nil {
		return TokenPreview{}, err
	}
	if c.Kind == KindService {
		return TokenPreview{}, FieldErrors{"kind": "no_users"}
	}
	u, err := s.dir.FindUser(ctx, user)
	if errors.Is(err, directory.ErrNotFound) {
		u, err = s.dir.User(ctx, user)
	}
	if errors.Is(err, directory.ErrNotFound) {
		return TokenPreview{}, FieldErrors{"user": "not_found"}
	}
	if err != nil {
		return TokenPreview{}, err //nolint:wrapcheck // directory errors are matched by callers.
	}
	granted := []string{"openid"}
	if len(scopes) == 0 {
		scopes = []string{"profile", "email"}
	}
	for _, sc := range scopes {
		if !slices.Contains(supportedScopes, sc) {
			return TokenPreview{}, FieldErrors{"scope": "unknown_scope"}
		}
		if !slices.Contains(granted, sc) {
			granted = append(granted, sc)
		}
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return TokenPreview{}, err
	}
	claims, err := s.Claims(ctx, c, u, granted)
	if err != nil {
		return TokenPreview{}, err
	}
	claims["iss"] = st.Issuer
	claims["aud"] = []string{c.ID}
	claims["sub"] = u.GUID
	_, err = s.allowed(ctx, c.ID, u.GUID)
	if err != nil && !errors.Is(err, ErrAppNotAllowed) {
		return TokenPreview{}, err
	}
	return TokenPreview{Allowed: err == nil && usable(u, s.now()), Scopes: granted, Claims: claims}, nil
}
