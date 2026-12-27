package sso

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/text/unicode/norm"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/rbac"
)

// Kinds of client.
const (
	// KindWeb is an application with a server side, which keeps a secret.
	KindWeb = "web"
	// KindSPA is a browser or mobile application: no secret, PKCE.
	KindSPA = "spa"
	// KindService is a service account (client credentials).
	KindService = "service"
)

// Groups sent to an application in the "groups" claim.
const (
	// GroupsRequested: every group, when the application asks for the
	// "groups" scope.
	GroupsRequested = "requested"
	// GroupsAlways: every group, even when the application does not ask.
	GroupsAlways = "always"
	// GroupsAllowed: always, but only the application's allowed groups.
	GroupsAllowed = "allowed"
)

// How a client with a secret authenticates on the token endpoint.
const (
	// TokenAuthBasic: HTTP Basic header.
	TokenAuthBasic = "client_secret_basic"
	// TokenAuthPost: client_id and client_secret form fields.
	TokenAuthPost = "client_secret_post"
)

// Client is an application or a service account.
type Client struct {
	ID                   string   `json:"id"`
	Name                 string   `json:"name"`
	Kind                 string   `json:"kind"`
	RedirectURIs         []string `json:"redirect_uris"`
	PostLogoutURIs       []string `json:"post_logout_uris"`
	BackchannelLogoutURI string   `json:"backchannel_logout_uri"`
	HomeURL              string   `json:"home_url"`
	AllowedGroups        []string `json:"allowed_groups"`
	// GroupsClaim: which groups go in the "groups" claim (GroupsRequested,
	// GroupsAlways or GroupsAllowed).
	GroupsClaim string `json:"groups_claim"`
	// TokenAuth: how the secret is sent to the token endpoint
	// (TokenAuthBasic or TokenAuthPost); unused by browser applications.
	TokenAuth string `json:"token_auth"`
	// ClientCredentials: a web application may also get a token without
	// a user (client credentials grant).
	ClientCredentials bool       `json:"client_credentials"`
	Scopes            []string   `json:"scopes"`
	Enabled           bool       `json:"enabled"`
	SecretHint        string     `json:"secret_hint"`
	SecretLost        bool       `json:"secret_lost"`
	CreatedAt         time.Time  `json:"created_at"`
	CreatedBy         string     `json:"created_by"`
	UpdatedAt         time.Time  `json:"updated_at"`
	LastUsedAt        *time.Time `json:"last_used_at,omitempty"`
	SyncError         string     `json:"sync_error,omitempty"`
	// SAML is the SAML side of a SAML application (KindSAML).
	SAML *SAMLConfig `json:"saml,omitempty"`
}

// ClientInput creates (Kind required) or updates a client; nil fields
// are kept.
type ClientInput struct {
	Name                 *string   `json:"name"`
	Kind                 string    `json:"kind"`
	RedirectURIs         *[]string `json:"redirect_uris"`
	PostLogoutURIs       *[]string `json:"post_logout_uris"`
	BackchannelLogoutURI *string   `json:"backchannel_logout_uri"`
	HomeURL              *string   `json:"home_url"`
	AllowedGroups        *[]string `json:"allowed_groups"`
	GroupsClaim          *string   `json:"groups_claim"`
	TokenAuth            *string   `json:"token_auth"`
	ClientCredentials    *bool     `json:"client_credentials"`
	Scopes               *[]string `json:"scopes"`
	Enabled              *bool     `json:"enabled"`
	// SAML sets the SAML side of a SAML application.
	SAML *SAMLInput `json:"saml"`
}

const clientCols = `id, name, kind, redirect_uris, post_logout_uris, backchannel_logout_uri, home_url, allowed_groups::text[],
groups_claim, token_auth, client_credentials, scopes, enabled, secret_hint, secret_lost, created_at, created_by, updated_at, last_used_at, sync_error`

func scanClient(row pgx.Row) (Client, error) {
	var c Client
	err := row.Scan(&c.ID, &c.Name, &c.Kind, &c.RedirectURIs, &c.PostLogoutURIs, &c.BackchannelLogoutURI, &c.HomeURL, &c.AllowedGroups,
		&c.GroupsClaim, &c.TokenAuth, &c.ClientCredentials, &c.Scopes, &c.Enabled, &c.SecretHint, &c.SecretLost, &c.CreatedAt, &c.CreatedBy, &c.UpdatedAt, &c.LastUsedAt, &c.SyncError)
	return c, err //nolint:wrapcheck // wrapped by callers.
}

// Clients returns every application and service account.
func (s *Service) Clients(ctx context.Context) ([]Client, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+clientCols+` FROM sso_clients ORDER BY kind = 'service', lower(name)`)
	if err != nil {
		return nil, fmt.Errorf("list sso clients: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Client, error) { return scanClient(r) })
	if err != nil {
		return nil, fmt.Errorf("list sso clients: %w", err)
	}
	if err := attachSAML(ctx, s.pool, out); err != nil {
		return nil, err
	}
	return out, nil
}

// Client returns one client.
func (s *Service) Client(ctx context.Context, id string) (Client, error) {
	c, err := scanClient(s.pool.QueryRow(ctx, `SELECT `+clientCols+` FROM sso_clients WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	if err != nil {
		return Client{}, fmt.Errorf("get sso client: %w", err)
	}
	cs := []Client{c}
	if err := attachSAML(ctx, s.pool, cs); err != nil {
		return Client{}, err
	}
	return cs[0], nil
}

// slug makes a client id from a name: lower-case ASCII letters, digits
// and dashes.
func slug(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range norm.NFD.String(strings.ToLower(name)) {
		switch {
		case unicode.Is(unicode.Mn, r):
		case r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r)):
			b.WriteRune(r)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.TrimSuffix(b.String(), "-")
	if len(out) > 40 {
		out = strings.TrimSuffix(out[:40], "-")
	}
	if out == "" {
		out = "app"
	}
	return out
}

// CheckRedirectURI accepts https:// URLs, and http:// ones on the local
// machine only (development); never a fragment.
func CheckRedirectURI(v string) bool {
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || u.Fragment != "" || u.User != nil || strings.ContainsAny(v, " \t\n") {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		return loopback(u.Hostname())
	}
	return false
}

func cleanURIs(field string, in []string, fe FieldErrors, max int) []string {
	out := []string{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if !CheckRedirectURI(v) || len(v) > 2048 {
			fe[field] = "invalid"
			continue
		}
		if slices.Contains(out, v) {
			fe[field] = "duplicate"
			continue
		}
		out = append(out, v)
	}
	if len(out) > max {
		fe[field] = "too_many"
	}
	return out
}

func cleanGroups(in []string, fe FieldErrors) []string {
	out := []string{}
	for _, g := range in {
		g = strings.ToLower(strings.TrimSpace(g))
		if !isUUID(g) {
			fe["allowed_groups"] = "invalid"
			continue
		}
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	return out
}

func isUUID(s string) bool {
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
			if !strings.ContainsRune("0123456789abcdef", r) {
				return false
			}
		}
	}
	return true
}

func cleanScopes(in []string, fe FieldErrors) []string {
	known := rbac.Known()
	out := []string{}
	for _, sc := range in {
		for _, f := range strings.Fields(sc) {
			if !slices.Contains(known, rbac.Permission(f)) {
				fe["scopes"] = "unknown_scope"
				continue
			}
			if !slices.Contains(out, f) {
				out = append(out, f)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (in *ClientInput) clean(c *Client, creating bool) error {
	fe := FieldErrors{}
	if in.Name != nil {
		name := strings.Join(strings.Fields(*in.Name), " ")
		if name == "" || len(name) > 100 {
			fe["name"] = "invalid"
		}
		c.Name = name
	} else if creating {
		fe["name"] = "required"
	}
	if in.RedirectURIs != nil {
		c.RedirectURIs = cleanURIs("redirect_uris", *in.RedirectURIs, fe, 20)
	}
	if in.PostLogoutURIs != nil {
		c.PostLogoutURIs = cleanURIs("post_logout_uris", *in.PostLogoutURIs, fe, 20)
	}
	if in.BackchannelLogoutURI != nil {
		v := strings.TrimSpace(*in.BackchannelLogoutURI)
		if v != "" && !CheckRedirectURI(v) {
			fe["backchannel_logout_uri"] = "invalid"
		}
		c.BackchannelLogoutURI = v
	}
	if in.HomeURL != nil {
		v := strings.TrimSpace(*in.HomeURL)
		if v != "" && !CheckRedirectURI(v) {
			fe["home_url"] = "invalid"
		}
		c.HomeURL = v
	}
	if in.AllowedGroups != nil {
		c.AllowedGroups = cleanGroups(*in.AllowedGroups, fe)
	}
	if in.Scopes != nil {
		c.Scopes = cleanScopes(*in.Scopes, fe)
	}
	if in.GroupsClaim != nil {
		switch *in.GroupsClaim {
		case GroupsRequested, GroupsAlways, GroupsAllowed:
			c.GroupsClaim = *in.GroupsClaim
		default:
			fe["groups_claim"] = "invalid"
		}
	}
	if in.TokenAuth != nil {
		switch *in.TokenAuth {
		case TokenAuthBasic, TokenAuthPost:
			c.TokenAuth = *in.TokenAuth
		default:
			fe["token_auth"] = "invalid"
		}
	}
	if in.ClientCredentials != nil {
		c.ClientCredentials = *in.ClientCredentials
	}
	if in.Enabled != nil {
		c.Enabled = *in.Enabled
	}
	if c.Kind == KindSAML {
		if c.SAML == nil {
			c.SAML = defaultSAML()
		}
		in.SAML.clean(c.SAML, fe)
	} else if in.SAML != nil {
		fe["saml"] = "not_allowed"
	}
	if c.Kind != KindWeb && c.ClientCredentials {
		// Service accounts always have it; browser applications have
		// no secret.
		fe["client_credentials"] = "not_allowed"
	}
	if c.Kind == KindService {
		// Service accounts have no users: no sign-in URLs, no groups;
		// they are revoked (deleted), not disabled.
		if len(c.RedirectURIs)+len(c.PostLogoutURIs) > 0 || c.BackchannelLogoutURI != "" || c.HomeURL != "" {
			fe["redirect_uris"] = "not_allowed"
		}
		if len(c.AllowedGroups) > 0 {
			fe["allowed_groups"] = "not_allowed"
		}
		if c.GroupsClaim != GroupsRequested {
			fe["groups_claim"] = "not_allowed"
		}
		if !c.Enabled {
			fe["enabled"] = "not_allowed"
		}
		if len(c.Scopes) == 0 {
			fe["scopes"] = "required"
		}
	} else {
		if (c.Kind == KindSPA || c.Kind == KindSAML) && c.TokenAuth != TokenAuthBasic {
			// No secret to send.
			fe["token_auth"] = "not_allowed"
		}
		if len(c.Scopes) > 0 {
			fe["scopes"] = "not_allowed"
		}
		if len(c.RedirectURIs) == 0 {
			fe["redirect_uris"] = "required"
		}
		if c.Kind == KindSAML && (len(c.PostLogoutURIs) > 0 || c.BackchannelLogoutURI != "") {
			// SAML single logout goes to SAML.SLOURL.
			fe["post_logout_uris"] = "not_allowed"
		}
		if c.GroupsClaim == GroupsAllowed && len(c.AllowedGroups) == 0 {
			// Nothing to filter on: every user may sign in.
			fe["groups_claim"] = "allowed_groups_required"
		}
	}
	return fe.err()
}

// desired is the Hydra client for a LibreDS client.
func (c Client) desired() HydraClient {
	h := HydraClient{
		ClientID: c.ID, ClientName: c.Name,
		RedirectURIs: nonNil(c.RedirectURIs), PostLogoutRedirectURIs: nonNil(c.PostLogoutURIs),
		BackChannelLogoutURI: c.BackchannelLogoutURI, BackChannelLogoutSessionRequired: c.BackchannelLogoutURI != "",
		Audience: []string{}, AllowedCORSOrigins: []string{},
		Metadata: map[string]any{"managed_by": "libreds"},
	}
	switch c.Kind {
	case KindService:
		h.GrantTypes = []string{"client_credentials"}
		h.ResponseTypes = []string{}
		h.Scope = strings.Join(c.Scopes, " ")
		h.TokenEndpointAuthMethod = c.tokenAuth()
	case KindSPA:
		h.GrantTypes = []string{"authorization_code", "refresh_token"}
		h.ResponseTypes = []string{"code"}
		h.Scope = strings.Join(supportedScopes, " ")
		h.TokenEndpointAuthMethod = "none"
		h.AllowedCORSOrigins = origins(c.RedirectURIs)
	default:
		h.GrantTypes = []string{"authorization_code", "refresh_token"}
		if c.ClientCredentials {
			h.GrantTypes = append(h.GrantTypes, "client_credentials")
		}
		h.ResponseTypes = []string{"code"}
		h.Scope = strings.Join(supportedScopes, " ")
		h.TokenEndpointAuthMethod = c.tokenAuth()
	}
	return h
}

// tokenAuth is the token endpoint method of a client with a secret.
func (c Client) tokenAuth() string {
	if c.TokenAuth == TokenAuthPost {
		return TokenAuthPost
	}
	return TokenAuthBasic
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func origins(uris []string) []string {
	out := []string{}
	for _, v := range uris {
		if u, err := url.Parse(v); err == nil && u.Host != "" {
			o := u.Scheme + "://" + u.Host
			if !slices.Contains(out, o) {
				out = append(out, o)
			}
		}
	}
	return out
}

// sameClient compares the fields LibreDS manages.
func sameClient(a, b HydraClient) bool {
	eq := func(x, y []string) bool { return slices.Equal(nonNil(x), nonNil(y)) }
	return a.ClientName == b.ClientName && eq(a.RedirectURIs, b.RedirectURIs) &&
		eq(a.PostLogoutRedirectURIs, b.PostLogoutRedirectURIs) && a.BackChannelLogoutURI == b.BackChannelLogoutURI &&
		a.BackChannelLogoutSessionRequired == b.BackChannelLogoutSessionRequired &&
		eq(a.GrantTypes, b.GrantTypes) && eq(a.ResponseTypes, b.ResponseTypes) && a.Scope == b.Scope &&
		eq(a.Audience, b.Audience) && a.TokenEndpointAuthMethod == b.TokenEndpointAuthMethod &&
		eq(a.AllowedCORSOrigins, b.AllowedCORSOrigins)
}

func hasSecret(kind string) bool { return kind != KindSPA && kind != KindSAML }

// inHydra tells whether a client is an OAuth 2.0 client of Hydra; SAML
// applications are served by LibreDS alone.
func inHydra(kind string) bool { return kind != KindSAML }

func hint(secret string) string { return secret[len(secret)-4:] }

// CreateClient creates an application or a service account in LibreDS and
// in Hydra; the secret (empty for browser applications) is returned once.
func (s *Service) CreateClient(ctx context.Context, in ClientInput) (Client, string, error) {
	switch in.Kind {
	case KindWeb, KindSPA, KindService, KindSAML:
	default:
		return Client{}, "", FieldErrors{"kind": "invalid"}
	}
	c := Client{Kind: in.Kind, Enabled: true, RedirectURIs: []string{}, PostLogoutURIs: []string{}, AllowedGroups: []string{}, Scopes: []string{}, GroupsClaim: GroupsRequested, TokenAuth: TokenAuthBasic}
	if err := in.clean(&c, true); err != nil {
		return Client{}, "", err
	}
	var h *Admin
	if inHydra(c.Kind) {
		var err error
		if h, err = s.hydra(); err != nil {
			return Client{}, "", err
		}
	}
	secret := ""
	if hasSecret(c.Kind) {
		secret = randomToken(32)
		c.SecretHint = hint(secret)
	}
	base := slug(c.Name)
	if c.Kind == KindService {
		base = "svc-" + base
	}
	actor := audit.ActorFrom(ctx).Name
	var created Client
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		for i := 1; ; i++ {
			id := base
			if i > 1 {
				id = base + "-" + strconv.Itoa(i)
			}
			_, err := tx.Exec(ctx, `SAVEPOINT pick`)
			if err != nil {
				return fmt.Errorf("savepoint: %w", err)
			}
			created, err = scanClient(tx.QueryRow(ctx, `
INSERT INTO sso_clients (id, name, kind, redirect_uris, post_logout_uris, backchannel_logout_uri, home_url, allowed_groups, scopes, secret_hint, created_by, groups_claim, token_auth, client_credentials)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::uuid[], $9, $10, $11, $12, $13, $14)
RETURNING `+clientCols, id, c.Name, c.Kind, c.RedirectURIs, c.PostLogoutURIs, c.BackchannelLogoutURI, c.HomeURL, c.AllowedGroups, c.Scopes, c.SecretHint, actor, c.GroupsClaim, c.TokenAuth, c.ClientCredentials))
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == "23505" {
				if _, rerr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT pick`); rerr != nil {
					return fmt.Errorf("rollback savepoint: %w", rerr)
				}
				if pe.ConstraintName == "sso_clients_name_idx" {
					return FieldErrors{"name": "taken"}
				}
				if i > 50 {
					return FieldErrors{"name": "taken"}
				}
				continue
			}
			if err != nil {
				return fmt.Errorf("insert sso client: %w", err)
			}
			break
		}
		if c.SAML != nil {
			if err := saveSAML(ctx, tx, created.ID, c.SAML); err != nil {
				return err
			}
			created.SAML = c.SAML
		}
		if err := audit.Record(ctx, tx, audit.Entry{
			Action: "sso.client.create", TargetType: "sso_client", TargetID: created.ID, TargetName: created.Name, After: created,
		}); err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
		if h == nil {
			return nil
		}
		hc := created.desired()
		hc.ClientSecret = secret
		// Hydra last, inside the transaction: if it refuses, nothing
		// is kept.
		return h.CreateClient(ctx, hc)
	})
	if err != nil {
		return Client{}, "", err //nolint:wrapcheck // wrapped above.
	}
	return created, secret, nil
}

// UpdateClient changes a client and applies it to Hydra.
func (s *Service) UpdateClient(ctx context.Context, id string, in ClientInput) (Client, error) {
	var before, after Client
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		before, err = scanClient(tx.QueryRow(ctx, `SELECT `+clientCols+` FROM sso_clients WHERE id = $1 FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("get sso client: %w", err)
		}
		bs := []Client{before}
		if err := attachSAML(ctx, tx, bs); err != nil {
			return err
		}
		before = bs[0]
		next := before
		next.RedirectURIs = slices.Clone(before.RedirectURIs)
		if before.SAML != nil {
			sc := *before.SAML
			next.SAML = &sc
		}
		if err := in.clean(&next, false); err != nil {
			return err
		}
		after, err = scanClient(tx.QueryRow(ctx, `
UPDATE sso_clients SET name = $2, redirect_uris = $3, post_logout_uris = $4, backchannel_logout_uri = $5,
       allowed_groups = $6::uuid[], scopes = $7, enabled = $8, home_url = $9, groups_claim = $10, token_auth = $11, client_credentials = $12, updated_at = now()
WHERE id = $1 RETURNING `+clientCols,
			id, next.Name, next.RedirectURIs, next.PostLogoutURIs, next.BackchannelLogoutURI, next.AllowedGroups, next.Scopes, next.Enabled, next.HomeURL, next.GroupsClaim, next.TokenAuth, next.ClientCredentials))
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return FieldErrors{"name": "taken"}
		}
		if err != nil {
			return fmt.Errorf("update sso client: %w", err)
		}
		if next.SAML != nil {
			if err := saveSAML(ctx, tx, id, next.SAML); err != nil {
				return err
			}
			after.SAML = next.SAML
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "sso.client.update", TargetType: "sso_client", TargetID: id, TargetName: after.Name, Before: before, After: after,
		})
	})
	if err != nil {
		return Client{}, err //nolint:wrapcheck // wrapped above.
	}
	if inHydra(after.Kind) {
		s.syncClient(ctx, after)
		if before.Enabled && !after.Enabled {
			s.revokeClient(ctx, id)
		}
	}
	return s.Client(ctx, id)
}

// RotateSecret gives a client a new secret, returned once.
func (s *Service) RotateSecret(ctx context.Context, id string) (string, error) {
	c, err := s.Client(ctx, id)
	if err != nil {
		return "", err
	}
	if !hasSecret(c.Kind) {
		return "", FieldErrors{"kind": "no_secret"}
	}
	h, err := s.hydra()
	if err != nil {
		return "", err
	}
	secret := randomToken(32)
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE sso_clients SET secret_hint = $2, secret_lost = false, updated_at = now() WHERE id = $1`, id, hint(secret)); err != nil {
			return fmt.Errorf("rotate sso secret: %w", err)
		}
		if err := audit.Record(ctx, tx, audit.Entry{
			Action: "sso.client.secret", TargetType: "sso_client", TargetID: id, TargetName: c.Name,
		}); err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
		hc := c.desired()
		hc.ClientSecret = secret
		if err := h.SetClient(ctx, hc); errors.Is(err, errHydraNotFound) {
			return h.CreateClient(ctx, hc)
		} else if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return "", err //nolint:wrapcheck // wrapped above.
	}
	// The former secret no longer works; tokens it obtained are revoked.
	s.revokeClient(ctx, id)
	return secret, nil
}

// DeleteClient removes a client from LibreDS and Hydra; its tokens stop
// working.
func (s *Service) DeleteClient(ctx context.Context, id string) error {
	kind := ""
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		c, err := scanClient(tx.QueryRow(ctx, `SELECT `+clientCols+` FROM sso_clients WHERE id = $1 FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("delete sso client: %w", err)
		}
		cs := []Client{c}
		if err := attachSAML(ctx, tx, cs); err != nil {
			return err
		}
		c = cs[0]
		kind = c.Kind
		if _, err := tx.Exec(ctx, `DELETE FROM sso_clients WHERE id = $1`, id); err != nil {
			return fmt.Errorf("delete sso client: %w", err)
		}
		if err := forgetCAApp(ctx, tx, id); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "sso.client.delete", TargetType: "sso_client", TargetID: id, TargetName: c.Name, Before: c,
		})
	})
	if err != nil {
		return err //nolint:wrapcheck // wrapped above.
	}
	if h, err := s.hydra(); err == nil && inHydra(kind) {
		s.revokeClient(ctx, id)
		if err := h.DeleteClient(ctx, id); err != nil {
			s.log.Warn("sso: delete client in Hydra (retried by the reconciliation)", "client", id, "err", err)
		}
	}
	return nil
}

// revokeClient invalidates the tokens of a client.
func (s *Service) revokeClient(ctx context.Context, id string) {
	h, err := s.hydra()
	if err != nil {
		return
	}
	if err := h.DeleteClientTokens(ctx, id); err != nil {
		s.log.Warn("sso: revoke client tokens", "client", id, "err", err)
	}
}

// syncClient applies one client to Hydra and records the outcome.
func (s *Service) syncClient(ctx context.Context, c Client) {
	h, err := s.hydra()
	if err != nil {
		s.setSyncError(ctx, c.ID, "Hydra indisponible : la modification sera appliquée à son redémarrage.") //nolint:misspell // French.
		return
	}
	err = h.SetClient(ctx, c.desired())
	if errors.Is(err, errHydraNotFound) {
		s.Reconcile(ctx)
		return
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	s.setSyncError(ctx, c.ID, msg)
}

func (s *Service) setSyncError(ctx context.Context, id, msg string) {
	if _, err := s.pool.Exec(ctx, `UPDATE sso_clients SET sync_error = $2 WHERE id = $1 AND sync_error <> $2`, id, msg); err != nil {
		s.log.Warn("sso: record sync state", "client", id, "err", err)
	}
}

// Reconcile makes Hydra's clients match LibreDS's: missing clients are
// created again (with a new secret an administrator must replace),
// changed ones are reset, and clients LibreDS does not know are removed.
func (s *Service) Reconcile(ctx context.Context) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	h, err := s.hydra()
	if err != nil {
		return
	}
	want, err := s.Clients(ctx)
	if err != nil {
		s.log.Warn("sso: reconcile", "err", err)
		return
	}
	have, err := h.Clients(ctx)
	if err != nil {
		s.log.Warn("sso: reconcile: list Hydra clients", "err", err)
		return
	}
	current := map[string]HydraClient{}
	for _, c := range have {
		current[c.ClientID] = c
	}
	for _, c := range want {
		if !inHydra(c.Kind) {
			continue
		}
		d := c.desired()
		got, ok := current[c.ID]
		delete(current, c.ID)
		var err error
		switch {
		case !ok:
			if hasSecret(c.Kind) {
				// Hydra keeps only a hash of the secret: it cannot be
				// restored.
				d.ClientSecret = randomToken(32)
			}
			err = h.CreateClient(ctx, d)
			if err == nil && hasSecret(c.Kind) {
				if _, err := s.pool.Exec(ctx, `UPDATE sso_clients SET secret_lost = true WHERE id = $1`, c.ID); err != nil {
					s.log.Warn("sso: reconcile", "err", err)
				}
			}
			if err == nil {
				s.log.Warn("sso: client missing in Hydra, created again: generate a new secret", "client", c.ID)
			}
		case !sameClient(got, d):
			err = h.SetClient(ctx, d)
			if err == nil {
				s.log.Info("sso: client reset in Hydra", "client", c.ID)
			}
		}
		msg := ""
		if err != nil {
			msg = err.Error()
			s.log.Warn("sso: reconcile client", "client", c.ID, "err", err)
		}
		if msg != c.SyncError {
			s.setSyncError(ctx, c.ID, msg)
		}
	}
	for id := range current {
		if err := h.DeleteClient(ctx, id); err != nil {
			s.log.Warn("sso: reconcile: remove unknown client", "client", id, "err", err)
			continue
		}
		s.log.Warn("sso: client unknown to LibreDS removed from Hydra", "client", id)
	}
}

// TouchClient records that a client was used.
func (s *Service) TouchClient(ctx context.Context, id string) {
	if _, err := s.pool.Exec(ctx, `
UPDATE sso_clients SET last_used_at = now() WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, id); err != nil {
		s.log.Warn("sso: record client use", "client", id, "err", err)
	}
}

// LaunchURL is where "Mes applications" sends the user.
func (c Client) LaunchURL() string {
	if c.HomeURL != "" {
		return c.HomeURL
	}
	if c.Kind == KindSAML {
		// IdP-initiated sign-in, on the single sign-on's own name.
		return SAMLLaunchPath + c.ID
	}
	if o := origins(c.RedirectURIs); len(o) > 0 {
		return o[0] + "/"
	}
	return ""
}

// ServiceAccount is a service account calling the LibreDS API with an
// access token.
type ServiceAccount struct {
	ID     string
	Name   string
	Scopes []string
}

// AuthenticateToken checks an access token of a service account: active,
// issued to a service account LibreDS knows, with the scopes it still has.
func (s *Service) AuthenticateToken(ctx context.Context, token string) (ServiceAccount, error) {
	h, err := s.hydra()
	if err != nil {
		return ServiceAccount{}, err
	}
	in, err := h.Introspect(ctx, token)
	if err != nil {
		return ServiceAccount{}, err
	}
	if !in.Active || in.TokenUse != "access_token" || in.ClientID == "" || in.Subject != in.ClientID {
		return ServiceAccount{}, ErrSessionInvalid
	}
	c, err := s.Client(ctx, in.ClientID)
	if errors.Is(err, ErrNotFound) || (err == nil && (c.Kind != KindService || !c.Enabled)) {
		return ServiceAccount{}, ErrSessionInvalid
	}
	if err != nil {
		return ServiceAccount{}, err
	}
	var scopes []string
	for _, sc := range strings.Fields(in.Scope) {
		if slices.Contains(c.Scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	s.TouchClient(ctx, c.ID)
	return ServiceAccount{ID: c.ID, Name: c.Name, Scopes: scopes}, nil
}
