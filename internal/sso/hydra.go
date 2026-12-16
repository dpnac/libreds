// Package sso drives Ory Hydra, the OpenID Connect / OAuth 2.0 server of
// LibreDS: it runs Hydra next to the console, keeps its clients in step
// with the applications declared in LibreDS, and answers its login,
// consent and logout requests for the directory users.
package sso

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrHydraUnavailable: Hydra is not running (not installed, SSO off, or
// still starting).
var ErrHydraUnavailable = errors.New("sso: Hydra is not available")

// errHydraNotFound: Hydra answered 404 (unknown client, expired challenge).
var errHydraNotFound = errors.New("sso: not found in Hydra")

// Admin is a client of Hydra's administrative API, reached over a unix
// socket only the libreds user can open.
type Admin struct {
	http *http.Client
	base string
}

// NewAdmin returns a client for the admin API listening on socket.
func NewAdmin(socket string) *Admin {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns:    8,
		IdleConnTimeout: time.Minute,
	}
	return &Admin{http: &http.Client{Transport: tr, Timeout: 15 * time.Second}, base: "http://hydra"}
}

// newAdminURL returns a client for an admin API at a base URL (tests).
func newAdminURL(base string) *Admin {
	return &Admin{http: &http.Client{Timeout: 15 * time.Second}, base: strings.TrimSuffix(base, "/")}
}

// hydraError is an error body of the Hydra API.
type hydraError struct {
	Status      int    `json:"-"`
	Name        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *hydraError) Error() string {
	return fmt.Sprintf("hydra: %d %s: %s", e.Status, e.Name, e.Description)
}

func (a *Admin) do(ctx context.Context, method, path string, query url.Values, in, out any) error {
	u := a.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encode hydra request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return fmt.Errorf("hydra request: %w", err)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHydraUnavailable, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("hydra %s %s: %w", method, path, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s %s", errHydraNotFound, method, path)
	}
	if resp.StatusCode >= 300 {
		he := &hydraError{Status: resp.StatusCode}
		if json.Unmarshal(data, he) != nil || he.Name == "" {
			he.Name = http.StatusText(resp.StatusCode)
			he.Description = strings.TrimSpace(string(data))
		}
		return he
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode hydra %s %s: %w", method, path, err)
		}
	}
	return nil
}

// Ready reports whether Hydra answers and its database is reachable.
func (a *Admin) Ready(ctx context.Context) error {
	return a.do(ctx, http.MethodGet, "/health/ready", nil, nil, nil)
}

// HydraClient is an OAuth 2.0 client as Hydra stores it (the fields
// LibreDS sets).
type HydraClient struct {
	ClientID                         string         `json:"client_id"`
	ClientName                       string         `json:"client_name"`
	ClientSecret                     string         `json:"client_secret,omitempty"`
	RedirectURIs                     []string       `json:"redirect_uris"`
	PostLogoutRedirectURIs           []string       `json:"post_logout_redirect_uris"`
	BackChannelLogoutURI             string         `json:"backchannel_logout_uri"`
	BackChannelLogoutSessionRequired bool           `json:"backchannel_logout_session_required"`
	GrantTypes                       []string       `json:"grant_types"`
	ResponseTypes                    []string       `json:"response_types"`
	Scope                            string         `json:"scope"`
	Audience                         []string       `json:"audience"`
	TokenEndpointAuthMethod          string         `json:"token_endpoint_auth_method"`
	AllowedCORSOrigins               []string       `json:"allowed_cors_origins"`
	SkipConsent                      bool           `json:"skip_consent"`
	Metadata                         map[string]any `json:"metadata,omitempty"`
}

// Clients lists every client Hydra knows.
func (a *Admin) Clients(ctx context.Context) ([]HydraClient, error) {
	var all []HydraClient
	token := ""
	for range 100 {
		q := url.Values{"page_size": {"500"}}
		if token != "" {
			q.Set("page_token", token)
		}
		var page []HydraClient
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+"/admin/clients?"+q.Encode(), nil)
		if err != nil {
			return nil, fmt.Errorf("hydra request: %w", err)
		}
		resp, err := a.http.Do(req)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrHydraUnavailable, err)
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&page)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("hydra list clients: status %d", resp.StatusCode)
		}
		if err != nil {
			return nil, fmt.Errorf("decode hydra clients: %w", err)
		}
		all = append(all, page...)
		token = nextPageToken(resp.Header.Get("Link"))
		if token == "" {
			return all, nil
		}
	}
	return all, errors.New("hydra list clients: too many pages")
}

// nextPageToken reads the page_token of the rel="next" link, if any.
func nextPageToken(link string) string {
	for _, part := range strings.Split(link, ",") {
		if !strings.Contains(part, `rel="next"`) {
			continue
		}
		start, end := strings.Index(part, "<"), strings.Index(part, ">")
		if start < 0 || end < start {
			return ""
		}
		u, err := url.Parse(part[start+1 : end])
		if err != nil {
			return ""
		}
		return u.Query().Get("page_token")
	}
	return ""
}

// CreateClient creates a client (with its secret, when it has one).
func (a *Admin) CreateClient(ctx context.Context, c HydraClient) error {
	return a.do(ctx, http.MethodPost, "/admin/clients", nil, c, nil)
}

// SetClient replaces a client. An empty secret keeps the current one.
func (a *Admin) SetClient(ctx context.Context, c HydraClient) error {
	return a.do(ctx, http.MethodPut, "/admin/clients/"+url.PathEscape(c.ClientID), nil, c, nil)
}

// DeleteClient removes a client; an unknown one is not an error.
func (a *Admin) DeleteClient(ctx context.Context, id string) error {
	err := a.do(ctx, http.MethodDelete, "/admin/clients/"+url.PathEscape(id), nil, nil, nil)
	if errors.Is(err, errHydraNotFound) {
		return nil
	}
	return err
}

// LoginRequest is the part of a Hydra login request LibreDS reads.
type LoginRequest struct {
	Challenge      string      `json:"challenge"`
	Skip           bool        `json:"skip"`
	Subject        string      `json:"subject"`
	SessionID      string      `json:"session_id"`
	Client         HydraClient `json:"client"`
	RequestedScope []string    `json:"requested_scope"`
	RequestURL     string      `json:"request_url"`
}

// ConsentRequest is the part of a Hydra consent request LibreDS reads.
type ConsentRequest struct {
	Challenge                    string      `json:"challenge"`
	Subject                      string      `json:"subject"`
	LoginSessionID               string      `json:"login_session_id"`
	Client                       HydraClient `json:"client"`
	RequestedScope               []string    `json:"requested_scope"`
	RequestedAccessTokenAudience []string    `json:"requested_access_token_audience"`
}

// LogoutRequest is the part of a Hydra logout request LibreDS reads.
type LogoutRequest struct {
	Subject     string       `json:"subject"`
	SessionID   string       `json:"sid"`
	RPInitiated bool         `json:"rp_initiated"`
	Client      *HydraClient `json:"client"`
}

type redirect struct {
	RedirectTo string `json:"redirect_to"`
}

func challengeQuery(kind, challenge string) url.Values {
	return url.Values{kind + "_challenge": {challenge}}
}

// LoginRequest fetches a login request.
func (a *Admin) LoginRequest(ctx context.Context, challenge string) (LoginRequest, error) {
	var lr LoginRequest
	err := a.do(ctx, http.MethodGet, "/admin/oauth2/auth/requests/login", challengeQuery("login", challenge), nil, &lr)
	return lr, err
}

// LoginAccept is the body of a login acceptance.
type LoginAccept struct {
	Subject     string   `json:"subject"`
	Remember    bool     `json:"remember"`
	RememberFor int64    `json:"remember_for"`
	ACR         string   `json:"acr,omitempty"`
	AMR         []string `json:"amr,omitempty"`
}

// AcceptLogin accepts a login request and returns where to send the browser.
func (a *Admin) AcceptLogin(ctx context.Context, challenge string, acc LoginAccept) (string, error) {
	var r redirect
	err := a.do(ctx, http.MethodPut, "/admin/oauth2/auth/requests/login/accept", challengeQuery("login", challenge), acc, &r)
	return r.RedirectTo, err
}

// Rejection is the body of a refused request.
type Rejection struct {
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

// RejectLogin refuses a login request.
func (a *Admin) RejectLogin(ctx context.Context, challenge string, rej Rejection) (string, error) {
	var r redirect
	err := a.do(ctx, http.MethodPut, "/admin/oauth2/auth/requests/login/reject", challengeQuery("login", challenge), rej, &r)
	return r.RedirectTo, err
}

// ConsentRequest fetches a consent request.
func (a *Admin) ConsentRequest(ctx context.Context, challenge string) (ConsentRequest, error) {
	var cr ConsentRequest
	err := a.do(ctx, http.MethodGet, "/admin/oauth2/auth/requests/consent", challengeQuery("consent", challenge), nil, &cr)
	return cr, err
}

// ConsentAccept is the body of a consent acceptance.
type ConsentAccept struct {
	GrantScope    []string       `json:"grant_scope"`
	GrantAudience []string       `json:"grant_access_token_audience"`
	Remember      bool           `json:"remember"`
	Session       ConsentSession `json:"session"`
}

// ConsentSession holds the claims put in the tokens.
type ConsentSession struct {
	IDToken     map[string]any `json:"id_token,omitempty"`
	AccessToken map[string]any `json:"access_token,omitempty"`
}

// AcceptConsent accepts a consent request.
func (a *Admin) AcceptConsent(ctx context.Context, challenge string, acc ConsentAccept) (string, error) {
	var r redirect
	err := a.do(ctx, http.MethodPut, "/admin/oauth2/auth/requests/consent/accept", challengeQuery("consent", challenge), acc, &r)
	return r.RedirectTo, err
}

// RejectConsent refuses a consent request.
func (a *Admin) RejectConsent(ctx context.Context, challenge string, rej Rejection) (string, error) {
	var r redirect
	err := a.do(ctx, http.MethodPut, "/admin/oauth2/auth/requests/consent/reject", challengeQuery("consent", challenge), rej, &r)
	return r.RedirectTo, err
}

// LogoutRequest fetches a logout request.
func (a *Admin) LogoutRequest(ctx context.Context, challenge string) (LogoutRequest, error) {
	var lr LogoutRequest
	err := a.do(ctx, http.MethodGet, "/admin/oauth2/auth/requests/logout", challengeQuery("logout", challenge), nil, &lr)
	return lr, err
}

// AcceptLogout accepts a logout request.
func (a *Admin) AcceptLogout(ctx context.Context, challenge string) (string, error) {
	var r redirect
	err := a.do(ctx, http.MethodPut, "/admin/oauth2/auth/requests/logout/accept", challengeQuery("logout", challenge), nil, &r)
	return r.RedirectTo, err
}

// RevokeLoginSessions ends Hydra's sign-in sessions of a subject, or the
// one with this session id, and notifies the applications (back-channel
// logout).
func (a *Admin) RevokeLoginSessions(ctx context.Context, subject, sid string) error {
	q := url.Values{}
	switch {
	case sid != "":
		q.Set("sid", sid)
	case subject != "":
		q.Set("subject", subject)
	default:
		return nil
	}
	err := a.do(ctx, http.MethodDelete, "/admin/oauth2/auth/sessions/login", q, nil, nil)
	if errors.Is(err, errHydraNotFound) {
		return nil
	}
	return err
}

// RevokeConsents revokes the grants of a subject (all applications when
// client is empty), which invalidates their access and refresh tokens.
func (a *Admin) RevokeConsents(ctx context.Context, subject, client string) error {
	q := url.Values{"subject": {subject}}
	if client == "" {
		q.Set("all", "true")
	} else {
		q.Set("client", client)
	}
	err := a.do(ctx, http.MethodDelete, "/admin/oauth2/auth/sessions/consent", q, nil, nil)
	if errors.Is(err, errHydraNotFound) {
		return nil
	}
	return err
}

// DeleteClientTokens invalidates every access and refresh token of a
// client (a service account that is revoked).
func (a *Admin) DeleteClientTokens(ctx context.Context, client string) error {
	err := a.do(ctx, http.MethodDelete, "/admin/oauth2/tokens", url.Values{"client_id": {client}}, nil, nil)
	if errors.Is(err, errHydraNotFound) {
		return nil
	}
	return err
}

// Introspection is the result of a token introspection.
type Introspection struct {
	Active    bool   `json:"active"`
	ClientID  string `json:"client_id"`
	Subject   string `json:"sub"`
	Scope     string `json:"scope"`
	TokenUse  string `json:"token_use"`
	ExpiresAt int64  `json:"exp"`
}

// Introspect checks an access token.
func (a *Admin) Introspect(ctx context.Context, token string) (Introspection, error) {
	form := url.Values{"token": {token}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/admin/oauth2/introspect", strings.NewReader(form.Encode()))
	if err != nil {
		return Introspection{}, fmt.Errorf("hydra request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := a.http.Do(req)
	if err != nil {
		return Introspection{}, fmt.Errorf("%w: %w", ErrHydraUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Introspection{}, fmt.Errorf("hydra introspect: status %d", resp.StatusCode)
	}
	var in Introspection
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&in); err != nil {
		return Introspection{}, fmt.Errorf("decode introspection: %w", err)
	}
	return in, nil
}
