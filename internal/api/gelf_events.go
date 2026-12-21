package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/dpnac/libreds/internal/apppass"
	"github.com/dpnac/libreds/internal/gelf"
)

// Sign-in services of the "attempts" stream.
const (
	attemptConsole   = "console"
	attemptSSO       = "sso"
	attemptAuthCheck = "auth_check"
)

// Kinds of token of the "tokens" stream.
const (
	tokenAuthClient       = "auth_client"
	tokenDevice           = "device"
	tokenController       = "controller"
	tokenServiceAccount   = "service_account"
	tokenEnrollment       = "enrollment"
	tokenControllerEnroll = "controller_enrollment" //nolint:gosec // a token kind, not a credential.
)

// signInAttempt exports a sign-in attempt with the name typed, whatever
// the outcome, unknown accounts included. err is the answer of the
// handler (nil: accepted).
func (s *Server) signInAttempt(r *http.Request, service, step, username string, err error) {
	if !s.gelf.Wants(r.Context(), gelf.StreamAttempts) {
		return
	}
	ip := clientIP(r.Context())
	outcome, reason := "success", ""
	if err != nil {
		outcome, reason = "failure", "error"
		var e *Error
		if errors.As(err, &e) {
			reason = e.Code
		}
	}
	s.emitAttempt(r.Context(), ip, map[string]any{
		"username": strings.TrimSpace(username), "service": service, "step": step, "outcome": outcome,
		"reason": reason, "source_ip": ip, "user_agent": r.UserAgent(),
	})
}

func (s *Server) emitAttempt(ctx context.Context, ip string, f map[string]any) {
	level := gelf.LevelInfo
	if f["outcome"] == "failure" {
		level = gelf.LevelWarning
	}
	short := fmt.Sprintf("sign-in attempt %s (%s %s): %s", f["outcome"], f["service"], f["step"], f["username"])
	if ip != "" {
		short += " from " + ip
	}
	s.gelf.Emit(ctx, gelf.StreamAttempts, rateKey(ip), gelf.Message{Short: short, Level: level, Fields: f})
}

// checkAttempt exports a credential check of an authentication client
// (mail server): the address is the one of the person, as the client
// reports it.
func (s *Server) checkAttempt(ctx context.Context, c apppass.Client, req apppass.CheckRequest, res apppass.CheckResult) {
	if !s.gelf.Wants(ctx, gelf.StreamAttempts) {
		return
	}
	ip := strings.TrimSpace(req.RemoteIP)
	f := map[string]any{
		"username": strings.TrimSpace(req.Username), "service": attemptAuthCheck, "step": "password",
		"outcome": "success", "source_ip": ip, "client": c.Name, "usage": req.Usage, "method": res.Method,
		"client_ip": clientIP(ctx),
	}
	if !res.OK {
		f["outcome"], f["reason"] = "failure", res.Reason
	}
	if res.AppPassword != nil {
		f["app_password"] = res.AppPassword.Name
	}
	s.emitAttempt(ctx, ip, f)
}

// badToken exports a request refused for an invalid, expired or revoked
// token. Only the public part of the token is kept (its prefix and
// identifier), never the secret.
func (s *Server) badToken(r *http.Request, kind, token string) {
	if !s.gelf.Wants(r.Context(), gelf.StreamTokens) {
		return
	}
	ip := clientIP(r.Context())
	f := map[string]any{
		"token_kind": kind, "token_id": tokenID(token), "path": r.URL.Path, "http_method": r.Method,
		"source_ip": ip, "user_agent": r.UserAgent(),
	}
	short := fmt.Sprintf("invalid %s token on %s %s", kind, r.Method, r.URL.Path)
	if ip != "" {
		short += " from " + ip
	}
	s.gelf.Emit(r.Context(), gelf.StreamTokens, rateKey(ip), gelf.Message{Short: short, Level: gelf.LevelWarning, Fields: f})
}

var (
	// lds_<kind>_<id 8>_<secret 24> (authentication clients, application
	// passwords, devices, enrollment): the identifier is public.
	tokenWithID = regexp.MustCompile(`^(lds_(?:svc|app|dev|enr)_[A-Za-z0-9]{8})_[A-Za-z0-9]{24}$`)
	// Other LibreDS or Hydra tokens: the prefix only.
	tokenPrefix = regexp.MustCompile(`^((?:lds|ory)_[a-z]{2,3}_)`)
)

// tokenID returns what can be logged of a token.
func tokenID(token string) string {
	token = strings.TrimSpace(token)
	if m := tokenWithID.FindStringSubmatch(token); m != nil {
		return m[1]
	}
	if m := tokenPrefix.FindStringSubmatch(token); m != nil {
		return m[1]
	}
	return ""
}

// tokenOAuthClient: a client refused by the token endpoint (wrong client
// ID or secret).
const tokenOAuthClient = "oauth_client" //nolint:gosec // a token kind, not a credential.

// maxTokenForm is the largest token request read to find the client ID.
const maxTokenForm = 64 << 10

// watchTokenEndpoint reports the clients refused by the OAuth 2.0 token
// endpoint of Hydra (401 invalid_client), with the client ID they gave,
// which is public; the secret is never read.
func (s *Server) watchTokenEndpoint(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/oauth2/token" || !s.gelf.Wants(r.Context(), gelf.StreamTokens) {
			next.ServeHTTP(w, r)
			return
		}
		client, _, ok := r.BasicAuth()
		if !ok && r.Body != nil {
			b, err := io.ReadAll(io.LimitReader(r.Body, maxTokenForm+1))
			if err != nil {
				writeError(w, r, s.log, errorf(http.StatusBadRequest, "invalid_request", "unreadable request"))
				return
			}
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(b), r.Body))
			if len(b) <= maxTokenForm {
				if v, err := url.ParseQuery(string(b)); err == nil {
					client = v.Get("client_id")
				}
			}
		}
		if u, err := url.QueryUnescape(client); err == nil {
			client = u
		}
		sw := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if sw.status == http.StatusUnauthorized {
			s.badOAuthClient(r, client)
		}
	})
}

func (s *Server) badOAuthClient(r *http.Request, client string) {
	ip := clientIP(r.Context())
	if len(client) > 128 {
		client = client[:128]
	}
	f := map[string]any{
		"token_kind": tokenOAuthClient, "client_id": client, "path": r.URL.Path, "http_method": r.Method,
		"source_ip": ip, "user_agent": r.UserAgent(),
	}
	short := fmt.Sprintf("invalid_client %q on %s", client, r.URL.Path)
	if ip != "" {
		short += " from " + ip
	}
	s.gelf.Emit(r.Context(), gelf.StreamTokens, rateKey(ip), gelf.Message{Short: short, Level: gelf.LevelWarning, Fields: f})
}
