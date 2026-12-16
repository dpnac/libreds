package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/dpnac/libreds/internal/apppass"
	"github.com/dpnac/libreds/internal/audit"
)

func appPassError(err error) error {
	var fe apppass.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	switch {
	case errors.Is(err, apppass.ErrNotFound):
		return errNotFound
	case errors.Is(err, apppass.ErrExists):
		return errorf(http.StatusConflict, "name_taken", "this name is already used")
	case errors.Is(err, apppass.ErrTooMany):
		return errorf(http.StatusConflict, "too_many", "this user has too many application passwords")
	}
	return dirError(err)
}

// ------------------------------------------------------ application passwords

func (s *Server) listAllAppPasswords(w http.ResponseWriter, r *http.Request) error {
	ps, err := s.apppass.List(r.Context(), "")
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"app_passwords": ps})
	return nil
}

func (s *Server) listAppPasswords(w http.ResponseWriter, r *http.Request) error {
	u, err := s.dir.User(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	ps, err := s.apppass.List(r.Context(), u.GUID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"app_passwords": ps})
	return nil
}

func (s *Server) createAppPassword(w http.ResponseWriter, r *http.Request) error {
	var in apppass.NewPassword
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	u, err := s.dir.User(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	if u.Builtin {
		return errorf(http.StatusConflict, "protected", "built-in directory object")
	}
	p, secret, err := s.apppass.Create(r.Context(), u, in)
	if err != nil {
		return appPassError(err)
	}
	// The secret is returned once and never stored nor logged.
	writeJSON(w, http.StatusCreated, map[string]any{"app_password": p, "password": secret})
	return nil
}

func (s *Server) revokeAppPassword(w http.ResponseWriter, r *http.Request) error {
	u, err := s.dir.User(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	if err := s.apppass.Revoke(r.Context(), u.GUID, r.PathValue("pid")); err != nil {
		return appPassError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ------------------------------------------------------------ auth clients

func (s *Server) listAuthClients(w http.ResponseWriter, r *http.Request) error {
	cs, err := s.apppass.Clients(r.Context())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"auth_clients": cs})
	return nil
}

func (s *Server) createAuthClient(w http.ResponseWriter, r *http.Request) error {
	var in apppass.NewClient
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	c, token, err := s.apppass.CreateClient(r.Context(), in)
	if err != nil {
		return appPassError(err)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"auth_client": c, "token": token})
	return nil
}

func (s *Server) updateAuthClient(w http.ResponseWriter, r *http.Request) error {
	var in apppass.ClientUpdate
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	c, err := s.apppass.UpdateClient(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return appPassError(err)
	}
	writeJSON(w, http.StatusOK, c)
	return nil
}

func (s *Server) rotateAuthClient(w http.ResponseWriter, r *http.Request) error {
	token, err := s.apppass.RotateClient(r.Context(), r.PathValue("id"))
	if err != nil {
		return appPassError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": token})
	return nil
}

func (s *Server) deleteAuthClient(w http.ResponseWriter, r *http.Request) error {
	if err := s.apppass.DeleteClient(r.Context(), r.PathValue("id")); err != nil {
		return appPassError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ------------------------------------------------------------ credential check

type authClientKey struct{}

func authClientFrom(ctx context.Context) apppass.Client {
	c, _ := ctx.Value(authClientKey{}).(apppass.Client)
	return c
}

// authenticateAuthClient checks the bearer token of a server that asks
// LibreDS to check credentials. Failed attempts are rate limited per
// address, like the other credential endpoints.
func (s *Server) authenticateAuthClient(r *http.Request) (context.Context, error) {
	ip := clientIP(r.Context())
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return nil, errUnauthorized
	}
	c, err := s.apppass.AuthenticateClient(r.Context(), token, ip)
	if errors.Is(err, apppass.ErrInvalidToken) {
		if !s.authRate.allow(ip) {
			return nil, errRateLimited
		}
		return nil, errUnauthorized
	}
	if err != nil {
		return nil, err
	}
	ctx := context.WithValue(r.Context(), authClientKey{}, c)
	a := audit.ActorFrom(ctx)
	a.Name = "auth client " + c.Name
	return audit.WithActor(ctx, a), nil
}

// checkCredentials answers a mail server (through libreds dovecot-auth):
// is this username and password valid for this usage? The answer is
// always 200 with ok and a reason; the reason is for the server's log,
// never for the person signing in.
func (s *Server) checkCredentials(w http.ResponseWriter, r *http.Request) error {
	var req apppass.CheckRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	c := authClientFrom(r.Context())
	user := strings.ToLower(strings.TrimSpace(req.Username))
	// Wrong credentials are limited per account (guessing one password)
	// and per client (spraying many accounts); successes are not counted.
	userKey, clientKey := "check:"+c.ID+":"+user, "check:"+c.ID
	if s.checkUserFail.blocked(userKey) || s.checkClientFail.blocked(clientKey) {
		s.logCheck(c, req, apppass.CheckResult{Reason: "rate_limited"})
		writeJSON(w, http.StatusOK, apppass.CheckResult{Reason: "rate_limited"})
		return nil
	}
	res, err := s.apppass.Check(r.Context(), s.dir, c, req)
	if err != nil {
		return dirError(err)
	}
	// Only wrong credentials count: a policy refusal (usage, network,
	// expiry) comes with a valid secret and is not a guess.
	if !res.OK && res.Reason == apppass.ReasonInvalidCredentials {
		s.checkUserFail.allow(userKey)
		s.checkClientFail.allow(clientKey)
	}
	s.logCheck(c, req, res)
	writeJSON(w, http.StatusOK, res)
	return nil
}

func (s *Server) logCheck(c apppass.Client, req apppass.CheckRequest, res apppass.CheckResult) {
	attrs := []any{"client", c.Name, "username", req.Username, "usage", req.Usage, "remote_ip", req.RemoteIP, "ok", res.OK}
	if res.OK {
		attrs = append(attrs, "method", res.Method)
		if res.AppPassword != nil {
			attrs = append(attrs, "app_password", res.AppPassword.Name)
		}
	} else {
		attrs = append(attrs, "reason", res.Reason)
	}
	s.log.Info("credential check", attrs...)
}
