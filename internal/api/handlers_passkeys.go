package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/dpnac/libreds/internal/sso"
)

// passkeyError maps the errors of passkeys and temporary access passes.
func passkeyError(err error) error {
	switch {
	case errors.Is(err, sso.ErrPasskeysOff):
		return errorf(http.StatusConflict, "passkeys_disabled", "passkeys are turned off")
	case errors.Is(err, sso.ErrPasskeyFailed):
		return errorf(http.StatusUnprocessableEntity, "passkey_failed", "the passkey was not accepted")
	case errors.Is(err, sso.ErrPasskeyExpired):
		return errorf(http.StatusGone, "passkey_expired", "the passkey request expired: start again")
	case errors.Is(err, sso.ErrPasskeyExists):
		return errorf(http.StatusConflict, "passkey_exists", "this passkey is already registered")
	case errors.Is(err, sso.ErrTooManyKeys):
		return errorf(http.StatusConflict, "too_many_passkeys", "too many passkeys for this account")
	case errors.Is(err, sso.ErrNoPasskey):
		return errorf(http.StatusConflict, "no_passkey", "this account has no passkey")
	case errors.Is(err, sso.ErrBusy):
		return errRateLimited
	case errors.Is(err, sso.ErrTAPRefused):
		return errorf(http.StatusConflict, "tap_refused", "this account cannot get a temporary access pass")
	case errors.Is(err, sso.ErrTAPNotStarted):
		return errorf(http.StatusForbidden, "tap_not_started", "the temporary access pass is not valid yet")
	}
	return ssoError(err)
}

type passkeyOptions struct {
	Ceremony string `json:"ceremony"`
	Options  any    `json:"options"`
}

type passkeyAnswer struct {
	Ceremony   string          `json:"ceremony"`
	Credential json.RawMessage `json:"credential"`
	Name       string          `json:"name"`
}

func decodeAnswer(r *http.Request) (passkeyAnswer, error) {
	var in passkeyAnswer
	if err := decodeJSON(r, &in); err != nil {
		return in, err
	}
	fe := fieldErrors{}
	if in.Ceremony == "" {
		fe["ceremony"] = "required"
	}
	if len(in.Credential) == 0 || string(in.Credential) == "null" {
		fe["credential"] = "required"
	}
	return in, fe.err()
}

// ------------------------------------------------------------ sign-in

func (s *Server) userPasskeyOptions(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	id, options, err := s.sso.PasskeyLoginBegin(r.Context())
	if err != nil {
		return passkeyError(err)
	}
	writeJSON(w, http.StatusOK, passkeyOptions{Ceremony: id, Options: options})
	return nil
}

func (s *Server) userSignInPasskey(w http.ResponseWriter, r *http.Request) (err error) {
	if err := s.requireSSO(); err != nil {
		return err
	}
	in, err := decodeAnswer(r)
	if err != nil {
		return err
	}
	defer func() { s.signInAttempt(r, attemptSSO, "passkey", "", err) }()
	ip := clientIP(r.Context())
	addrKey := "sso-pk:" + rateKey(ip)
	if s.checkAddrFail.blocked(addrKey) {
		w.Header().Set("Retry-After", "60")
		return errRateLimited
	}
	token, sess, err := s.sso.SignInPasskey(r.Context(), in.Ceremony, in.Credential, ip, r.UserAgent())
	if errors.Is(err, sso.ErrPasskeyFailed) {
		s.checkAddrFail.allow(addrKey)
	}
	if err != nil {
		return passkeyError(err)
	}
	s.replaceUserSession(r)
	s.setUserCookie(w, token)
	writeJSON(w, http.StatusOK, userStageResponse{Stage: sess.Stage, ExpiresAt: sess.ExpiresAt})
	return nil
}

func (s *Server) userSignInTAP(w http.ResponseWriter, r *http.Request) (err error) {
	if err := s.requireSSO(); err != nil {
		return err
	}
	var req struct {
		Username string `json:"username"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if strings.TrimSpace(req.Username) == "" || strings.TrimSpace(req.Code) == "" {
		return fieldErrors{"username": "required", "code": "required"}.err()
	}
	defer func() { s.signInAttempt(r, attemptSSO, "tap", req.Username, err) }()
	ip := clientIP(r.Context())
	userKey := "sso:" + rateKey(ip) + ":" + strings.ToLower(strings.TrimSpace(req.Username))
	addrKey := "sso:" + rateKey(ip)
	if s.checkUserFail.blocked(userKey) || s.checkAddrFail.blocked(addrKey) {
		w.Header().Set("Retry-After", "60")
		return errRateLimited
	}
	token, sess, err := s.sso.SignInTAP(r.Context(), req.Username, req.Code, ip, r.UserAgent())
	if errors.Is(err, sso.ErrInvalidCredentials) {
		s.checkUserFail.allow(userKey)
		s.checkAddrFail.allow(addrKey)
		return errorf(http.StatusUnauthorized, "invalid_tap", "invalid user name or temporary access pass")
	}
	if err != nil {
		return passkeyError(err)
	}
	s.replaceUserSession(r)
	s.setUserCookie(w, token)
	writeJSON(w, http.StatusOK, userStageResponse{Stage: sess.Stage, ExpiresAt: sess.ExpiresAt})
	return nil
}

func (s *Server) userMFAPasskeyOptions(w http.ResponseWriter, r *http.Request) error {
	id, options, err := s.sso.PasskeyMFABegin(r.Context(), *userSessionFrom(r.Context()))
	if err != nil {
		return passkeyError(err)
	}
	writeJSON(w, http.StatusOK, passkeyOptions{Ceremony: id, Options: options})
	return nil
}

func (s *Server) userMFAPasskey(w http.ResponseWriter, r *http.Request) (err error) {
	in, err := decodeAnswer(r)
	if err != nil {
		return err
	}
	sess := userSessionFrom(r.Context())
	defer func() { s.signInAttempt(r, attemptSSO, "mfa_passkey", sess.Login, err) }()
	if err := s.sso.VerifyPasskeyMFA(r.Context(), sess, in.Ceremony, in.Credential); err != nil {
		return passkeyError(err)
	}
	s.sendRotatedCookie(w, sess)
	writeJSON(w, http.StatusOK, userStageResponse{Stage: sess.Stage, ExpiresAt: sess.ExpiresAt})
	return nil
}

// userPasskeyRegisterOptions starts registering a passkey (stages enroll,
// setup and full).
func (s *Server) userPasskeyRegisterOptions(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		CurrentCode string `json:"current_code"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			return err
		}
	}
	id, options, err := s.sso.PasskeyRegisterBegin(r.Context(), *userSessionFrom(r.Context()), req.CurrentCode)
	if errors.Is(err, sso.ErrTooManyCodes) {
		s.clearUserCookie(w)
	}
	if err != nil {
		return passkeyError(err)
	}
	writeJSON(w, http.StatusOK, passkeyOptions{Ceremony: id, Options: options})
	return nil
}

func (s *Server) userPasskeyRegister(w http.ResponseWriter, r *http.Request) error {
	in, err := decodeAnswer(r)
	if err != nil {
		return err
	}
	sess := userSessionFrom(r.Context())
	pk, err := s.sso.PasskeyRegisterFinish(withUserActor(r.Context(), sess), sess, in.Ceremony, in.Credential, in.Name)
	if err != nil {
		return passkeyError(err)
	}
	s.sendRotatedCookie(w, sess)
	writeJSON(w, http.StatusCreated, map[string]any{"passkey": pk, "stage": sess.Stage, "expires_at": sess.ExpiresAt})
	return nil
}

// ------------------------------------------------------------ Mon espace

func (s *Server) accountPasskeys(w http.ResponseWriter, r *http.Request) error {
	list, err := s.sso.Passkeys(r.Context(), userSessionFrom(r.Context()).UserID)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	info, err := s.sso.PasskeyStatus(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": list, "enabled": info.Enabled, "origin": info.Origin})
	return nil
}

func (s *Server) accountRenamePasskey(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	u, sess, err := s.sessionUser(r)
	if err != nil {
		return err
	}
	pk, err := s.sso.RenamePasskey(withUserActor(r.Context(), sess), u, r.PathValue("id"), req.Name)
	if err != nil {
		return passkeyError(err)
	}
	writeJSON(w, http.StatusOK, pk)
	return nil
}

func (s *Server) accountDeletePasskey(w http.ResponseWriter, r *http.Request) error {
	u, sess, err := s.sessionUser(r)
	if err != nil {
		return err
	}
	if err := s.sso.DeletePasskey(withUserActor(r.Context(), sess), u, r.PathValue("id")); err != nil {
		return passkeyError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ------------------------------------------------------------ administrators

func (s *Server) listUserPasskeys(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	u, err := s.dir.User(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	list, err := s.sso.Passkeys(r.Context(), u.GUID)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": list})
	return nil
}

func (s *Server) deleteUserPasskey(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	if err := s.guardPrivileged(r, r.PathValue("id")); err != nil {
		return err
	}
	u, err := s.dir.User(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	if err := s.sso.DeletePasskey(r.Context(), u, r.PathValue("pid")); err != nil {
		return passkeyError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) userTAP(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	u, err := s.dir.User(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	t, err := s.sso.TAP(r.Context(), u.GUID)
	if errors.Is(err, sso.ErrNotFound) {
		writeJSON(w, http.StatusOK, map[string]any{"pass": nil})
		return nil
	}
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"pass": t})
	return nil
}

func (s *Server) createUserTAP(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	var in sso.TAPInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if err := s.guardPrivileged(r, r.PathValue("id")); err != nil {
		return err
	}
	u, err := s.dir.User(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	if u.Builtin || u.SharedMailbox {
		return errorf(http.StatusConflict, "tap_refused", "this account cannot get a temporary access pass")
	}
	t, err := s.sso.CreateTAP(r.Context(), u, in)
	if err != nil {
		return passkeyError(err)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, t)
	return nil
}

func (s *Server) revokeUserTAP(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	if err := s.guardPrivileged(r, r.PathValue("id")); err != nil {
		return err
	}
	u, err := s.dir.User(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	if err := s.sso.RevokeTAP(r.Context(), u); err != nil {
		return passkeyError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
