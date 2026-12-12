package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/rbac"
)

func (s *Server) health(w http.ResponseWriter, r *http.Request) error {
	if err := s.pool.Ping(r.Context()); err != nil {
		s.log.Warn("health: database unreachable", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return nil
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

func (s *Server) setupStatus(w http.ResponseWriter, r *http.Request) error {
	n, err := auth.CountAccounts(r.Context(), s.pool)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]bool{"required": n == 0})
	return nil
}

type setupRequest struct {
	Token       string `json:"token"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Password    string `json:"password"`
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) error {
	var req setupRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	acc, err := s.auth.Setup(r.Context(), s.cfg.DataDir, auth.SetupRequest{
		Token: req.Token, Username: req.Username, DisplayName: req.DisplayName,
		Email: req.Email, Password: req.Password,
	})
	switch {
	case errors.Is(err, auth.ErrSetupDone):
		return errorf(http.StatusConflict, "setup_done", "setup has already been completed")
	case errors.Is(err, auth.ErrSetupTokenInvalid):
		return errorf(http.StatusForbidden, "invalid_setup_token", "the setup token is invalid")
	case err != nil:
		return accountError(err)
	}
	s.log.Info("first administrator created", "username", acc.Username)
	writeJSON(w, http.StatusCreated, acc)
	return nil
}

// accountError maps account validation errors to API errors.
func accountError(err error) error {
	var pe *auth.PolicyError
	switch {
	case errors.As(err, &pe):
		e := errorf(http.StatusUnprocessableEntity, "password_policy", "password does not meet the policy")
		e.Details = map[string]any{"problems": pe.Problems}
		return e
	case errors.Is(err, auth.ErrInvalidUsername):
		return fieldErrors{"username": "invalid"}.err()
	case errors.Is(err, auth.ErrInvalidEmail):
		return fieldErrors{"email": "invalid"}.err()
	case errors.Is(err, auth.ErrUsernameTaken):
		return errorf(http.StatusConflict, "username_taken", "this username is already used")
	case errors.Is(err, auth.ErrNotFound):
		return errNotFound
	}
	var ure *rbac.UnknownRoleError
	if errors.As(err, &ure) {
		return fieldErrors{"roles": "unknown_role"}.err()
	}
	return err
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type stageResponse struct {
	Stage     auth.Stage `json:"stage"`
	ExpiresAt time.Time  `json:"expires_at"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if strings.TrimSpace(req.Username) == "" || req.Password == "" {
		return fieldErrors{"username": "required", "password": "required"}.err()
	}
	token, sess, err := s.auth.Login(r.Context(), req.Username, req.Password)
	if errors.Is(err, auth.ErrInvalidCredentials) {
		return errorf(http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
	}
	if err != nil {
		return err
	}
	setSessionCookie(w, token, s.cfg.SecureCookies())
	writeJSON(w, http.StatusOK, stageResponse{Stage: sess.Stage, ExpiresAt: sess.ExpiresAt})
	return nil
}

type sessionResponse struct {
	Stage                  auth.Stage        `json:"stage"`
	ExpiresAt              time.Time         `json:"expires_at"`
	IdleTimeoutSeconds     int               `json:"idle_timeout_seconds"`
	Account                auth.Account      `json:"account"`
	Permissions            []rbac.Permission `json:"permissions"`
	RecoveryCodesRemaining *int              `json:"recovery_codes_remaining,omitempty"`
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) error {
	p := principalFrom(r.Context())
	resp := sessionResponse{
		Stage: p.session.Stage, ExpiresAt: p.session.ExpiresAt,
		IdleTimeoutSeconds: int(s.auth.Config().IdleTimeout.Seconds()),
		Account:            p.account, Permissions: []rbac.Permission{},
	}
	if p.session.Stage == auth.StageFull {
		resp.Permissions = p.perms.List()
		if p.account.TOTPEnabled {
			n, err := s.auth.RemainingRecoveryCodes(r.Context(), p.account.ID)
			if err != nil {
				return err
			}
			resp.RecoveryCodesRemaining = &n
		}
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	p := principalFrom(r.Context())
	if err := s.auth.Logout(r.Context(), p.session, p.account); err != nil {
		return err
	}
	clearSessionCookie(w, s.cfg.SecureCookies())
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type codeRequest struct {
	Code string `json:"code"`
}

func (s *Server) mfa(w http.ResponseWriter, r *http.Request) error {
	var req codeRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	p := principalFrom(r.Context())
	token, sess, err := s.auth.VerifyMFA(r.Context(), p.session, req.Code)
	if errors.Is(err, auth.ErrInvalidCode) {
		return errorf(http.StatusUnauthorized, "invalid_code", "invalid verification code")
	}
	if err != nil {
		return err
	}
	setSessionCookie(w, token, s.cfg.SecureCookies())
	writeJSON(w, http.StatusOK, stageResponse{Stage: sess.Stage, ExpiresAt: sess.ExpiresAt})
	return nil
}

func (s *Server) beginTOTP(w http.ResponseWriter, r *http.Request) error {
	p := principalFrom(r.Context())
	enr, err := s.auth.BeginTOTP(r.Context(), p.account)
	if errors.Is(err, auth.ErrTOTPEnabled) {
		return errorf(http.StatusConflict, "totp_enabled", "a TOTP authenticator is already enrolled")
	}
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, enr)
	return nil
}

type confirmTOTPResponse struct {
	RecoveryCodes []string   `json:"recovery_codes"`
	Stage         auth.Stage `json:"stage"`
}

func (s *Server) confirmTOTP(w http.ResponseWriter, r *http.Request) error {
	var req codeRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	p := principalFrom(r.Context())
	codes, token, sess, err := s.auth.ConfirmTOTP(r.Context(), p.session, p.account, req.Code)
	switch {
	case errors.Is(err, auth.ErrInvalidCode):
		return errorf(http.StatusUnprocessableEntity, "invalid_code", "invalid verification code")
	case errors.Is(err, auth.ErrTOTPEnabled):
		return errorf(http.StatusConflict, "totp_enabled", "a TOTP authenticator is already enrolled")
	case errors.Is(err, auth.ErrTOTPNotStarted):
		return errorf(http.StatusConflict, "totp_not_started", "start the enrollment first")
	case err != nil:
		return err
	}
	if token != "" {
		setSessionCookie(w, token, s.cfg.SecureCookies())
	}
	writeJSON(w, http.StatusOK, confirmTOTPResponse{RecoveryCodes: codes, Stage: sess.Stage})
	return nil
}

func (s *Server) regenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) error {
	p := principalFrom(r.Context())
	codes, err := s.auth.RegenerateRecoveryCodes(r.Context(), p.account)
	if errors.Is(err, auth.ErrTOTPNotStarted) {
		return errorf(http.StatusConflict, "totp_not_enabled", "enroll a TOTP authenticator first")
	}
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string][]string{"recovery_codes": codes})
	return nil
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) error {
	var req changePasswordRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	p := principalFrom(r.Context())
	token, sess, err := s.auth.ChangePassword(r.Context(), p.session, p.account, req.CurrentPassword, req.NewPassword)
	if errors.Is(err, auth.ErrInvalidCredentials) {
		return fieldErrors{"current_password": "invalid"}.err()
	}
	if err != nil {
		return accountError(err)
	}
	if token != "" {
		setSessionCookie(w, token, s.cfg.SecureCookies())
	}
	writeJSON(w, http.StatusOK, map[string]auth.Stage{"stage": sess.Stage})
	return nil
}
