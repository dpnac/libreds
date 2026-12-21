package api

import (
	"context"
	"errors"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/org"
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
	resp := map[string]any{"required": n == 0}
	if n == 0 {
		// Prefills the wizard: this machine as the controller, at the
		// address the console was reached with if it is one of its own.
		reached := r.Host
		if h, _, err := net.SplitHostPort(r.Host); err == nil {
			reached = h
		}
		resp["host"] = localHost().preferAddresses(strings.Trim(reached, "[]"))
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

type setupRequest struct {
	Token        string                  `json:"token"`
	Organization setupOrganization       `json:"organization"`
	Controllers  []setupDomainController `json:"controllers"`
	Admin        setupAdmin              `json:"admin"`
}

type setupOrganization struct {
	Name        string `json:"name"`
	ADDomain    string `json:"ad_domain"`
	MailDomain  string `json:"mail_domain"`
	LoginFormat string `json:"login_format"`
}

type setupDomainController struct {
	Role     string `json:"role"`
	Hostname string `json:"hostname"`
	Address  string `json:"address"`
}

type setupAdmin struct {
	GivenName  string `json:"given_name"`
	FamilyName string `json:"family_name"`
	Username   string `json:"username"`
	Password   string `json:"password"`
}

// setupTokenError maps setup token failures, auditing rejected tokens.
func (s *Server) setupTokenError(r *http.Request, err error) error {
	switch {
	case errors.Is(err, auth.ErrSetupDone):
		return errorf(http.StatusConflict, "setup_done", "setup has already been completed")
	case errors.Is(err, auth.ErrSetupTokenInvalid):
		if aerr := audit.Record(r.Context(), s.pool, audit.Entry{
			Action: "setup.token", Outcome: audit.Failure, Details: map[string]string{"reason": "invalid_token"},
		}); aerr != nil {
			return aerr //nolint:wrapcheck // already wrapped.
		}
		return errorf(http.StatusForbidden, "invalid_setup_token", "the setup token is invalid")
	}
	return err
}

func (s *Server) checkSetupToken(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if err := s.auth.CheckSetupToken(r.Context(), s.cfg.DataDir, req.Token); err != nil {
		return s.setupTokenError(r, err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) error {
	var req setupRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	dcs := make([]org.DomainController, len(req.Controllers))
	for i, dc := range req.Controllers {
		dcs[i] = org.DomainController{Role: dc.Role, Hostname: dc.Hostname, Address: dc.Address}
	}
	acc, err := s.auth.Setup(r.Context(), s.cfg.DataDir, auth.SetupRequest{
		Token: req.Token,
		Organization: org.Organization{
			Name: req.Organization.Name, ADDomain: req.Organization.ADDomain,
			MailDomain: req.Organization.MailDomain, LoginFormat: req.Organization.LoginFormat,
		},
		Controllers: dcs,
		Username:    req.Admin.Username, GivenName: req.Admin.GivenName, FamilyName: req.Admin.FamilyName,
		Password: req.Admin.Password,
	})
	var fe org.FieldErrors
	switch {
	case errors.Is(err, auth.ErrSetupDone), errors.Is(err, auth.ErrSetupTokenInvalid):
		return s.setupTokenError(r, err)
	case errors.As(err, &fe):
		return fieldErrors(fe).err()
	case err != nil:
		return accountError(err)
	}
	s.log.Info("instance initialised", "organization", req.Organization.Name, "username", acc.Username)
	s.syncDirectoryAdmin(r.Context(), acc.ID, req.Admin.Password)
	// Controllers declared here install by themselves once enrolled; this
	// machine's companion enrolls without a token to copy.
	actor := audit.ActorFrom(r.Context())
	actor.ID, actor.Name = acc.ID, acc.Username
	ctx := audit.WithActor(r.Context(), actor)
	if err := s.dc.EnableAutoInstall(ctx); err != nil {
		s.log.Warn("automatic controller installation", "err", err)
	}
	if err := s.prepareLocalController(ctx); err != nil {
		s.log.Warn("local controller enrollment", "err", err)
	}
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

func (s *Server) login(w http.ResponseWriter, r *http.Request) (err error) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if strings.TrimSpace(req.Username) == "" || req.Password == "" {
		return fieldErrors{"username": "required", "password": "required"}.err()
	}
	defer func() { s.signInAttempt(r, attemptConsole, "password", req.Username, err) }()
	token, sess, err := s.auth.Login(r.Context(), req.Username, req.Password, rateKey(clientIP(r.Context())))
	if err != nil {
		return loginError(w, err)
	}
	setSessionCookie(w, token, s.cfg.SecureCookies())
	s.syncDirectoryAdmin(r.Context(), sess.AccountID, req.Password)
	writeJSON(w, http.StatusOK, stageResponse{Stage: sess.Stage, ExpiresAt: sess.ExpiresAt})
	return nil
}

// loginError answers a refused console sign-in.
func loginError(w http.ResponseWriter, err error) error {
	var t *auth.ThrottledError
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		return errorf(http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
	case errors.As(err, &t):
		secs := int(math.Ceil(t.RetryAfter.Seconds()))
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		e := errorf(http.StatusTooManyRequests, "login_throttled", "too many wrong passwords for this account from this address: retry later")
		e.Details = map[string]any{"retry_after": secs, "blocked": t.Blocked}
		return e
	}
	return err
}

type sessionResponse struct {
	Stage                  auth.Stage        `json:"stage"`
	ExpiresAt              time.Time         `json:"expires_at"`
	IdleTimeoutSeconds     int               `json:"idle_timeout_seconds"`
	SessionTTLSeconds      int               `json:"session_ttl_seconds"`
	Account                auth.Account      `json:"account"`
	Permissions            []rbac.Permission `json:"permissions"`
	RecoveryCodesRemaining *int              `json:"recovery_codes_remaining,omitempty"`
	Organization           *org.Organization `json:"organization,omitempty"`
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) error {
	p := principalFrom(r.Context())
	lim := s.auth.Limits(r.Context())
	resp := sessionResponse{
		Stage: p.session.Stage, ExpiresAt: p.session.ExpiresAt,
		IdleTimeoutSeconds: int(lim.IdleTimeout.Seconds()), SessionTTLSeconds: int(lim.SessionTTL.Seconds()),
		Account: p.account, Permissions: []rbac.Permission{},
	}
	switch o, err := org.Get(r.Context(), s.pool); {
	case err == nil:
		resp.Organization = &o
	case !errors.Is(err, org.ErrNotConfigured):
		return err //nolint:wrapcheck // already wrapped.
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

type extendRequest struct {
	// Proof: the TOTP code, a recovery code, or the password of an account
	// without TOTP. Empty: the idle time only.
	Proof string `json:"proof"`
}

// extendSession keeps the console session going: the idle time only, or a
// full lifetime with a proof. A wrong proof answers 422 (the session goes
// on); the 5th in a row ends it (401 too_many_codes).
func (s *Server) extendSession(w http.ResponseWriter, r *http.Request) error {
	var req extendRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	p := principalFrom(r.Context())
	sess, err := s.auth.ExtendSession(r.Context(), p.session, strings.TrimSpace(req.Proof))
	switch {
	case errors.Is(err, auth.ErrInvalidCode):
		return errorf(http.StatusUnprocessableEntity, "invalid_code", "invalid verification code")
	case errors.Is(err, auth.ErrInvalidCredentials):
		return errorf(http.StatusUnprocessableEntity, "invalid_password", "invalid password")
	case errors.Is(err, auth.ErrTooManyCodes):
		clearSessionCookie(w, s.cfg.SecureCookies())
		return errorf(http.StatusUnauthorized, "too_many_codes", "too many wrong codes: signed out")
	case err != nil:
		return err //nolint:wrapcheck // already wrapped.
	}
	p.session = sess
	return s.session(w, r)
}

type codeRequest struct {
	Code string `json:"code"`
}

func (s *Server) mfa(w http.ResponseWriter, r *http.Request) (err error) {
	var req codeRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	p := principalFrom(r.Context())
	defer func() { s.signInAttempt(r, attemptConsole, "mfa", p.account.Username, err) }()
	token, sess, err := s.auth.VerifyMFA(r.Context(), p.session, req.Code)
	if errors.Is(err, auth.ErrInvalidCode) {
		return errorf(http.StatusUnauthorized, "invalid_code", "invalid verification code")
	}
	if errors.Is(err, auth.ErrTooManyCodes) {
		clearSessionCookie(w, s.cfg.SecureCookies())
		return errTooManyCodes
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
	var req struct {
		CurrentCode string `json:"current_code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	p := principalFrom(r.Context())
	codes, err := s.auth.RegenerateRecoveryCodes(r.Context(), p.account, req.CurrentCode)
	switch {
	case errors.Is(err, auth.ErrTOTPNotStarted):
		return errorf(http.StatusConflict, "totp_not_enabled", "enroll a TOTP authenticator first")
	case errors.Is(err, auth.ErrInvalidCode):
		return errInvalidCurrentCode
	case errors.Is(err, auth.ErrTooManyCodes):
		// Whoever holds this session cannot keep guessing.
		if lerr := s.auth.Logout(context.WithoutCancel(r.Context()), p.session, p.account); lerr != nil {
			s.log.Warn("end session after too many codes", "err", lerr)
		}
		clearSessionCookie(w, s.cfg.SecureCookies())
		return errTooManyCodes
	case err != nil:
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
	s.syncDirectoryAdmin(r.Context(), p.account.ID, req.NewPassword)
	writeJSON(w, http.StatusOK, map[string]auth.Stage{"stage": sess.Stage})
	return nil
}

// syncDirectoryAdmin mirrors a global administrator's password in the
// directory, in the background: the password is only known in clear here.
func (s *Server) syncDirectoryAdmin(ctx context.Context, accountID, password string) {
	if s.links != nil {
		s.links.SyncAsync(ctx, accountID, password)
	}
}
