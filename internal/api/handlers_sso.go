package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/apppass"
	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/rbac"
	"github.com/dpnac/libreds/internal/sso"
)

// ssoError maps SSO errors to API errors.
func ssoError(err error) error {
	var fe sso.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	switch {
	case errors.Is(err, sso.ErrNotFound):
		return errNotFound
	case errors.Is(err, sso.ErrNotEnabled):
		return errorf(http.StatusConflict, "sso_disabled", "single sign-on is not enabled")
	case errors.Is(err, sso.ErrHydraUnavailable):
		return errorf(http.StatusServiceUnavailable, "sso_unavailable", "the single sign-on server is not available")
	case errors.Is(err, sso.ErrInvalidCredentials), errors.Is(err, directory.ErrInvalidCredentials):
		return errorf(http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
	case errors.Is(err, sso.ErrAccountDisabled):
		return errorf(http.StatusForbidden, "account_disabled", "this account is disabled")
	case errors.Is(err, sso.ErrInvalidCode):
		return errorf(http.StatusUnauthorized, "invalid_code", "invalid code")
	case errors.Is(err, sso.ErrTooManyCodes):
		return errTooManyCodes
	case errors.Is(err, sso.ErrCurrentCode):
		return errInvalidCurrentCode
	case errors.Is(err, sso.ErrNoFactor):
		return errorf(http.StatusForbidden, "mfa_required", "set up an authenticator app first")
	case errors.Is(err, sso.ErrLogoutConfirm):
		return errorf(http.StatusConflict, "logout_confirmation_required", "confirm the logout")
	case errors.Is(err, sso.ErrReauth):
		return errorf(http.StatusConflict, "reauth_required", "the application asks to sign in again")
	case errors.Is(err, sso.ErrConsoleMFA):
		return errorf(http.StatusConflict, "console_mfa", "the second factor is the one of the console account: manage it from the console")
	case errors.Is(err, sso.ErrServiceAccount):
		return errorf(http.StatusForbidden, "service_account", "service accounts do not sign in to single sign-on")
	case errors.Is(err, sso.ErrAppNotAllowed):
		return errorf(http.StatusForbidden, "app_not_allowed", "this account may not use this application")
	case errors.Is(err, sso.ErrCABlocked):
		return errorf(http.StatusForbidden, "conditional_access_blocked", "a conditional access rule refuses this sign-in")
	case errors.Is(err, sso.ErrCertificateRequired):
		return errorf(http.StatusForbidden, "certificate_required", "a conditional access rule asks for a smart card sign-in")
	case errors.Is(err, sso.ErrNetworkInUse):
		return errorf(http.StatusConflict, "network_in_use", "a conditional access rule tests this network")
	case errors.Is(err, sso.ErrChallenge):
		return errorf(http.StatusGone, "sign_in_expired", "the sign-in request expired: start again from the application")
	case errors.Is(err, sso.ErrStage):
		return errorf(http.StatusForbidden, "stage_required", "this step is not expected now")
	case errors.Is(err, sso.ErrSessionInvalid):
		return errUnauthorized
	}
	return dirError(err)
}

func (s *Server) requireSSO() error {
	if s.sso == nil {
		return errorf(http.StatusConflict, "sso_disabled", "single sign-on is not enabled")
	}
	return nil
}

// ------------------------------------------------------------ admin

func (s *Server) ssoSettings(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	st, err := s.sso.Settings(r.Context())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) updateSSOSettings(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	var in sso.SettingsUpdate
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	st, err := s.sso.UpdateSettings(r.Context(), in)
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) listSSOClients(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	cs, err := s.sso.Clients(r.Context())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": cs})
	return nil
}

func (s *Server) getSSOClient(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	c, err := s.sso.Client(r.Context(), r.PathValue("id"))
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, c)
	return nil
}

// previewSSOToken shows the ID token claims an application would receive
// for a user.
func (s *Server) previewSSOToken(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	q := r.URL.Query()
	user := strings.TrimSpace(q.Get("user"))
	if user == "" {
		return fieldErrors{"user": "required"}.err()
	}
	p, err := s.sso.PreviewToken(r.Context(), r.PathValue("id"), user, strings.Fields(q.Get("scope")))
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

// canGrantScopes refuses giving a service account a permission the caller
// lacks: its scopes are permissions on the API.
func canGrantScopes(p *principal, scopes []string) error {
	known := rbac.Known()
	for _, sc := range scopes {
		for _, f := range strings.Fields(sc) {
			perm := rbac.Permission(f)
			if slices.Contains(known, perm) && !p.perms.Has(perm) {
				return errorf(http.StatusForbidden, "privilege_escalation", "scope %s grants a permission you do not have", f)
			}
		}
	}
	return nil
}

// canManageClient refuses changing a service account that holds
// permissions the caller lacks (its secret would give them).
func (s *Server) canManageClient(r *http.Request, id string) error {
	c, err := s.sso.Client(r.Context(), id)
	if err != nil {
		return ssoError(err)
	}
	return canGrantScopes(principalFrom(r.Context()), c.Scopes)
}

func (s *Server) createSSOClient(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	var in sso.ClientInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if in.Scopes != nil {
		if err := canGrantScopes(principalFrom(r.Context()), *in.Scopes); err != nil {
			return err
		}
	}
	c, secret, err := s.sso.CreateClient(r.Context(), in)
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"client": c, "secret": secret})
	return nil
}

func (s *Server) updateSSOClient(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	var in sso.ClientInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if in.Kind != "" {
		return fieldErrors{"kind": "read_only"}.err()
	}
	if err := s.canManageClient(r, r.PathValue("id")); err != nil {
		return err
	}
	if in.Scopes != nil {
		if err := canGrantScopes(principalFrom(r.Context()), *in.Scopes); err != nil {
			return err
		}
	}
	c, err := s.sso.UpdateClient(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, c)
	return nil
}

func (s *Server) rotateSSOClient(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	if err := s.canManageClient(r, r.PathValue("id")); err != nil {
		return err
	}
	secret, err := s.sso.RotateSecret(r.Context(), r.PathValue("id"))
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": secret})
	return nil
}

func (s *Server) deleteSSOClient(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	if err := s.canManageClient(r, r.PathValue("id")); err != nil {
		return err
	}
	if err := s.sso.DeleteClient(r.Context(), r.PathValue("id")); err != nil {
		return ssoError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// userSSO returns a user's second factor and sign-in sessions.
func (s *Server) userSSO(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	u, err := s.dir.User(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	mfa, err := s.sso.MFA(r.Context(), u.GUID)
	if err != nil {
		return err
	}
	list, err := s.sso.Sessions(r.Context(), u.GUID)
	if err != nil {
		return err
	}
	sessions, err := s.sessionViews(r.Context(), list, "")
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"mfa": mfa, "sessions": sessions})
	return nil
}

func (s *Server) revokeUserSessions(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	u, err := s.dir.User(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	n, err := s.sso.RevokeUser(r.Context(), u)
	if err != nil {
		return err
	}
	if err := audit.Record(r.Context(), s.pool, audit.Entry{
		Action: "sso.session.revoke_all", TargetType: "user", TargetID: u.GUID, TargetName: u.Login,
		Details: map[string]int{"sessions": n},
	}); err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]int{"revoked": n})
	return nil
}

func (s *Server) resetUserMFA(w http.ResponseWriter, r *http.Request) error {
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
	if err := s.sso.ResetMFA(r.Context(), u); err != nil {
		return ssoError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ------------------------------------------------------------ sign-in

// ssoStatus tells the sign-in page whether the SSO is on.
func (s *Server) ssoStatus(w http.ResponseWriter, r *http.Request) error {
	resp := map[string]any{"enabled": false}
	if s.sso != nil {
		st, err := s.sso.Settings(r.Context())
		if err != nil {
			return err
		}
		resp["enabled"] = st.Enabled
		k, err := s.sso.KerberosStatus(r.Context())
		if err != nil {
			return err
		}
		resp["kerberos"] = st.Enabled && k.Enabled
		resp["passkeys"] = st.Enabled && st.Passkeys && st.Issuer != ""
		if st.Enabled && st.Passkeys && st.Issuer != "" {
			resp["passkey_origin"] = st.Issuer
		}
		if st.Enabled && s.certPort != 0 && s.sso.CertificateSignIn() && s.smartcard != nil {
			ca, err := s.smartcard.LoginCA(r.Context())
			if err != nil {
				return err //nolint:wrapcheck // logged by writeError.
			}
			if ca != nil {
				resp["certificate_port"] = s.certPort
			}
		}
	}
	if o, err := org.Get(r.Context(), s.pool); err == nil {
		resp["organization"] = o.Name
		resp["domain"] = o.ADDomain
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

type userPrincipalKey struct{}

func withUserSession(ctx context.Context, sess *sso.UserSession) context.Context {
	return context.WithValue(ctx, userPrincipalKey{}, sess)
}

func userSessionFrom(ctx context.Context) *sso.UserSession {
	p, _ := ctx.Value(userPrincipalKey{}).(*sso.UserSession)
	return p
}

func (s *Server) authenticateUser(r *http.Request) (*sso.UserSession, error) {
	if s.sso == nil {
		return nil, errUnauthorized
	}
	c, err := r.Cookie(sso.SessionCookie)
	if err != nil {
		return nil, errUnauthorized
	}
	sess, err := s.sso.Authenticate(r.Context(), c.Value)
	if errors.Is(err, sso.ErrSessionInvalid) {
		return nil, errUnauthorized
	}
	if err != nil {
		return nil, err
	}
	return &sess, nil
}

// replaceUserSession forgets the session this browser had before a new
// sign-in (an application asked to sign in again, see sso.ErrReauth).
func (s *Server) replaceUserSession(r *http.Request) {
	old, err := s.authenticateUser(r)
	if err != nil || old == nil {
		return
	}
	if err := s.sso.DropSession(r.Context(), old.ID); err != nil {
		s.log.Warn("sso: replaced session not removed", "err", err)
	}
}

// setUserCookie sets the session cookie of a directory user. It is Lax,
// like Hydra's: an application redirecting to the SSO is a cross-site
// navigation, and the session must be seen there (silentAuth).
func (s *Server) setUserCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure follows the deployment, see setSessionCookie.
		Name: sso.SessionCookie, Value: token, Path: "/",
		HttpOnly: true, Secure: s.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

// renewUserCookie sets the session cookie again: sessions opened before
// 0.4.13 have a SameSite=Strict cookie, which a browser does not send
// when an application redirects to the SSO.
func (s *Server) renewUserCookie(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sso.SessionCookie); err == nil {
		s.setUserCookie(w, c.Value)
	}
}

func (s *Server) clearUserCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure follows the deployment, see setSessionCookie.
		Name: sso.SessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

type userStageResponse struct {
	Stage     string    `json:"stage"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Server) userSignIn(w http.ResponseWriter, r *http.Request) (err error) {
	if err := s.requireSSO(); err != nil {
		return err
	}
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if strings.TrimSpace(req.Username) == "" || req.Password == "" {
		return fieldErrors{"username": "required", "password": "required"}.err()
	}
	defer func() { s.signInAttempt(r, attemptSSO, "password", req.Username, err) }()
	ip := clientIP(r.Context())
	userKey := "sso:" + rateKey(ip) + ":" + strings.ToLower(strings.TrimSpace(req.Username))
	addrKey := "sso:" + rateKey(ip)
	if s.checkUserFail.blocked(userKey) || s.checkAddrFail.blocked(addrKey) {
		w.Header().Set("Retry-After", "60")
		return errRateLimited
	}
	token, sess, err := s.sso.SignIn(r.Context(), req.Username, req.Password, ip, r.UserAgent())
	if errors.Is(err, sso.ErrInvalidCredentials) {
		s.checkUserFail.allow(userKey)
		s.checkAddrFail.allow(addrKey)
	}
	if err != nil {
		return ssoError(err)
	}
	s.replaceUserSession(r)
	s.setUserCookie(w, token)
	writeJSON(w, http.StatusOK, userStageResponse{Stage: sess.Stage, ExpiresAt: sess.ExpiresAt})
	return nil
}

// userSignInKerberos signs in with the Kerberos ticket of the computer's
// session (HTTP Negotiate). Without a ticket the answer asks for one
// (401 and WWW-Authenticate: Negotiate); a refused ticket is a 401
// without that header, so that the browser does not ask again and the
// page shows the form.
func (s *Server) userSignInKerberos(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	ip := clientIP(r.Context())
	addrKey := "sso-krb:" + rateKey(ip)
	if s.checkAddrFail.blocked(addrKey) {
		w.Header().Set("Retry-After", "60")
		return errRateLimited
	}
	token, sess, err := s.sso.SignInKerberos(r.Context(), r.Header.Get("Authorization"), ip, r.UserAgent())
	switch {
	case errors.Is(err, sso.ErrNegotiate):
		w.Header().Set("WWW-Authenticate", "Negotiate")
		return errorf(http.StatusUnauthorized, "negotiate", "a Kerberos ticket is required")
	case errors.Is(err, sso.ErrKerberosFailed):
		s.checkAddrFail.allow(addrKey)
		e := errorf(http.StatusUnauthorized, "kerberos_failed", "the Kerberos ticket was not accepted")
		s.signInAttempt(r, attemptSSO, "kerberos", "", e)
		return e
	case errors.Is(err, sso.ErrKerberosDisabled):
		return errorf(http.StatusConflict, "kerberos_disabled", "the Kerberos sign-in is not enabled")
	case err != nil:
		return ssoError(err)
	}
	s.signInAttempt(r, attemptSSO, "kerberos", sess.Login, nil)
	s.replaceUserSession(r)
	s.setUserCookie(w, token)
	writeJSON(w, http.StatusOK, userStageResponse{Stage: sess.Stage, ExpiresAt: sess.ExpiresAt})
	return nil
}

func (s *Server) kerberosSettings(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	st, err := s.sso.KerberosStatus(r.Context())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) updateKerberosSettings(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if in.Enabled == nil {
		return fieldErrors{"enabled": "required"}.err()
	}
	st, err := s.sso.SetKerberosEnabled(r.Context(), *in.Enabled)
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) configureKerberos(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	st, err := s.sso.ConfigureKerberos(r.Context())
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) rotateKerberos(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	st, err := s.sso.RotateKerberos(r.Context())
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) removeKerberos(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	if err := s.sso.RemoveKerberos(r.Context()); err != nil {
		return ssoError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) userSession(w http.ResponseWriter, r *http.Request) error {
	sess := userSessionFrom(r.Context())
	s.renewUserCookie(w, r)
	resp := map[string]any{"stage": sess.Stage, "expires_at": sess.ExpiresAt, "login": sess.Login}
	if u, err := s.sso.SessionUser(r.Context(), *sess); err == nil {
		resp["display_name"] = u.DisplayName
		resp["given_name"] = u.GivenName
		resp["family_name"] = u.FamilyName
		resp["must_change_password"] = u.MustChangePassword
	}
	// The second factors offered at stage mfa; what is set up already at
	// stage setup.
	if sess.Stage == sso.StageMFA || sess.Stage == sso.StageSetup {
		if mfa, err := s.sso.MFA(r.Context(), sess.UserID); err == nil {
			resp["factors"] = map[string]any{"totp": mfa.TOTP, "passkeys": mfa.Passkeys, "console": mfa.Console}
		}
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

func (s *Server) userSignOut(w http.ResponseWriter, r *http.Request) error {
	to, err := s.sso.SignOut(r.Context(), *userSessionFrom(r.Context()))
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	s.clearUserCookie(w)
	if to != "" {
		// The SAML applications of the session are logged out next.
		writeJSON(w, http.StatusOK, map[string]string{"redirect_to": to})
		return nil
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) userMFA(w http.ResponseWriter, r *http.Request) (err error) {
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	sess := userSessionFrom(r.Context())
	defer func() { s.signInAttempt(r, attemptSSO, "mfa", sess.Login, err) }()
	if err := s.sso.VerifyMFA(r.Context(), sess, req.Code); err != nil {
		return ssoError(err)
	}
	s.sendRotatedCookie(w, sess)
	writeJSON(w, http.StatusOK, userStageResponse{Stage: sess.Stage, ExpiresAt: sess.ExpiresAt})
	return nil
}

func (s *Server) userBeginTOTP(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		CurrentCode string `json:"current_code"`
	}
	// The body is optional: only replacing an app needs a current code.
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			return err
		}
	}
	setup, err := s.sso.EnrollBegin(r.Context(), *userSessionFrom(r.Context()), req.CurrentCode)
	if errors.Is(err, sso.ErrTooManyCodes) {
		s.clearUserCookie(w)
	}
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, setup)
	return nil
}

func (s *Server) userConfirmTOTP(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	sess := userSessionFrom(r.Context())
	codes, err := s.sso.EnrollConfirm(r.Context(), sess, req.Code)
	if err != nil {
		return ssoError(err)
	}
	s.sendRotatedCookie(w, sess)
	writeJSON(w, http.StatusOK, map[string]any{"stage": sess.Stage, "expires_at": sess.ExpiresAt, "recovery_codes": codes})
	return nil
}

func (s *Server) userChangePassword(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Current == "" || req.New == "" {
		return fieldErrors{"current_password": "required", "new_password": "required"}.err()
	}
	sess := userSessionFrom(r.Context())
	if err := s.sso.ChangePassword(r.Context(), sess, req.Current, req.New); err != nil {
		if errors.Is(err, directory.ErrInvalidCredentials) {
			return errorf(http.StatusUnprocessableEntity, "invalid_current_password", "the current password is wrong")
		}
		return ssoError(err)
	}
	s.sendRotatedCookie(w, sess)
	writeJSON(w, http.StatusOK, userStageResponse{Stage: sess.Stage, ExpiresAt: sess.ExpiresAt})
	return nil
}

// sendRotatedCookie sends the new cookie of a session whose stage changed.
func (s *Server) sendRotatedCookie(w http.ResponseWriter, sess *sso.UserSession) {
	if t := sess.Token(); t != "" {
		s.setUserCookie(w, t)
	}
}

// ------------------------------------------------------------ Hydra requests

func (s *Server) ssoLoginInfo(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	app, err := s.sso.LoginInfo(r.Context(), r.URL.Query().Get("login_challenge"))
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"app": app})
	return nil
}

type challengeRequest struct {
	Challenge string `json:"challenge"`
}

func (s *Server) ssoAcceptLogin(w http.ResponseWriter, r *http.Request) error {
	var req challengeRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	sess := userSessionFrom(r.Context())
	to, err := s.sso.AcceptLogin(r.Context(), req.Challenge, sess)
	if errors.Is(err, sso.ErrStepUp) {
		// The session went back to the second factor stage: new cookie.
		s.sendRotatedCookie(w, sess)
		e := errorf(http.StatusConflict, "step_up_required", "a conditional access rule asks for a second factor")
		e.Details = map[string]any{"stage": sess.Stage}
		return e
	}
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirect_to": to})
	return nil
}

func (s *Server) ssoConsent(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	var req challengeRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	to, app, err := s.sso.Consent(r.Context(), req.Challenge)
	if errors.Is(err, sso.ErrAppNotAllowed) {
		e := errorf(http.StatusForbidden, "app_not_allowed", "this account may not use this application")
		e.Details = map[string]any{"app": app}
		return e
	}
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirect_to": to})
	return nil
}

func (s *Server) ssoLogout(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	var req struct {
		Challenge string `json:"challenge"`
		Confirm   bool   `json:"confirm"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	sess, _ := s.authenticateUser(r)
	to, err := s.sso.Logout(r.Context(), req.Challenge, sess, req.Confirm)
	if err != nil {
		return ssoError(err)
	}
	s.clearUserCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"redirect_to": to})
	return nil
}

// ------------------------------------------------------------ Mon espace

func (s *Server) sessionUser(r *http.Request) (directory.User, *sso.UserSession, error) {
	sess := userSessionFrom(r.Context())
	u, err := s.sso.SessionUser(r.Context(), *sess)
	if err != nil {
		return directory.User{}, nil, ssoError(err)
	}
	return u, sess, nil
}

func (s *Server) account(w http.ResponseWriter, r *http.Request) error {
	s.renewUserCookie(w, r)
	u, _, err := s.sessionUser(r)
	if err != nil {
		return err
	}
	groups, err := s.dir.UserGroups(r.Context(), u)
	if err != nil {
		return dirError(err)
	}
	names := make([]string, 0, len(groups))
	for _, g := range groups {
		names = append(names, g.Name)
	}
	mfa, err := s.sso.MFA(r.Context(), u.GUID)
	if err != nil {
		return err
	}
	n := 0
	if s.apppass != nil {
		ps, err := s.apppass.List(r.Context(), u.GUID)
		if err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
		n = len(ps)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id": u.GUID, "login": u.Login, "upn": u.UPN, "mail": u.Mail, "dn": u.DN, "ou": u.OU,
			"given_name": u.GivenName, "family_name": u.FamilyName, "display_name": u.DisplayName,
			"title": u.Title, "department": u.Department, "must_change_password": u.MustChangePassword,
			"password_last_set": u.PasswordLastSet,
		},
		"groups": names, "mfa": mfa, "app_passwords": n,
	})
	return nil
}

func (s *Server) accountApps(w http.ResponseWriter, r *http.Request) error {
	u, _, err := s.sessionUser(r)
	if err != nil {
		return err
	}
	apps, err := s.sso.UserApps(r.Context(), u)
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"apps": apps})
	return nil
}

// sessionView is a sign-in session with the names of its applications
// (always a list, possibly empty).
type sessionView struct {
	sso.UserSession
	AppNames []string `json:"app_names"`
}

// sessionViews names the applications of sessions; current marks the
// caller's own session ("" for an administrator).
func (s *Server) sessionViews(ctx context.Context, list []sso.UserSession, current string) ([]sessionView, error) {
	cs, err := s.sso.Clients(ctx)
	if err != nil {
		return nil, err //nolint:wrapcheck // already wrapped.
	}
	names := map[string]string{}
	for _, c := range cs {
		names[c.ID] = c.Name
	}
	out := make([]sessionView, 0, len(list))
	for _, l := range list {
		l.Current = current != "" && l.ID == current
		v := sessionView{UserSession: l, AppNames: []string{}}
		for _, a := range l.Apps {
			if n, ok := names[a]; ok {
				v.AppNames = append(v.AppNames, n)
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *Server) accountSessions(w http.ResponseWriter, r *http.Request) error {
	sess := userSessionFrom(r.Context())
	list, err := s.sso.Sessions(r.Context(), sess.UserID)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	out, err := s.sessionViews(r.Context(), list, sess.ID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
	return nil
}

func (s *Server) accountRevokeSession(w http.ResponseWriter, r *http.Request) error {
	sess := userSessionFrom(r.Context())
	id := r.PathValue("id")
	if err := s.sso.RevokeSession(withUserActor(r.Context(), sess), sess.UserID, id); err != nil {
		return ssoError(err)
	}
	if id == sess.ID {
		s.clearUserCookie(w)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) accountRevokeOthers(w http.ResponseWriter, r *http.Request) error {
	sess := userSessionFrom(r.Context())
	n, err := s.sso.RevokeOthers(r.Context(), sess.UserID, sess.ID)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if err := audit.Record(withUserActor(r.Context(), sess), s.pool, audit.Entry{
		Action: "sso.session.revoke_others", TargetType: "user", TargetID: sess.UserID, TargetName: sess.Login,
		Details: map[string]int{"sessions": n},
	}); err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]int{"revoked": n})
	return nil
}

func (s *Server) accountRecoveryCodes(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		CurrentCode string `json:"current_code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	u, sess, err := s.sessionUser(r)
	if err != nil {
		return err
	}
	codes, err := s.sso.RegenerateRecoveryCodes(r.Context(), *sess, u, req.CurrentCode)
	if errors.Is(err, sso.ErrTooManyCodes) {
		s.clearUserCookie(w)
	}
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
	return nil
}

func (s *Server) accountAppPasswords(w http.ResponseWriter, r *http.Request) error {
	sess := userSessionFrom(r.Context())
	ps, err := s.apppass.List(r.Context(), sess.UserID)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"app_passwords": ps})
	return nil
}

func (s *Server) accountCreateAppPassword(w http.ResponseWriter, r *http.Request) error {
	u, _, err := s.sessionUser(r)
	if err != nil {
		return err
	}
	var in apppass.NewPassword
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	p, token, err := s.apppass.Create(r.Context(), u, in)
	if err != nil {
		return appPassError(err)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"app_password": p, "password": token})
	return nil
}

func (s *Server) accountRevokeAppPassword(w http.ResponseWriter, r *http.Request) error {
	sess := userSessionFrom(r.Context())
	if err := s.apppass.Revoke(r.Context(), sess.UserID, r.PathValue("id")); err != nil {
		return appPassError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// withUserActor names the directory user in the audit entries of their
// own actions.
func withUserActor(ctx context.Context, sess *sso.UserSession) context.Context {
	a := audit.ActorFrom(ctx)
	a.ID, a.Name = sess.UserID, sess.Login
	return audit.WithActor(ctx, a)
}
