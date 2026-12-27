package sso

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// Errors of the sign-in flow.
var (
	ErrInvalidCredentials = errors.New("sso: invalid credentials")
	ErrAccountDisabled    = errors.New("sso: account disabled or expired")
	// ErrAppNotAllowed: the user is not in the application's groups, or
	// the application is disabled.
	ErrAppNotAllowed = errors.New("sso: application not allowed")
	// ErrChallenge: the request of the application is unknown or expired.
	ErrChallenge = errors.New("sso: sign-in request expired")
	ErrStage     = errors.New("sso: wrong sign-in stage")
)

// AppInfo names the application a sign-in is for.
type AppInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func usable(u directory.User, now time.Time) bool {
	return u.Enabled && (u.Expires == nil || now.Before(*u.Expires))
}

// SignIn checks a directory password and opens a session at the stage
// that follows. A wrong password and an unknown account are the same
// error; the state of an account is only told to whoever knows its
// password.
func (s *Service) SignIn(ctx context.Context, name, password, ip, ua string) (string, UserSession, error) {
	if _, err := s.enabled(ctx); err != nil {
		return "", UserSession{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" || password == "" || len(name) > 256 || len(password) > 512 {
		return "", UserSession{}, ErrInvalidCredentials
	}
	u, err := s.dir.FindUser(ctx, name)
	if errors.Is(err, directory.ErrNotFound) {
		return "", UserSession{}, ErrInvalidCredentials
	}
	if err != nil {
		return "", UserSession{}, fmt.Errorf("find user: %w", err)
	}
	ok, err := s.dir.CheckPassword(ctx, u, password)
	if err != nil {
		return "", UserSession{}, fmt.Errorf("check password: %w", err)
	}
	if !ok && u.MustChangePassword && u.Enabled {
		// A temporary password: the domain refuses the bind even when it
		// is right.
		if ok, err = s.dir.CheckTemporaryPassword(ctx, u, password); err != nil {
			return "", UserSession{}, fmt.Errorf("check password: %w", err)
		}
	}
	if !ok {
		s.recordSignIn(ctx, u, audit.Failure, "invalid_credentials")
		return "", UserSession{}, ErrInvalidCredentials
	}
	if !usable(u, s.now()) {
		s.recordSignIn(ctx, u, audit.Failure, "account_disabled")
		return "", UserSession{}, ErrAccountDisabled
	}
	if err := s.refuseService(ctx, u); err != nil {
		return "", UserSession{}, err
	}
	tmp := UserSession{UserID: u.GUID, Methods: []string{MethodPassword}, IP: ip, CreatedAt: s.now()}
	stage, ca, err := s.nextStage(ctx, u, tmp)
	if err != nil {
		return "", UserSession{}, err
	}
	token, sess, err := s.newSession(ctx, u, stage, ip, ua, MethodPassword)
	if err != nil {
		return "", UserSession{}, err
	}
	if stage == StageFull {
		s.recordSignInCA(ctx, u, audit.Success, "", tmp.Methods, ca)
	}
	return token, sess, nil
}

// refuseService turns away a service account (ErrServiceAccount), after
// its password or ticket was checked.
func (s *Service) refuseService(ctx context.Context, u directory.User) error {
	svc, err := s.IsServiceAccount(ctx, u)
	if err != nil {
		return err
	}
	if svc {
		s.recordSignIn(ctx, u, audit.Failure, "service_account")
		return ErrServiceAccount
	}
	return nil
}

// recordSignIn writes a sign-in to the single sign-on in the audit (the
// sign-in log reads it): a failure with its reason, a success with the
// methods used.
func (s *Service) recordSignIn(ctx context.Context, u directory.User, outcome audit.Outcome, reason string, methods ...string) {
	s.recordSignInCA(ctx, u, outcome, reason, methods, nil)
}

// recordSignInCA records a sign-in with the results of the conditional
// access rules that applied.
func (s *Service) recordSignInCA(ctx context.Context, u directory.User, outcome audit.Outcome, reason string, methods []string, ca []CAResult) {
	e := audit.Entry{Action: "sso.sign_in", TargetType: "user", TargetID: u.GUID, TargetName: u.Login, Outcome: outcome}
	d := map[string]any{}
	if reason != "" {
		d["reason"] = reason
	}
	if len(methods) > 0 {
		d["methods"] = methods
	}
	if len(ca) > 0 {
		d["ca"] = ca
	}
	if len(d) > 0 {
		e.Details = d
	}
	s.recordUserEvent(ctx, u, e)
}

// recordAppAccess writes an application's sign-in request answered for
// a user: given (success) or refused, with the reason.
func (s *Service) recordAppAccess(ctx context.Context, u directory.User, app AppInfo, outcome audit.Outcome, reason string, ca []CAResult) {
	d := map[string]any{"client_id": app.ID, "app": app.Name}
	if reason != "" {
		d["reason"] = reason
	}
	if len(ca) > 0 {
		d["ca"] = ca
	}
	s.recordUserEvent(ctx, u, audit.Entry{
		Action: "sso.app_access", TargetType: "user", TargetID: u.GUID, TargetName: u.Login, Outcome: outcome, Details: d,
	})
}

// recordAppRefusal records a refused application access, loading the
// user (only refusals need it: a success has it at hand).
func (s *Service) recordAppRefusal(ctx context.Context, userID string, app AppInfo, err error) {
	if !errors.Is(err, ErrAppNotAllowed) {
		return
	}
	u, uerr := s.dir.User(ctx, userID)
	if uerr != nil {
		return
	}
	reason := "app_not_allowed"
	if errors.Is(err, ErrServiceAccount) {
		reason = "service_account"
	}
	s.recordAppAccess(ctx, u, app, audit.Failure, reason, nil)
}

func (s *Service) recordUserEvent(ctx context.Context, u directory.User, e audit.Entry) {
	a := audit.ActorFrom(ctx)
	a.Name = u.Login
	if err := audit.Record(audit.WithActor(ctx, a), s.pool, e); err != nil {
		s.log.Warn("sso: audit sign-in", "err", err)
	}
}

// nextStage decides what a session still needs: the second factor, a
// new password, setting up a second factor, or nothing. The conditional
// access rules of Mon espace apply to every session (a full session
// opens it): they can refuse it (recorded here), ask for a smart card,
// or for a second factor. Their results go with the stage.
func (s *Service) nextStage(ctx context.Context, u directory.User, sess UserSession) (string, []CAResult, error) {
	d, err := s.evaluateCA(ctx, s.caRequestFor(ctx, u, AppAccount, sess))
	if err != nil {
		return "", nil, err
	}
	if reason, err := d.failure(); err != nil {
		s.recordSignInCA(ctx, u, audit.Failure, reason, sess.Methods, d.results)
		return "", d.results, err
	}
	// A temporary access pass only lets the user register a method.
	if slices.Contains(sess.Methods, MethodTAP) {
		return StageSetup, d.results, nil
	}
	mfa, err := s.MFA(ctx, u.GUID)
	if err != nil {
		return "", nil, err
	}
	factor := mfa.TOTP || mfa.Passkeys > 0
	if factor && !strongMethod(sess.Methods) {
		return StageMFA, d.results, nil
	}
	// A temporary password must be changed first, except after a passwordless
	// passkey sign-in: the passkey replaces the password, which the user may
	// not know.
	passwordless := slices.Contains(sess.Methods, MethodPasskey) && !slices.Contains(sess.Methods, MethodPassword)
	if u.MustChangePassword && !passwordless {
		return StagePassword, d.results, nil
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return "", nil, err
	}
	// A smart card is a second factor: no authenticator app to set up.
	if (st.RequireMFA || d.needMFA) && !factor && !slices.Contains(sess.Methods, MethodCertificate) {
		return StageEnroll, d.results, nil
	}
	return StageFull, d.results, nil
}

// advance moves a session to the stage that follows a completed step.
func (s *Service) advance(ctx context.Context, sess *UserSession, method string) error {
	u, err := s.dir.User(ctx, sess.UserID)
	if err != nil {
		return fmt.Errorf("load user: %w", err)
	}
	if !usable(u, s.now()) {
		_ = s.EndSession(ctx, *sess)
		return ErrAccountDisabled
	}
	if svc, err := s.IsServiceAccount(ctx, u); err != nil {
		return err
	} else if svc {
		_ = s.EndSession(ctx, *sess)
		return ErrServiceAccount
	}
	if method != "" && !slices.Contains(sess.Methods, method) {
		sess.Methods = append(sess.Methods, method)
	}
	stage, ca, err := s.nextStage(ctx, u, *sess)
	if errors.Is(err, ErrCABlocked) || errors.Is(err, ErrCertificateRequired) {
		_ = s.EndSession(ctx, *sess)
	}
	if err != nil {
		return err
	}
	wasFull := sess.Stage == StageFull
	if err := s.setStage(ctx, sess, stage, method); err != nil {
		return err
	}
	if stage == StageFull && !wasFull {
		s.recordSignInCA(ctx, u, audit.Success, "", sess.Methods, ca)
	}
	return nil
}

// VerifyMFA completes the second factor stage.
func (s *Service) VerifyMFA(ctx context.Context, sess *UserSession, code string) error {
	if sess.Stage != StageMFA {
		return ErrStage
	}
	method, err := s.VerifyCode(ctx, sess.UserID, code)
	if errors.Is(err, ErrTooManyCodes) {
		// The pending sign-in ends: the password must be typed again.
		_ = s.EndSession(ctx, *sess)
		if u, uerr := s.dir.User(ctx, sess.UserID); uerr == nil {
			s.recordSignIn(ctx, u, audit.Failure, "too_many_codes")
		}
		return err
	}
	if errors.Is(err, ErrInvalidCode) {
		if u, uerr := s.dir.User(ctx, sess.UserID); uerr == nil {
			s.recordSignIn(ctx, u, audit.Failure, "bad_code")
		}
	}
	if err != nil {
		return err
	}
	return s.advance(ctx, sess, method)
}

// SessionUser returns the directory account of a session.
func (s *Service) SessionUser(ctx context.Context, sess UserSession) (directory.User, error) {
	u, err := s.dir.User(ctx, sess.UserID)
	if err != nil {
		return directory.User{}, fmt.Errorf("load user: %w", err)
	}
	// Disabled or expired since the session opened (possibly outside
	// LibreDS): the session is worth nothing, not even Mon espace.
	if !usable(u, s.now()) {
		return directory.User{}, ErrSessionInvalid
	}
	// Moved into a service OU since.
	if svc, err := s.IsServiceAccount(ctx, u); err != nil {
		return directory.User{}, err
	} else if svc {
		return directory.User{}, ErrSessionInvalid
	}
	return u, nil
}

// EnrollBegin starts setting up the second factor during sign-in (stage
// enroll) or from Mon espace (full session). An authenticator app already
// set up is replaced only after one of its codes, or a recovery code,
// proves the factor (current).
func (s *Service) EnrollBegin(ctx context.Context, sess UserSession, current string) (TOTPSetup, error) {
	if sess.Stage != StageEnroll && sess.Stage != StageFull && sess.Stage != StageSetup {
		return TOTPSetup{}, ErrStage
	}
	u, err := s.SessionUser(ctx, sess)
	if err != nil {
		return TOTPSetup{}, err
	}
	// A temporary access pass proves the user: the lost app is replaced
	// without one of its codes.
	if sess.Stage != StageSetup {
		if err := s.proveFactor(ctx, sess, current); err != nil {
			return TOTPSetup{}, err
		}
	}
	return s.BeginTOTP(ctx, u)
}

// ErrCurrentCode is returned when a change of the second factor comes
// without a right code of the current one.
var ErrCurrentCode = errors.New("sso: a code of the current second factor is required")

// ErrNoFactor means a sensitive action needs a second factor and the user
// has none.
var ErrNoFactor = errors.New("sso: a second factor is required for this action")

// ProveCode checks a fresh code of the user's second factor (their own,
// or the console's for a linked administrator) before a sensitive action
// (a smart card for the account). A user without one is refused; too many
// wrong codes end the session.
func (s *Service) ProveCode(ctx context.Context, sess UserSession, code string) error {
	st, err := s.MFA(ctx, sess.UserID)
	if err != nil {
		return err
	}
	if !st.TOTP {
		return ErrNoFactor
	}
	if strings.TrimSpace(code) == "" {
		return ErrCurrentCode
	}
	_, err = s.VerifyCode(ctx, sess.UserID, code)
	switch {
	case errors.Is(err, ErrTooManyCodes):
		_ = s.EndSession(ctx, sess)
		return err
	case errors.Is(err, ErrInvalidCode):
		return ErrCurrentCode
	}
	return err
}

// proveFactor checks a current code when the user has a second factor of
// the single sign-on's own. Too many wrong codes end the session: whoever
// holds it cannot keep guessing.
func (s *Service) proveFactor(ctx context.Context, sess UserSession, code string) error {
	st, err := s.ownMFA(ctx, sess.UserID)
	if err != nil {
		return err
	}
	if !st.TOTP {
		return nil
	}
	if strings.TrimSpace(code) == "" {
		return ErrCurrentCode
	}
	_, err = s.verifyOwnCode(ctx, sess.UserID, code)
	switch {
	case errors.Is(err, ErrTooManyCodes):
		_ = s.EndSession(ctx, sess)
		return err
	case errors.Is(err, ErrInvalidCode):
		return ErrCurrentCode
	}
	return err
}

// EnrollConfirm confirms the authenticator app; at stage enroll, the
// sign-in goes on.
func (s *Service) EnrollConfirm(ctx context.Context, sess *UserSession, code string) ([]string, error) {
	if sess.Stage != StageEnroll && sess.Stage != StageFull && sess.Stage != StageSetup {
		return nil, ErrStage
	}
	u, err := s.SessionUser(ctx, *sess)
	if err != nil {
		return nil, err
	}
	codes, err := s.ConfirmTOTP(ctx, u, code)
	if err != nil {
		return nil, err
	}
	if sess.Stage == StageEnroll {
		if err := s.advance(ctx, sess, MethodOTP); err != nil {
			return nil, err
		}
	}
	return codes, nil
}

// ChangePassword changes the user's directory password (stage password
// during sign-in, or from Mon espace).
func (s *Service) ChangePassword(ctx context.Context, sess *UserSession, current, next string) error {
	if sess.Stage != StagePassword && sess.Stage != StageFull {
		return ErrStage
	}
	u, err := s.SessionUser(ctx, *sess)
	if err != nil {
		return err
	}
	if current == next {
		return directory.ErrPasswordPolicy
	}
	if err := s.dir.ChangeOwnPassword(ctx, u, current, next); err != nil {
		return err //nolint:wrapcheck // directory errors are matched by callers.
	}
	if sess.Stage == StagePassword {
		return s.advance(ctx, sess, "")
	}
	// Other sessions were opened with the former password.
	if _, err := s.RevokeOthers(ctx, u.GUID, sess.ID); err != nil {
		s.log.Warn("sso: close other sessions after a password change", "err", err)
	}
	return nil
}

// ------------------------------------------------------------ Hydra

// LoginInfo reads a login request of an application.
func (s *Service) LoginInfo(ctx context.Context, challenge string) (AppInfo, error) {
	h, err := s.hydra()
	if err != nil {
		return AppInfo{}, err
	}
	lr, err := h.LoginRequest(ctx, challenge)
	if err != nil {
		return AppInfo{}, challengeErr(err)
	}
	s.challenges.first(challenge, s.now())
	return s.appInfo(ctx, lr.Client.ClientID), nil
}

func (s *Service) appInfo(ctx context.Context, id string) AppInfo {
	c, err := s.Client(ctx, id)
	if err != nil {
		return AppInfo{ID: id, Name: id}
	}
	return AppInfo{ID: c.ID, Name: c.Name}
}

func challengeErr(err error) error {
	var he *hydraError
	if errors.Is(err, errHydraNotFound) || (errors.As(err, &he) && (he.Status == 404 || he.Status == 410 || he.Status == 400)) {
		return ErrChallenge
	}
	return err
}

// AcceptLogin answers an application's login request with a signed-in
// session and returns where to send the browser.
func (s *Service) AcceptLogin(ctx context.Context, challenge string, sess *UserSession) (string, error) {
	if sess.Stage != StageFull {
		return "", ErrStage
	}
	h, err := s.hydra()
	if err != nil {
		return "", err
	}
	lr, err := h.LoginRequest(ctx, challenge)
	if err != nil {
		return "", challengeErr(err)
	}
	if lr.Skip && lr.Subject != sess.UserID {
		// Hydra remembers another account in this browser: end that
		// session; the application starts the sign-in again.
		if err := h.RevokeLoginSessions(ctx, "", lr.SessionID); err != nil {
			return "", err
		}
		return "", ErrChallenge
	}
	if _, err := s.allowed(ctx, lr.Client.ClientID, sess.UserID); err != nil {
		s.recordAppRefusal(ctx, sess.UserID, s.appInfo(ctx, lr.Client.ClientID), err)
		if errors.Is(err, ErrAppNotAllowed) && silent(lr.RequestURL) {
			return refuseSilent(ctx, h.RejectLogin, challenge)
		}
		return "", err
	}
	// The application asks for a fresh sign-in: an older session does not
	// answer it (Hydra would report the time of this answer as auth_time).
	if reauthRequired(lr.RequestURL, sess.CreatedAt, s.challenges.first(challenge, s.now()), s.now()) {
		if silent(lr.RequestURL) {
			to, err := h.RejectLogin(ctx, challenge, Rejection{Error: "login_required", Description: "The user must sign in again."})
			if err != nil {
				return "", challengeErr(err)
			}
			return to, nil
		}
		return "", ErrReauth
	}
	if to, err := s.applyCA(ctx, h, challenge, lr, sess); to != "" || err != nil {
		return to, err
	}
	amr := slices.Clone(sess.Methods)
	acr := "1"
	if slices.Contains(amr, MethodCertificate) {
		// RFC 8176: a key held by hardware, unlocked by its PIN.
		amr = append(amr, "hwk", "pin")
	}
	if strongMethod(amr) {
		amr = append(amr, "mfa")
		acr = "2"
	}
	remember := int64(time.Until(sess.ExpiresAt).Seconds())
	to, err := h.AcceptLogin(ctx, challenge, LoginAccept{
		Subject: sess.UserID, Remember: remember > 60, RememberFor: max(remember, 0), ACR: acr, AMR: amr,
	})
	if err != nil {
		return "", challengeErr(err)
	}
	if _, err := s.pool.Exec(ctx, `
UPDATE user_sessions SET hydra_sid = CASE WHEN $2 <> '' THEN $2 ELSE hydra_sid END,
       apps = CASE WHEN $3 = ANY(apps) THEN apps ELSE array_append(apps, $3) END
WHERE id = $1`, sess.ID, lr.SessionID, lr.Client.ClientID); err != nil {
		s.log.Warn("sso: record application sign-in", "err", err)
	}
	return to, nil
}

// applyCA applies the conditional access rules of an application to a
// signed-in session: a refusal, a smart card to use, or a second factor
// to give first (the session goes back to the mfa or enroll stage, and
// the sign-in page answers the request again once it is done). A silent
// request goes back to the application instead. Nothing to do: "", nil.
func (s *Service) applyCA(ctx context.Context, h *Admin, challenge string, lr LoginRequest, sess *UserSession) (string, error) {
	u, err := s.dir.User(ctx, sess.UserID)
	if err != nil {
		return "", fmt.Errorf("load user: %w", err)
	}
	d, err := s.evaluateCA(ctx, s.caRequestFor(ctx, u, lr.Client.ClientID, *sess))
	if err != nil {
		return "", err
	}
	reason, cerr := d.failure()
	if cerr == nil && !d.needMFA {
		s.caPending.put(caKey(lr.SessionID, lr.Client.ClientID), d.results, s.now())
		return "", nil
	}
	if cerr == nil {
		reason = "ca_mfa_required"
	}
	s.recordAppAccess(ctx, u, s.appInfo(ctx, lr.Client.ClientID), audit.Failure, reason, d.results)
	if silent(lr.RequestURL) {
		if errors.Is(cerr, ErrCABlocked) {
			return refuseSilent(ctx, h.RejectLogin, challenge)
		}
		to, err := h.RejectLogin(ctx, challenge, Rejection{Error: "interaction_required", Description: "The user must sign in again with a stronger method."})
		if err != nil {
			return "", challengeErr(err)
		}
		return to, nil
	}
	if cerr != nil {
		return "", cerr
	}
	mfa, err := s.MFA(ctx, u.GUID)
	if err != nil {
		return "", err
	}
	stage := StageEnroll
	if mfa.TOTP {
		stage = StageMFA
	}
	if err := s.setStage(ctx, sess, stage, ""); err != nil {
		return "", err
	}
	return "", ErrStepUp
}

// SilentParam marks an authorization request that came with prompt=none
// and was let through to the sign-in page because the user is signed in
// to LibreDS (see silentAuth in the API): a refusal must then go back to
// the application, which shows nothing to the user.
const SilentParam = "libreds_silent"

func silent(requestURL string) bool {
	u, err := url.Parse(requestURL)
	return err == nil && u.Query().Get(SilentParam) == "1"
}

// refuseSilent rejects a silent request with access_denied and returns
// where to send the browser: back to the application.
func refuseSilent(ctx context.Context, reject func(context.Context, string, Rejection) (string, error), challenge string) (string, error) {
	to, err := reject(ctx, challenge, Rejection{Error: "access_denied", Description: "The user may not use this application."})
	if err != nil {
		return "", challengeErr(err)
	}
	return to, nil
}

// allowed checks that a user may sign in to an application.
func (s *Service) allowed(ctx context.Context, clientID, userID string) (Client, error) {
	c, err := s.Client(ctx, clientID)
	if errors.Is(err, ErrNotFound) {
		return Client{}, ErrAppNotAllowed
	}
	if err != nil {
		return Client{}, err
	}
	if !c.Enabled || c.Kind == KindService {
		return c, ErrAppNotAllowed
	}
	u, err := s.dir.User(ctx, userID)
	if err != nil {
		return c, fmt.Errorf("load user: %w", err)
	}
	if svc, err := s.IsServiceAccount(ctx, u); err != nil {
		return c, err
	} else if svc {
		return c, fmt.Errorf("%w: %w", ErrAppNotAllowed, ErrServiceAccount)
	}
	if len(c.AllowedGroups) == 0 {
		return c, nil
	}
	groups, err := s.dir.UserGroups(ctx, u)
	if err != nil {
		return c, fmt.Errorf("load groups: %w", err)
	}
	for _, g := range groups {
		if slices.Contains(c.AllowedGroups, strings.ToLower(g.GUID)) {
			return c, nil
		}
	}
	return c, ErrAppNotAllowed
}

// consentRemember is how long Hydra keeps an accepted consent (30 days,
// like refresh tokens); signing out everywhere or a departure revoke it
// sooner, and access is checked again at each sign-in anyway.
const consentRemember = 30 * 24 * 3600

// Consent answers an application's consent request: the user's claims
// go in the tokens. Applications are declared by administrators, so the
// user is never asked to consent.
func (s *Service) Consent(ctx context.Context, challenge string) (string, AppInfo, error) {
	h, err := s.hydra()
	if err != nil {
		return "", AppInfo{}, err
	}
	cr, err := h.ConsentRequest(ctx, challenge)
	if err != nil {
		return "", AppInfo{}, challengeErr(err)
	}
	app := s.appInfo(ctx, cr.Client.ClientID)
	client, err := s.allowed(ctx, cr.Client.ClientID, cr.Subject)
	if err != nil {
		s.recordAppRefusal(ctx, cr.Subject, app, err)
	}
	if errors.Is(err, ErrAppNotAllowed) && silent(cr.RequestURL) {
		to, err := refuseSilent(ctx, h.RejectConsent, challenge)
		return to, app, err
	}
	if err != nil {
		return "", app, err
	}
	u, err := s.dir.User(ctx, cr.Subject)
	if err != nil {
		return "", app, fmt.Errorf("load user: %w", err)
	}
	if !usable(u, s.now()) {
		if silent(cr.RequestURL) {
			to, err := refuseSilent(ctx, h.RejectConsent, challenge)
			return to, app, err
		}
		return "", app, ErrAccountDisabled
	}
	var scopes []string
	for _, sc := range cr.RequestedScope {
		if slices.Contains(supportedScopes, sc) && !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	claims, err := s.Claims(ctx, client, u, scopes)
	if err != nil {
		return "", app, err
	}
	// Remembered so that a silent sign-in (prompt=none) works: Hydra
	// still sends every consent here (skip), so access and claims are
	// checked again each time.
	to, err := h.AcceptConsent(ctx, challenge, ConsentAccept{
		GrantScope: scopes, GrantAudience: []string{},
		Remember: true, RememberFor: consentRemember,
		Session: ConsentSession{IDToken: claims},
	})
	if err != nil {
		return "", app, challengeErr(err)
	}
	s.TouchClient(ctx, cr.Client.ClientID)
	s.recordAppAccess(ctx, u, app, audit.Success, "", s.caPending.take(caKey(cr.LoginSessionID, cr.Client.ClientID)))
	return to, app, nil
}

// Claims returns the claims of a user for the granted scopes. The
// "groups" claim follows the application's choice (Client.GroupsClaim):
// when it asks for the scope, always, or always with its allowed groups
// only.
func (s *Service) Claims(ctx context.Context, c Client, u directory.User, scopes []string) (map[string]any, error) {
	claims := map[string]any{}
	if slices.Contains(scopes, "profile") {
		name := u.DisplayName
		if name == "" {
			name = strings.TrimSpace(u.GivenName + " " + u.FamilyName)
		}
		claims["name"] = name
		claims["given_name"] = u.GivenName
		claims["family_name"] = u.FamilyName
		claims["preferred_username"] = u.Login
		if u.UPN != "" {
			claims["upn"] = u.UPN
		}
	}
	if slices.Contains(scopes, "email") && u.Mail != "" {
		claims["email"] = u.Mail
		// Addresses are set by administrators in the directory.
		claims["email_verified"] = true
	}
	if c.GroupsClaim == GroupsAlways || c.GroupsClaim == GroupsAllowed || slices.Contains(scopes, "groups") {
		gs, err := s.dir.UserGroups(ctx, u)
		if err != nil {
			return nil, fmt.Errorf("load groups: %w", err)
		}
		names := make([]string, 0, len(gs))
		for _, g := range gs {
			if c.GroupsClaim == GroupsAllowed && !slices.Contains(c.AllowedGroups, strings.ToLower(g.GUID)) {
				continue
			}
			names = append(names, g.Name)
		}
		slices.Sort(names)
		claims["groups"] = names
	}
	return claims, nil
}

// ErrLogoutConfirm is returned for a logout request that did not come
// from an application with an ID token (any page can send a browser to
// the logout address): the user confirms it first.
var ErrLogoutConfirm = errors.New("sso: confirm the logout")

// Logout answers an application's logout request: the LibreDS session
// of this browser ends too. A request without an ID token hint ends a
// session only once confirmed.
func (s *Service) Logout(ctx context.Context, challenge string, sess *UserSession, confirmed bool) (string, error) {
	h, err := s.hydra()
	if err != nil {
		return "", err
	}
	lr, err := h.LogoutRequest(ctx, challenge)
	if err != nil {
		return "", challengeErr(err)
	}
	if !lr.RPInitiated && !confirmed && (sess != nil || lr.SessionID != "") {
		return "", ErrLogoutConfirm
	}
	// The SAML applications of the sessions that end are logged out too,
	// before the browser goes back where the application asked: noted
	// before the sessions (and their participants) go.
	var ending []string
	if sess != nil {
		ending = append(ending, sess.ID)
	}
	if lr.SessionID != "" {
		rows, err := s.pool.Query(ctx, `SELECT id FROM user_sessions WHERE hydra_sid = $1`, lr.SessionID)
		if err != nil {
			return "", fmt.Errorf("find user sessions: %w", err)
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return "", fmt.Errorf("find user sessions: %w", err)
		}
		ending = append(ending, ids...)
	}
	participants, err := s.participantsOf(ctx, ending, true)
	if err != nil {
		// The sessions end all the same.
		s.log.Warn("sso: prepare saml logout", "err", err)
	}
	if lr.SessionID != "" {
		if _, err := s.pool.Exec(ctx, `DELETE FROM user_sessions WHERE hydra_sid = $1`, lr.SessionID); err != nil {
			return "", fmt.Errorf("end user session: %w", err)
		}
	}
	if sess != nil {
		if _, err := s.pool.Exec(ctx, `DELETE FROM user_sessions WHERE id = $1`, sess.ID); err != nil {
			return "", fmt.Errorf("end user session: %w", err)
		}
	}
	to, err := h.AcceptLogout(ctx, challenge)
	if err != nil {
		return "", challengeErr(err)
	}
	samlLogout, err := s.storeSAMLLogout(ctx, participants, to)
	if err != nil {
		s.log.Warn("sso: prepare saml logout", "err", err)
	}
	if samlLogout != "" {
		return samlLogout, nil
	}
	return to, nil
}

// MyApp is an application listed in Mon espace.
type MyApp struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

// UserApps lists the enabled applications a user may open.
func (s *Service) UserApps(ctx context.Context, u directory.User) ([]MyApp, error) {
	all, err := s.Clients(ctx)
	if err != nil {
		return nil, err
	}
	var groups []string
	loaded := false
	out := []MyApp{}
	for _, c := range all {
		if !c.Enabled || c.Kind == KindService || c.LaunchURL() == "" {
			continue
		}
		if len(c.AllowedGroups) > 0 {
			if !loaded {
				gs, err := s.dir.UserGroups(ctx, u)
				if err != nil {
					return nil, fmt.Errorf("load groups: %w", err)
				}
				for _, g := range gs {
					groups = append(groups, strings.ToLower(g.GUID))
				}
				loaded = true
			}
			if !slices.ContainsFunc(c.AllowedGroups, func(g string) bool { return slices.Contains(groups, g) }) {
				continue
			}
		}
		out = append(out, MyApp{ID: c.ID, Name: c.Name, URL: c.LaunchURL()})
	}
	return out, nil
}
