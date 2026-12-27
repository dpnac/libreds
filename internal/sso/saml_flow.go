package sso

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/crewjam/saml"
	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// samlRequestTTL is how long an authentication request waits for the
// user to sign in.
const samlRequestTTL = 15 * time.Minute

// samlLogoutTTL is how long a logout of the SAML applications may wait
// for the browser.
const samlLogoutTTL = 15 * time.Minute

// Errors of the SAML flow.
var (
	// ErrSAMLRequest: the message of the application is not valid.
	ErrSAMLRequest = errors.New("sso: invalid SAML request")
	// ErrSAMLNameID: the account lacks the value the application asks as
	// NameID (an e-mail address, a UPN).
	ErrSAMLNameID = errors.New("sso: the account has no value for the NameID of the application")
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// samlRequest is an authentication request waiting for its answer.
type samlRequest struct {
	ID         string
	ClientID   string
	Request    []byte
	RelayState string
	ACSURL     string
	ForceAuthn bool
	Passive    bool
	SessionID  *string
	Response   *string
	CreatedAt  time.Time
}

const samlRequestCols = `id, client_id, request, relay_state, acs_url, force_authn, passive, session_id, response, created_at`

func scanSAMLRequest(row pgx.Row) (samlRequest, error) {
	var q samlRequest
	err := row.Scan(&q.ID, &q.ClientID, &q.Request, &q.RelayState, &q.ACSURL, &q.ForceAuthn, &q.Passive, &q.SessionID, &q.Response, &q.CreatedAt)
	return q, err //nolint:wrapcheck // wrapped by callers.
}

func (s *Service) samlRequest(ctx context.Context, id string) (samlRequest, error) {
	q, err := scanSAMLRequest(s.pool.QueryRow(ctx, `SELECT `+samlRequestCols+` FROM saml_requests WHERE id = $1 AND expires_at > now()`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return q, ErrChallenge
	}
	if err != nil {
		return q, fmt.Errorf("load saml request: %w", err)
	}
	return q, nil
}

func (s *Service) storeSAMLRequest(ctx context.Context, q samlRequest) (string, error) {
	q.ID = randomToken(32)
	if q.Request == nil {
		q.Request = []byte{}
	}
	if _, err := s.pool.Exec(ctx, `
INSERT INTO saml_requests (id, client_id, request, relay_state, acs_url, force_authn, passive, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, now() + $8 * interval '1 second')`,
		q.ID, q.ClientID, q.Request, q.RelayState, q.ACSURL, q.ForceAuthn, q.Passive, int(samlRequestTTL.Seconds())); err != nil {
		return "", fmt.Errorf("store saml request: %w", err)
	}
	return q.ID, nil
}

// SAMLArrive checks an authentication request of an application (GET or
// POST to SAMLSSOPath) and keeps it; the browser then goes to
// SAMLContinuePath + the returned ID.
func (s *Service) SAMLArrive(r *http.Request) (string, error) {
	ctx := r.Context()
	idp, err := s.samlIdP(ctx)
	if err != nil {
		return "", err
	}
	req, err := saml.NewIdpAuthnRequest(idp, r)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSAMLRequest, err)
	}
	if err := req.Validate(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrSAMLRequest, err)
	}
	if req.Request.Subject != nil {
		return "", fmt.Errorf("%w: requests naming a subject are not supported", ErrSAMLRequest)
	}
	if req.ACSEndpoint == nil || req.ACSEndpoint.Binding != saml.HTTPPostBinding {
		return "", fmt.Errorf("%w: no HTTP-POST assertion consumer service", ErrSAMLRequest)
	}
	c, err := s.samlClientByEntity(ctx, req.ServiceProviderMetadata.EntityID)
	if err != nil {
		return "", err
	}
	return s.storeSAMLRequest(ctx, samlRequest{
		ClientID: c.ID, Request: req.RequestBuffer, RelayState: req.RelayState, ACSURL: req.ACSEndpoint.Location,
		ForceAuthn: req.Request.ForceAuthn != nil && *req.Request.ForceAuthn,
		Passive:    req.Request.IsPassive != nil && *req.Request.IsPassive,
	})
}

// SAMLLaunch starts a sign-in to a SAML application from LibreDS
// (IdP-initiated): the response goes to its default assertion consumer
// service, without relay state.
func (s *Service) SAMLLaunch(ctx context.Context, clientID string) (string, error) {
	if _, err := s.enabled(ctx); err != nil {
		return "", err
	}
	c, err := s.Client(ctx, clientID)
	if err != nil {
		return "", err
	}
	if c.Kind != KindSAML || !c.Enabled || len(c.RedirectURIs) == 0 {
		return "", ErrNotFound
	}
	return s.storeSAMLRequest(ctx, samlRequest{ClientID: c.ID, ACSURL: c.RedirectURIs[0]})
}

// SAMLRequestInfo names the application of a pending request.
func (s *Service) SAMLRequestInfo(ctx context.Context, id string) (AppInfo, error) {
	q, err := s.samlRequest(ctx, id)
	if err != nil {
		return AppInfo{}, err
	}
	return s.appInfo(ctx, q.ClientID), nil
}

// appCA applies the conditional access rules of an application to a
// signed-in session, as applyCA does for OpenID Connect: the results to
// record, or a refusal, or ErrStepUp once the session went back to the
// second factor stage.
func (s *Service) appCA(ctx context.Context, u directory.User, app string, sess *UserSession) ([]CAResult, error) {
	d, err := s.evaluateCA(ctx, s.caRequestFor(ctx, u, app, *sess))
	if err != nil {
		return nil, err
	}
	reason, cerr := d.failure()
	if cerr == nil && !d.needMFA {
		return d.results, nil
	}
	if cerr == nil {
		reason = "ca_mfa_required"
	}
	s.recordAppAccess(ctx, u, s.appInfo(ctx, app), audit.Failure, reason, d.results)
	if cerr != nil {
		return nil, cerr
	}
	mfa, err := s.MFA(ctx, u.GUID)
	if err != nil {
		return nil, err
	}
	stage := StageEnroll
	if mfa.TOTP {
		stage = StageMFA
	}
	if err := s.setStage(ctx, sess, stage, ""); err != nil {
		return nil, err
	}
	return nil, ErrStepUp
}

// AcceptSAML answers a pending request for a signed-in session: access
// and conditional access are checked as for OpenID Connect, then the
// signed response is kept for the browser, which fetches it at
// SAMLContinuePath + id. r is the browser's request (its address goes in
// the assertion).
func (s *Service) AcceptSAML(ctx context.Context, r *http.Request, id string, sess *UserSession) error {
	if sess.Stage != StageFull {
		return ErrStage
	}
	q, err := s.samlRequest(ctx, id)
	if err != nil {
		return err
	}
	c, err := s.allowed(ctx, q.ClientID, sess.UserID)
	if err != nil {
		s.recordAppRefusal(ctx, sess.UserID, s.appInfo(ctx, q.ClientID), err)
		return err
	}
	if c.Kind != KindSAML || c.SAML == nil {
		return ErrChallenge
	}
	// ForceAuthn: a session opened before the request does not answer it.
	if q.ForceAuthn && sess.CreatedAt.Before(q.CreatedAt) {
		return ErrReauth
	}
	u, err := s.dir.User(ctx, sess.UserID)
	if err != nil {
		return fmt.Errorf("load user: %w", err)
	}
	results, err := s.appCA(ctx, u, c.ID, sess)
	if err != nil {
		return err
	}
	session, err := s.samlSession(ctx, c, u, *sess)
	if err != nil {
		s.recordAppAccess(ctx, u, AppInfo{ID: c.ID, Name: c.Name}, audit.Failure, "saml_name_id", results)
		return err
	}
	form, err := s.samlResponse(ctx, r, q, c, func(req *saml.IdpAuthnRequest) error {
		return saml.DefaultAssertionMaker{}.MakeAssertion(req, session)
	})
	if err != nil {
		return err
	}
	b, err := json.Marshal(form)
	if err != nil {
		return fmt.Errorf("encode saml response: %w", err)
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
INSERT INTO saml_participants (session_id, client_id, entity_id, name_id, name_id_format, session_index)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (session_id, entity_id) DO UPDATE SET client_id = $2, name_id = $4, name_id_format = $5, session_index = $6`,
			sess.ID, c.ID, c.SAML.EntityID, session.NameID, session.NameIDFormat, session.Index); err != nil {
			return fmt.Errorf("record saml participant: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE user_sessions SET apps = CASE WHEN $2 = ANY(apps) THEN apps ELSE array_append(apps, $2) END WHERE id = $1`, sess.ID, c.ID); err != nil {
			return fmt.Errorf("record application sign-in: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE saml_requests SET session_id = $2, response = $3 WHERE id = $1`, id, sess.ID, string(b)); err != nil {
			return fmt.Errorf("store saml response: %w", err)
		}
		return nil
	})
	if err != nil {
		return err //nolint:wrapcheck // wrapped above.
	}
	s.TouchClient(ctx, c.ID)
	s.recordAppAccess(ctx, u, AppInfo{ID: c.ID, Name: c.Name}, audit.Success, "", results)
	return nil
}

// SAMLForm is what the browser posts to the application.
type SAMLForm struct {
	URL          string `json:"url"`
	SAMLResponse string `json:"saml_response"`
	RelayState   string `json:"relay_state"`
}

// SAMLContinue answers the browser at SAMLContinuePath + id: the form to
// post to the application, or, when the request cannot be answered yet,
// where to send the browser (the sign-in page, which shows why). sess is
// the browser's session, nil when it has none.
func (s *Service) SAMLContinue(ctx context.Context, r *http.Request, id string, sess *UserSession) (*SAMLForm, string, error) {
	q, err := s.samlRequest(ctx, id)
	if err != nil {
		return nil, "", err
	}
	signIn := "/connexion?saml=" + id
	if q.Response == nil && sess != nil && sess.Stage == StageFull {
		if err := s.AcceptSAML(ctx, r, id, sess); err != nil {
			if q.Passive {
				return s.samlNoPassive(ctx, r, q)
			}
			return nil, signIn, nil //nolint:nilerr // the sign-in page asks again and shows the error.
		}
		if q, err = s.samlRequest(ctx, id); err != nil {
			return nil, "", err
		}
	}
	if q.Response == nil || sess == nil || q.SessionID == nil || *q.SessionID != sess.ID {
		if q.Passive {
			return s.samlNoPassive(ctx, r, q)
		}
		return nil, signIn, nil
	}
	var form SAMLForm
	if err := json.Unmarshal([]byte(*q.Response), &form); err != nil {
		return nil, "", fmt.Errorf("decode saml response: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM saml_requests WHERE id = $1`, id); err != nil {
		return nil, "", fmt.Errorf("forget saml request: %w", err)
	}
	return &form, "", nil
}

// samlNoPassive answers a passive request (IsPassive) that cannot be
// answered without the user: a NoPassive error goes back to the
// application.
func (s *Service) samlNoPassive(ctx context.Context, r *http.Request, q samlRequest) (*SAMLForm, string, error) {
	c, err := s.Client(ctx, q.ClientID)
	if err != nil {
		return nil, "", err
	}
	if c.SAML == nil {
		return nil, "", ErrChallenge
	}
	form, err := s.samlResponse(ctx, r, q, c, func(req *saml.IdpAuthnRequest) error {
		return req.MakeErrorResponse(saml.StatusResponder, saml.StatusNoPassive, "")
	})
	if err != nil {
		return nil, "", err
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM saml_requests WHERE id = $1`, q.ID); err != nil {
		return nil, "", fmt.Errorf("forget saml request: %w", err)
	}
	return &form, "", nil
}

// samlResponse builds the signed response to a request: make fills the
// assertion (or an error status) of the request rebuilt from what was
// kept when it arrived. Its signature and its times were checked then;
// the response gets the times of now.
func (s *Service) samlResponse(ctx context.Context, r *http.Request, q samlRequest, c Client, fill func(*saml.IdpAuthnRequest) error) (SAMLForm, error) {
	idp, err := s.samlIdP(ctx)
	if err != nil {
		return SAMLForm{}, err
	}
	switch c.SAML.Signing {
	case SigningAssertion:
		idp.ResponseSigning = saml.SignAssertionOnly
	case SigningResponse:
		idp.ResponseSigning = saml.SignResponseOnly
	default:
		idp.ResponseSigning = saml.SignResponseAndAssertion
	}
	md, err := spMetadata(c)
	if err != nil {
		return SAMLForm{}, err
	}
	// The address in the assertion is the browser's, not a proxy's.
	hr := r.Clone(ctx)
	if ip := audit.ActorFrom(ctx).IP; ip != "" {
		hr.RemoteAddr = net.JoinHostPort(ip, "0")
	}
	req := &saml.IdpAuthnRequest{
		IDP: idp, HTTPRequest: hr, RelayState: q.RelayState, RequestBuffer: q.Request, Now: s.now(),
		ServiceProviderMetadata: md, SPSSODescriptor: &md.SPSSODescriptors[0],
	}
	if len(q.Request) > 0 {
		if err := xml.Unmarshal(q.Request, &req.Request); err != nil { //nolint:gosec // checked (xmlroundtrip) when it arrived.
			return SAMLForm{}, fmt.Errorf("%w: %w", ErrSAMLRequest, err)
		}
	}
	for i := range md.SPSSODescriptors[0].AssertionConsumerServices {
		if acs := &md.SPSSODescriptors[0].AssertionConsumerServices[i]; acs.Location == q.ACSURL {
			req.ACSEndpoint = acs
		}
	}
	if req.ACSEndpoint == nil {
		// The application's addresses changed since the request.
		return SAMLForm{}, ErrChallenge
	}
	if err := fill(req); err != nil {
		return SAMLForm{}, fmt.Errorf("make saml response: %w", err)
	}
	form, err := req.PostBinding()
	if err != nil {
		return SAMLForm{}, fmt.Errorf("make saml response: %w", err)
	}
	return SAMLForm{URL: form.URL, SAMLResponse: form.SAMLResponse, RelayState: form.RelayState}, nil
}

// SAML attribute names.
const (
	claimsNS      = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/"
	formatURI     = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
	formatBasic   = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
	classPassword = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport" //nolint:gosec // a class name, not a credential.
	classX509     = "urn:oasis:names:tc:SAML:2.0:ac:classes:X509"
	classKerberos = "urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos"
)

// samlAttr names one attribute in each naming scheme.
type samlAttr struct {
	basic, oid, friendly, claim string
}

var (
	attrLogin       = samlAttr{"uid", "urn:oid:0.9.2342.19200300.100.1.1", "uid", claimsNS + "name"}
	attrMail        = samlAttr{"mail", "urn:oid:0.9.2342.19200300.100.1.3", "mail", claimsNS + "emailaddress"}
	attrGivenName   = samlAttr{"givenName", "urn:oid:2.5.4.42", "givenName", claimsNS + "givenname"}
	attrSurname     = samlAttr{"sn", "urn:oid:2.5.4.4", "sn", claimsNS + "surname"}
	attrDisplayName = samlAttr{"displayName", "urn:oid:2.16.840.1.113730.3.1.241", "displayName", "http://schemas.microsoft.com/identity/claims/displayname"}
	attrUPN         = samlAttr{"upn", "urn:oid:1.3.6.1.4.1.5923.1.1.1.6", "eduPersonPrincipalName", claimsNS + "upn"}
	attrGroups      = samlAttr{"groups", "urn:oid:1.3.6.1.4.1.5923.1.5.1.1", "isMemberOf", "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"}
)

// sessionIndex is the SessionIndex of a session in the assertions: it
// names the session without telling its ID.
func sessionIndex(sessionID string) string {
	sum := sha256.Sum256([]byte("libreds-saml-session:" + sessionID))
	return "_" + fmt.Sprintf("%x", sum[:20])
}

// samlSession is what the assertion says of a signed-in user.
func (s *Service) samlSession(ctx context.Context, c Client, u directory.User, sess UserSession) (*saml.Session, error) {
	out := &saml.Session{
		ID: sess.ID, CreateTime: sess.CreatedAt, ExpireTime: sess.ExpiresAt, Index: sessionIndex(sess.ID),
		AuthnContextClassRef: classPassword,
	}
	switch {
	case slices.Contains(sess.Methods, MethodCertificate):
		out.AuthnContextClassRef = classX509
	case slices.Contains(sess.Methods, MethodKerberos) && !slices.Contains(sess.Methods, MethodPassword):
		out.AuthnContextClassRef = classKerberos
	}
	switch c.SAML.NameID {
	case NameIDPersistent:
		out.NameID, out.NameIDFormat = strings.ToLower(u.GUID), string(saml.PersistentNameIDFormat)
	case NameIDLogin:
		out.NameID, out.NameIDFormat = u.Login, string(saml.UnspecifiedNameIDFormat)
	case NameIDUPN:
		out.NameID, out.NameIDFormat = u.UPN, string(saml.UnspecifiedNameIDFormat)
	default:
		out.NameID, out.NameIDFormat = u.Mail, string(saml.EmailAddressNameIDFormat)
	}
	if out.NameID == "" {
		return nil, ErrSAMLNameID
	}
	name := u.DisplayName
	if name == "" {
		name = strings.TrimSpace(u.GivenName + " " + u.FamilyName)
	}
	add := func(a samlAttr, values ...string) {
		var vs []saml.AttributeValue
		for _, v := range values {
			if v != "" {
				vs = append(vs, saml.AttributeValue{Type: "xs:string", Value: v})
			}
		}
		if len(vs) == 0 {
			return
		}
		attr := saml.Attribute{Values: vs}
		switch c.SAML.Attributes {
		case AttributesOID:
			attr.Name, attr.FriendlyName, attr.NameFormat = a.oid, a.friendly, formatURI
		case AttributesClaims:
			attr.Name = a.claim
		default:
			attr.Name, attr.NameFormat = a.basic, formatBasic
		}
		out.CustomAttributes = append(out.CustomAttributes, attr)
	}
	add(attrLogin, u.Login)
	add(attrMail, u.Mail)
	add(attrGivenName, u.GivenName)
	add(attrSurname, u.FamilyName)
	add(attrDisplayName, name)
	add(attrUPN, u.UPN)
	if c.GroupsClaim == GroupsAlways || c.GroupsClaim == GroupsAllowed {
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
		add(attrGroups, names...)
	}
	return out, nil
}

// ------------------------------------------------------------ logout

// samlSessions is the session side of the identity provider: the
// applications each session signed in to, and the end of sessions asked
// by an application (single logout).
type samlSessions struct{ s *Service }

// GetSession implements saml.SessionProvider. LibreDS answers requests
// itself (SAMLArrive, AcceptSAML): the library never asks.
func (samlSessions) GetSession(w http.ResponseWriter, _ *http.Request, _ *saml.IdpAuthnRequest) *saml.Session {
	http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
	return nil
}

// AddSessionParticipant implements saml.SessionParticipantTracker;
// AcceptSAML records the participants itself.
func (samlSessions) AddSessionParticipant(*http.Request, *saml.Session, saml.SessionParticipant) error {
	return nil
}

type samlCtxKey int

const (
	// logoutParticipantsKey: the participants of an ended session, for
	// StartLogout.
	logoutParticipantsKey samlCtxKey = iota
	// sloHintKey: who a logout request names (entity ID, NameID).
	sloHintKey
)

// logoutSessionID names, for the library, the ended session whose
// participants are in the request context.
const logoutSessionID = "libreds-ended-session"

type sloHint struct{ entityID, nameID string }

// SessionParticipants implements saml.SessionParticipantTracker.
func (p samlSessions) SessionParticipants(r *http.Request, match func(*saml.Session) bool) ([]saml.SessionParticipant, error) {
	ctx := r.Context()
	if ps, ok := ctx.Value(logoutParticipantsKey).([]saml.SessionParticipant); ok {
		if match(&saml.Session{ID: logoutSessionID}) {
			return ps, nil
		}
		return nil, nil
	}
	hint, ok := ctx.Value(sloHintKey).(sloHint)
	if !ok {
		return nil, nil
	}
	ids, err := p.s.matchingSessions(ctx, hint.entityID, hint.nameID, match)
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	return p.s.participantsOf(ctx, ids, false)
}

// InvalidateSession implements saml.SessionInvalidator: the sessions the
// application's logout request names end.
func (p samlSessions) InvalidateSession(_ http.ResponseWriter, r *http.Request, req *saml.IdpLogoutRequest) error {
	if req.Request.NameID == nil {
		return nil
	}
	ctx := r.Context()
	ids, err := p.s.matchingSessions(ctx, req.ServiceProviderMetadata.EntityID, req.Request.NameID.Value, req.MatchesSession)
	if err != nil {
		return err
	}
	for _, id := range ids {
		var sid, userID, login string
		err := p.s.pool.QueryRow(ctx, `DELETE FROM user_sessions WHERE id = $1 RETURNING hydra_sid, user_id::text, user_login`, id).Scan(&sid, &userID, &login)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("end user session: %w", err)
		}
		p.s.revokeHydraSession(ctx, sid)
		p.s.recordUserEvent(ctx, directory.User{GUID: userID, Login: login}, audit.Entry{
			Action: "sso.saml_logout", TargetType: "user", TargetID: userID, TargetName: login,
			Details: map[string]any{"app": p.s.appInfo(ctx, clientOfEntity(ctx, p.s, req.ServiceProviderMetadata.EntityID)).Name},
		})
	}
	return nil
}

func clientOfEntity(ctx context.Context, s *Service, entityID string) string {
	c, err := s.samlClientByEntity(ctx, entityID)
	if err != nil {
		return entityID
	}
	return c.ID
}

// matchingSessions returns the sessions in which the application
// entityID was told nameID, that match selects.
func (s *Service) matchingSessions(ctx context.Context, entityID, nameID string, match func(*saml.Session) bool) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
SELECT session_id, name_id, name_id_format, session_index FROM saml_participants WHERE entity_id = $1 AND name_id = $2`, entityID, nameID)
	if err != nil {
		return nil, fmt.Errorf("find saml sessions: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var ss saml.Session
		if err := rows.Scan(&ss.ID, &ss.NameID, &ss.NameIDFormat, &ss.Index); err != nil {
			return nil, fmt.Errorf("find saml sessions: %w", err)
		}
		if match(&ss) {
			ids = append(ids, ss.ID)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("find saml sessions: %w", err)
	}
	return ids, nil
}

// participantsOf returns the applications sessions signed in to; with
// sloOnly, those with a single logout service only.
func (s *Service) participantsOf(ctx context.Context, ids []string, sloOnly bool) ([]saml.SessionParticipant, error) {
	rows, err := s.pool.Query(ctx, `
SELECT p.entity_id, p.name_id, p.name_id_format, p.session_index
FROM saml_participants p JOIN saml_clients c ON c.entity_id = p.entity_id
WHERE p.session_id = ANY($1) AND (NOT $2 OR c.slo_url <> '')
ORDER BY p.created_at`, ids, sloOnly)
	if err != nil {
		return nil, fmt.Errorf("list saml participants: %w", err)
	}
	defer rows.Close()
	var out []saml.SessionParticipant
	for rows.Next() {
		var p saml.SessionParticipant
		if err := rows.Scan(&p.ServiceProviderID, &p.NameID.Value, &p.NameID.Format, &p.SessionIndex); err != nil {
			return nil, fmt.Errorf("list saml participants: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list saml participants: %w", err)
	}
	return out, nil
}

// samlLogoutFor keeps the SAML applications of sessions about to end
// that have a single logout service, and returns where to send the
// browser to log them out (then to returnURL); "" for none.
func (s *Service) samlLogoutFor(ctx context.Context, ids []string, returnURL string) (string, error) {
	if len(ids) == 0 {
		return "", nil
	}
	ps, err := s.participantsOf(ctx, ids, true)
	if err != nil {
		return "", err
	}
	return s.storeSAMLLogout(ctx, ps, returnURL)
}

// storeSAMLLogout keeps participants to log out, then returnURL, and
// returns where to send the browser; "" for none.
func (s *Service) storeSAMLLogout(ctx context.Context, ps []saml.SessionParticipant, returnURL string) (string, error) {
	if len(ps) == 0 {
		return "", nil
	}
	b, err := json.Marshal(ps)
	if err != nil {
		return "", fmt.Errorf("encode saml participants: %w", err)
	}
	token := randomToken(32)
	sum := sha256.Sum256([]byte(token))
	if _, err := s.pool.Exec(ctx, `
INSERT INTO saml_logouts (token_hash, participants, return_url, expires_at) VALUES ($1, $2, $3, now() + $4 * interval '1 second')`,
		sum[:], b, returnURL, int(samlLogoutTTL.Seconds())); err != nil {
		return "", fmt.Errorf("store saml logout: %w", err)
	}
	return SAMLLogoutPath + "?t=" + token, nil
}

// SignOut ends a session (Mon espace) and returns where to send the
// browser to log out of its SAML applications, "" if none.
func (s *Service) SignOut(ctx context.Context, sess UserSession) (string, error) {
	to, err := s.samlLogoutFor(ctx, []string{sess.ID}, "/connexion")
	if err != nil {
		// The session ends all the same.
		s.log.Warn("sso: prepare saml logout", "err", err)
	}
	if err := s.EndSession(ctx, sess); err != nil {
		return "", err
	}
	return to, nil
}

// StartSAMLLogout logs the browser out of the SAML applications kept by
// samlLogoutFor (token), one at a time, then sends it on. An unknown or
// used token goes to the sign-in page.
func (s *Service) StartSAMLLogout(w http.ResponseWriter, r *http.Request, token string) {
	ctx := r.Context()
	sum := sha256.Sum256([]byte(token))
	var raw []byte
	var returnURL string
	err := s.pool.QueryRow(ctx, `DELETE FROM saml_logouts WHERE token_hash = $1 AND expires_at > now() RETURNING participants, return_url`, sum[:]).Scan(&raw, &returnURL)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			s.log.Warn("sso: load saml logout", "err", err)
		}
		http.Redirect(w, r, "/connexion", http.StatusSeeOther)
		return
	}
	var ps []saml.SessionParticipant
	if err := json.Unmarshal(raw, &ps); err != nil {
		s.log.Warn("sso: decode saml logout", "err", err)
		http.Redirect(w, r, returnURL, http.StatusSeeOther)
		return
	}
	idp, err := s.samlIdP(ctx)
	if err != nil {
		http.Redirect(w, r, returnURL, http.StatusSeeOther)
		return
	}
	r = r.WithContext(context.WithValue(ctx, logoutParticipantsKey, ps))
	idp.StartLogout(w, r, &saml.Session{ID: logoutSessionID}, returnURL)
}

// ServeSAMLSLO is the single logout service: logout requests of the
// applications, and their answers to LibreDS's own.
func (s *Service) ServeSAMLSLO(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	idp, err := s.samlIdP(ctx)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if isSAMLRequest(r) {
		// Who the request names, so that the sessions can be found (the
		// library checks it again).
		if req, err := saml.NewIdpLogoutRequest(idp, r); err == nil {
			if err := req.Validate(); err == nil && req.Request.NameID != nil {
				r = r.WithContext(context.WithValue(ctx, sloHintKey, sloHint{entityID: req.ServiceProviderMetadata.EntityID, nameID: req.Request.NameID.Value}))
			}
		}
	}
	idp.ServeSLO(w, r)
}

// isSAMLRequest tells a request message (SAMLRequest) from a response.
func isSAMLRequest(r *http.Request) bool {
	if r.Method == http.MethodGet {
		return r.URL.Query().Has("SAMLRequest")
	}
	if err := r.ParseForm(); err != nil {
		return false
	}
	return r.PostForm.Has("SAMLRequest")
}

// ServeSAMLMetadata serves the metadata of the identity provider.
func (s *Service) ServeSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	idp, err := s.samlIdP(r.Context())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	idp.ServeMetadata(w, r)
}

// PurgeSAML forgets the requests and logouts that expired.
func (s *Service) PurgeSAML(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM saml_requests WHERE expires_at < now()`); err != nil {
		return fmt.Errorf("purge saml requests: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM saml_logouts WHERE expires_at < now()`); err != nil {
		return fmt.Errorf("purge saml logouts: %w", err)
	}
	return nil
}
