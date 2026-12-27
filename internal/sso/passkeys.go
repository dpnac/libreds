package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/org"
)

// MethodPasskey is a sign-in with a passkey (WebAuthn, the user verified
// by the device: PIN or biometrics). It is a strong method on its own.
const MethodPasskey = "passkey"

// Errors of passkeys.
var (
	ErrPasskeysOff = errors.New("sso: passkeys are turned off")
	// ErrPasskeyFailed: the browser's answer was not accepted (unknown
	// passkey, wrong address, signature, user not verified...).
	ErrPasskeyFailed = errors.New("sso: passkey not accepted")
	// ErrPasskeyExpired: the request (challenge) is unknown, used or
	// expired.
	ErrPasskeyExpired = errors.New("sso: passkey request expired")
	ErrPasskeyExists  = errors.New("sso: this passkey is already registered")
	ErrTooManyKeys    = errors.New("sso: too many passkeys")
	ErrNoPasskey      = errors.New("sso: no passkey")
	// ErrBusy: too many passkey sign-ins in progress.
	ErrBusy = errors.New("sso: too many requests in progress")
)

const (
	// maxPasskeys per user.
	maxPasskeys = 10
	// ceremonyTTL: time to answer the browser's prompt.
	ceremonyTTL = 5 * time.Minute
	// maxPendingLogins caps the passkey sign-ins started and not finished
	// (they need no account).
	maxPendingLogins = 5000
)

// Passkey is a registered passkey (no secret: the public key stays in
// the database).
type Passkey struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	AAGUID string `json:"aaguid"`
	// Synced: the passkey may be copied between devices (password
	// manager, phone account) rather than bound to one key.
	Synced bool   `json:"synced"`
	RPID   string `json:"rp_id"`
	// Usable: it belongs to the current address of the single sign-on
	// (an address change makes the former passkeys useless).
	Usable     bool       `json:"usable"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// PasskeyInfo tells the sign-in page whether passkeys can be used and on
// which address.
type PasskeyInfo struct {
	Enabled bool   `json:"enabled"`
	Origin  string `json:"origin,omitempty"`
}

// passkeyUser is a directory user seen by the WebAuthn library.
type passkeyUser struct {
	u     directory.User
	creds []webauthn.Credential
}

func (p passkeyUser) WebAuthnID() []byte { return userHandle(p.u.GUID) }

func (p passkeyUser) WebAuthnName() string {
	if p.u.UPN != "" {
		return p.u.UPN
	}
	return p.u.Login
}

func (p passkeyUser) WebAuthnDisplayName() string {
	if p.u.DisplayName != "" {
		return p.u.DisplayName
	}
	return p.WebAuthnName()
}

func (p passkeyUser) WebAuthnCredentials() []webauthn.Credential { return p.creds }

// userHandle is the WebAuthn user handle of an account: its objectGUID
// (16 bytes, nothing personal).
func userHandle(guid string) []byte {
	id, err := uuid.Parse(guid)
	if err != nil {
		return []byte(guid)
	}
	return id[:]
}

// PasskeyStatus tells whether passkeys can be used now.
func (s *Service) PasskeyStatus(ctx context.Context) (PasskeyInfo, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return PasskeyInfo{}, err
	}
	if !st.Enabled || !st.Passkeys || st.Issuer == "" {
		return PasskeyInfo{}, nil
	}
	return PasskeyInfo{Enabled: true, Origin: st.Issuer}, nil
}

// relyingParty returns the WebAuthn relying party: the host of the SSO
// address, which is the only origin accepted.
func (s *Service) relyingParty(ctx context.Context) (*webauthn.WebAuthn, error) {
	st, err := s.enabled(ctx)
	if err != nil {
		return nil, err
	}
	if !st.Passkeys {
		return nil, ErrPasskeysOff
	}
	u, err := url.Parse(st.Issuer)
	if err != nil || u.Hostname() == "" {
		return nil, ErrPasskeysOff
	}
	name := "LibreDS"
	if o, err := org.Get(ctx, s.pool); err == nil && o.Name != "" {
		name = o.Name
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  u.Hostname(),
		RPDisplayName:         name,
		RPOrigins:             []string{st.Issuer},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("webauthn relying party: %w", err)
	}
	return wa, nil
}

// credentials returns the passkeys of a user for a relying party.
func (s *Service) credentials(ctx context.Context, userID, rpID string) ([]webauthn.Credential, error) {
	rows, err := s.pool.Query(ctx, `SELECT credential FROM user_passkeys WHERE user_id = $1 AND rp_id = $2 ORDER BY created_at`, userID, rpID)
	if err != nil {
		return nil, fmt.Errorf("load passkeys: %w", err)
	}
	raws, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return nil, fmt.Errorf("load passkeys: %w", err)
	}
	out := make([]webauthn.Credential, 0, len(raws))
	for _, raw := range raws {
		var c webauthn.Credential
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("decode passkey: %w", err)
		}
		out = append(out, c)
	}
	return out, nil
}

// passkeyCount counts the passkeys of a user (every address).
func (s *Service) passkeyCount(ctx context.Context, userID string) (int, error) {
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM user_passkeys WHERE user_id = $1`, userID).Scan(&n); err != nil {
		return 0, fmt.Errorf("count passkeys: %w", err)
	}
	return n, nil
}

// ------------------------------------------------------------ ceremonies

func (s *Service) saveCeremony(ctx context.Context, kind, sessionID, userID string, data *webauthn.SessionData) (string, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return "", fmt.Errorf("encode webauthn session: %w", err)
	}
	id := randomToken(32)
	var sid, uid any
	if sessionID != "" {
		sid = sessionID
	}
	if userID != "" {
		uid = userID
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO webauthn_ceremonies (id, kind, session_id, user_id, data, expires_at) VALUES ($1, $2, $3, $4, $5, $6)`,
		id, kind, sid, uid, b, s.now().Add(ceremonyTTL)); err != nil {
		return "", fmt.Errorf("store webauthn session: %w", err)
	}
	return id, nil
}

// takeCeremony returns a ceremony once: it is removed whatever the
// outcome.
func (s *Service) takeCeremony(ctx context.Context, id, kind, sessionID string) (webauthn.SessionData, string, error) {
	var (
		raw []byte
		uid *string
	)
	err := s.pool.QueryRow(ctx, `
DELETE FROM webauthn_ceremonies WHERE id = $1 AND kind = $2 AND COALESCE(session_id, '') = $3 AND expires_at > $4
RETURNING data, user_id::text`, id, kind, sessionID, s.now()).Scan(&raw, &uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return webauthn.SessionData{}, "", ErrPasskeyExpired
	}
	if err != nil {
		return webauthn.SessionData{}, "", fmt.Errorf("load webauthn session: %w", err)
	}
	var data webauthn.SessionData
	if err := json.Unmarshal(raw, &data); err != nil {
		return webauthn.SessionData{}, "", fmt.Errorf("decode webauthn session: %w", err)
	}
	user := ""
	if uid != nil {
		user = *uid
	}
	return data, user, nil
}

// ------------------------------------------------------------ registration

// PasskeyRegisterBegin starts registering a passkey: during sign-in
// (stage enroll, as the second factor to set up; stage setup, with a
// temporary access pass) or from Mon espace. From Mon espace, a session
// opened without a strong method needs a code of the authenticator app
// when the user has one (current).
func (s *Service) PasskeyRegisterBegin(ctx context.Context, sess UserSession, current string) (string, *protocol.CredentialCreation, error) {
	if sess.Stage != StageEnroll && sess.Stage != StageSetup && sess.Stage != StageFull {
		return "", nil, ErrStage
	}
	wa, err := s.relyingParty(ctx)
	if err != nil {
		return "", nil, err
	}
	u, err := s.SessionUser(ctx, sess)
	if err != nil {
		return "", nil, err
	}
	if sess.Stage == StageFull && !strongMethod(sess.Methods) {
		mfa, err := s.MFA(ctx, u.GUID)
		if err != nil {
			return "", nil, err
		}
		if mfa.TOTP {
			if err := s.ProveCode(ctx, sess, current); err != nil {
				return "", nil, err
			}
		}
	}
	n, err := s.passkeyCount(ctx, u.GUID)
	if err != nil {
		return "", nil, err
	}
	if n >= maxPasskeys {
		return "", nil, ErrTooManyKeys
	}
	creds, err := s.credentials(ctx, u.GUID, wa.Config.RPID)
	if err != nil {
		return "", nil, err
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(creds))
	for i := range creds {
		exclude = append(exclude, creds[i].Descriptor())
	}
	options, data, err := wa.BeginRegistration(passkeyUser{u: u, creds: creds}, webauthn.WithExclusions(exclude))
	if err != nil {
		return "", nil, fmt.Errorf("begin passkey registration: %w", err)
	}
	id, err := s.saveCeremony(ctx, "register", sess.ID, u.GUID, data)
	if err != nil {
		return "", nil, err
	}
	return id, options, nil
}

// cleanPasskeyName checks the name a user gives a passkey.
func cleanPasskeyName(name string) (string, error) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" || utf8.RuneCountInString(name) > 64 {
		return "", FieldErrors{"name": "invalid"}
	}
	return name, nil
}

// PasskeyRegisterFinish checks the browser's answer and keeps the
// passkey. At stage enroll, the sign-in goes on (the passkey is the
// second factor); at stage setup it stays there (the user signs in with
// the new passkey).
func (s *Service) PasskeyRegisterFinish(ctx context.Context, sess *UserSession, ceremony string, response []byte, name string) (Passkey, error) {
	if sess.Stage != StageEnroll && sess.Stage != StageSetup && sess.Stage != StageFull {
		return Passkey{}, ErrStage
	}
	name, err := cleanPasskeyName(name)
	if err != nil {
		return Passkey{}, err
	}
	data, userID, err := s.takeCeremony(ctx, ceremony, "register", sess.ID)
	if err != nil {
		return Passkey{}, err
	}
	wa, err := s.relyingParty(ctx)
	if err != nil {
		return Passkey{}, err
	}
	u, err := s.SessionUser(ctx, *sess)
	if err != nil {
		return Passkey{}, err
	}
	if !strings.EqualFold(userID, u.GUID) {
		return Passkey{}, ErrPasskeyExpired
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		s.log.Info("sso: passkey registration refused", "user", u.Login, "err", passkeyErr(err))
		return Passkey{}, ErrPasskeyFailed
	}
	creds, err := s.credentials(ctx, u.GUID, wa.Config.RPID)
	if err != nil {
		return Passkey{}, err
	}
	cred, err := wa.CreateCredential(passkeyUser{u: u, creds: creds}, data, parsed)
	if err != nil {
		s.log.Info("sso: passkey registration refused", "user", u.Login, "err", passkeyErr(err))
		return Passkey{}, ErrPasskeyFailed
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return Passkey{}, fmt.Errorf("encode passkey: %w", err)
	}
	aaguid := ""
	if len(cred.Authenticator.AAGUID) == 16 && !allZero(cred.Authenticator.AAGUID) {
		if id, err := uuid.FromBytes(cred.Authenticator.AAGUID); err == nil {
			aaguid = id.String()
		}
	}
	var pk Passkey
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var n int
		// One registration at a time per user.
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM user_passkeys WHERE user_id = $1 FOR UPDATE) p`, u.GUID).Scan(&n); err != nil {
			return fmt.Errorf("count passkeys: %w", err)
		}
		if n >= maxPasskeys {
			return ErrTooManyKeys
		}
		row := tx.QueryRow(ctx, `
INSERT INTO user_passkeys (user_id, user_login, credential_id, credential, rp_id, name, aaguid, synced)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING `+passkeyCols, u.GUID, u.Login, cred.ID, raw, wa.Config.RPID, name, aaguid, cred.Flags.BackupEligible)
		if pk, err = scanPasskey(row); err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == "23505" {
				return ErrPasskeyExists
			}
			return fmt.Errorf("store passkey: %w", err)
		}
		pk.Usable = true
		return audit.Record(ctx, tx, audit.Entry{
			Action: "user.passkey.add", TargetType: "user", TargetID: u.GUID, TargetName: u.Login,
			After: map[string]any{"id": pk.ID, "name": pk.Name, "synced": pk.Synced, "aaguid": pk.AAGUID},
		})
	})
	if err != nil {
		return Passkey{}, err //nolint:wrapcheck // wrapped above.
	}
	if sess.Stage == StageEnroll {
		if err := s.advance(ctx, sess, MethodPasskey); err != nil {
			return pk, err
		}
	}
	return pk, nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// passkeyErr gives the reason of a refused WebAuthn answer for the log
// (never shown to the browser).
func passkeyErr(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) {
		if pe.DevInfo != "" {
			return pe.Details + ": " + pe.DevInfo
		}
		return pe.Details
	}
	return err.Error()
}

// ------------------------------------------------------------ sign-in

// PasskeyLoginBegin starts a sign-in with a passkey, without a user name:
// the browser offers the passkeys of this site.
func (s *Service) PasskeyLoginBegin(ctx context.Context) (string, *protocol.CredentialAssertion, error) {
	wa, err := s.relyingParty(ctx)
	if err != nil {
		return "", nil, err
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM webauthn_ceremonies WHERE kind = 'login' AND expires_at > $1`, s.now()).Scan(&n); err != nil {
		return "", nil, fmt.Errorf("count passkey sign-ins: %w", err)
	}
	if n >= maxPendingLogins {
		return "", nil, ErrBusy
	}
	options, data, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return "", nil, fmt.Errorf("begin passkey sign-in: %w", err)
	}
	id, err := s.saveCeremony(ctx, "login", "", "", data)
	if err != nil {
		return "", nil, err
	}
	return id, options, nil
}

// SignInPasskey checks a passkey sign-in and opens a session. The passkey
// verified the user (PIN or biometrics): no second factor is asked.
func (s *Service) SignInPasskey(ctx context.Context, ceremony string, response []byte, ip, ua string) (string, UserSession, error) {
	data, _, err := s.takeCeremony(ctx, ceremony, "login", "")
	if err != nil {
		return "", UserSession{}, err
	}
	wa, err := s.relyingParty(ctx)
	if err != nil {
		return "", UserSession{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		s.log.Info("sso: passkey sign-in refused", "err", passkeyErr(err))
		return "", UserSession{}, ErrPasskeyFailed
	}
	var (
		found  directory.User
		lookup error
	)
	handler := func(_, handle []byte) (webauthn.User, error) {
		id, err := uuid.FromBytes(handle)
		if err != nil {
			return nil, ErrPasskeyFailed
		}
		u, err := s.dir.User(ctx, id.String())
		if err != nil {
			if !errors.Is(err, directory.ErrNotFound) {
				lookup = err
			}
			return nil, ErrPasskeyFailed
		}
		found = u
		creds, err := s.credentials(ctx, u.GUID, wa.Config.RPID)
		if err != nil {
			lookup = err
			return nil, err
		}
		return passkeyUser{u: u, creds: creds}, nil
	}
	_, cred, err := wa.ValidatePasskeyLogin(handler, data, parsed)
	if lookup != nil {
		return "", UserSession{}, fmt.Errorf("passkey sign-in: %w", lookup)
	}
	if err != nil {
		s.log.Info("sso: passkey sign-in refused", "err", passkeyErr(err))
		if found.GUID != "" {
			s.recordSignIn(ctx, found, audit.Failure, "passkey_failed")
		}
		return "", UserSession{}, ErrPasskeyFailed
	}
	u := found
	if err := s.passkeyUsed(ctx, u, cred); err != nil {
		return "", UserSession{}, err
	}
	if !usable(u, s.now()) {
		s.recordSignIn(ctx, u, audit.Failure, "account_disabled")
		return "", UserSession{}, ErrAccountDisabled
	}
	if err := s.refuseService(ctx, u); err != nil {
		return "", UserSession{}, err
	}
	tmp := UserSession{UserID: u.GUID, Methods: []string{MethodPasskey}, IP: ip, CreatedAt: s.now()}
	stage, ca, err := s.nextStage(ctx, u, tmp)
	if err != nil {
		return "", UserSession{}, err
	}
	token, sess, err := s.newSession(ctx, u, stage, ip, ua, MethodPasskey)
	if err != nil {
		return "", UserSession{}, err
	}
	if stage == StageFull {
		s.recordSignInCA(ctx, u, audit.Success, "", tmp.Methods, ca)
	}
	return token, sess, nil
}

// passkeyUsed records the use of a passkey: signature counter, flags,
// time. A counter that went back means a copied key: refused.
func (s *Service) passkeyUsed(ctx context.Context, u directory.User, cred *webauthn.Credential) error {
	if cred.Authenticator.CloneWarning {
		s.log.Warn("sso: passkey counter went back, possible copy", "user", u.Login)
		s.recordSignIn(ctx, u, audit.Failure, "passkey_cloned")
		return ErrPasskeyFailed
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return fmt.Errorf("encode passkey: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE user_passkeys SET credential = $2, last_used_at = $3 WHERE credential_id = $1`,
		cred.ID, raw, s.now()); err != nil {
		return fmt.Errorf("record passkey use: %w", err)
	}
	return nil
}

// PasskeyMFABegin starts the second factor with a passkey (stage mfa).
func (s *Service) PasskeyMFABegin(ctx context.Context, sess UserSession) (string, *protocol.CredentialAssertion, error) {
	if sess.Stage != StageMFA {
		return "", nil, ErrStage
	}
	wa, err := s.relyingParty(ctx)
	if err != nil {
		return "", nil, err
	}
	u, err := s.SessionUser(ctx, sess)
	if err != nil {
		return "", nil, err
	}
	creds, err := s.credentials(ctx, u.GUID, wa.Config.RPID)
	if err != nil {
		return "", nil, err
	}
	if len(creds) == 0 {
		return "", nil, ErrNoPasskey
	}
	options, data, err := wa.BeginLogin(passkeyUser{u: u, creds: creds}, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return "", nil, fmt.Errorf("begin passkey check: %w", err)
	}
	id, err := s.saveCeremony(ctx, "mfa", sess.ID, u.GUID, data)
	if err != nil {
		return "", nil, err
	}
	return id, options, nil
}

// VerifyPasskeyMFA completes the second factor stage with a passkey.
func (s *Service) VerifyPasskeyMFA(ctx context.Context, sess *UserSession, ceremony string, response []byte) error {
	if sess.Stage != StageMFA {
		return ErrStage
	}
	data, _, err := s.takeCeremony(ctx, ceremony, "mfa", sess.ID)
	if err != nil {
		return err
	}
	wa, err := s.relyingParty(ctx)
	if err != nil {
		return err
	}
	u, err := s.SessionUser(ctx, *sess)
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		s.log.Info("sso: passkey refused", "user", u.Login, "err", passkeyErr(err))
		s.recordSignIn(ctx, u, audit.Failure, "passkey_failed")
		return ErrPasskeyFailed
	}
	creds, err := s.credentials(ctx, u.GUID, wa.Config.RPID)
	if err != nil {
		return err
	}
	cred, err := wa.ValidateLogin(passkeyUser{u: u, creds: creds}, data, parsed)
	if err != nil {
		s.log.Info("sso: passkey refused", "user", u.Login, "err", passkeyErr(err))
		s.recordSignIn(ctx, u, audit.Failure, "passkey_failed")
		return ErrPasskeyFailed
	}
	if err := s.passkeyUsed(ctx, u, cred); err != nil {
		return err
	}
	return s.advance(ctx, sess, MethodPasskey)
}

// ------------------------------------------------------------ management

const passkeyCols = `id::text, name, aaguid, synced, rp_id, created_at, last_used_at` //nolint:gosec // column list, not a credential.

func scanPasskey(row pgx.Row) (Passkey, error) {
	var p Passkey
	err := row.Scan(&p.ID, &p.Name, &p.AAGUID, &p.Synced, &p.RPID, &p.CreatedAt, &p.LastUsedAt)
	return p, err //nolint:wrapcheck // wrapped by callers.
}

// currentRPID is the relying party of the SSO address ("" if none).
func (s *Service) currentRPID(ctx context.Context) string {
	st, err := s.Settings(ctx)
	if err != nil || st.Issuer == "" {
		return ""
	}
	u, err := url.Parse(st.Issuer)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// Passkeys lists the passkeys of a user.
func (s *Service) Passkeys(ctx context.Context, userID string) ([]Passkey, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+passkeyCols+` FROM user_passkeys WHERE user_id = $1 ORDER BY created_at`, userID)
	if err != nil {
		return nil, fmt.Errorf("list passkeys: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Passkey, error) { return scanPasskey(r) })
	if err != nil {
		return nil, fmt.Errorf("list passkeys: %w", err)
	}
	rp := s.currentRPID(ctx)
	for i := range list {
		list[i].Usable = rp != "" && list[i].RPID == rp
	}
	return list, nil
}

// RenamePasskey changes the name of a passkey of a user.
func (s *Service) RenamePasskey(ctx context.Context, u directory.User, id, name string) (Passkey, error) {
	name, err := cleanPasskeyName(name)
	if err != nil {
		return Passkey{}, err
	}
	if _, err := uuid.Parse(id); err != nil {
		return Passkey{}, ErrNotFound
	}
	var p Passkey
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var before string
		if err := tx.QueryRow(ctx, `SELECT name FROM user_passkeys WHERE id = $1 AND user_id = $2 FOR UPDATE`, id, u.GUID).Scan(&before); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return fmt.Errorf("load passkey: %w", err)
		}
		if p, err = scanPasskey(tx.QueryRow(ctx, `UPDATE user_passkeys SET name = $2 WHERE id = $1 RETURNING `+passkeyCols, id, name)); err != nil {
			return fmt.Errorf("rename passkey: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "user.passkey.rename", TargetType: "user", TargetID: u.GUID, TargetName: u.Login,
			Before: map[string]string{"id": id, "name": before}, After: map[string]string{"id": id, "name": name},
		})
	})
	if err != nil {
		return Passkey{}, err //nolint:wrapcheck // wrapped above.
	}
	rp := s.currentRPID(ctx)
	p.Usable = rp != "" && p.RPID == rp
	return p, nil
}

// DeletePasskey removes a passkey of a user (the user from Mon espace, or
// an administrator).
func (s *Service) DeletePasskey(ctx context.Context, u directory.User, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		var name, aaguid string
		err := tx.QueryRow(ctx, `DELETE FROM user_passkeys WHERE id = $1 AND user_id = $2 RETURNING name, aaguid`, id, u.GUID).Scan(&name, &aaguid)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("delete passkey: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "user.passkey.delete", TargetType: "user", TargetID: u.GUID, TargetName: u.Login,
			Before: map[string]string{"id": id, "name": name, "aaguid": aaguid},
		})
	})
}
