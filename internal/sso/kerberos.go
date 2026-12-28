package sso

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/service"
	"github.com/jcmturner/gokrb5/v8/spnego"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// Kerberos sign-in: the browser of a computer joined to the domain
// presents the Kerberos ticket of the user's session (HTTP Negotiate) in
// place of the password. The second factor is still asked for.

// KerberosAccount is the computer account holding the HTTP service
// principal of the single sign-on name.
const KerberosAccount = "LIBREDS-SSO"

// MethodKerberos is the amr value of a Kerberos sign-in (Windows
// integrated authentication).
const MethodKerberos = "wia"

// kerberosGrace keeps the previous key after a rotation: browsers hold
// service tickets for a working day.
const kerberosGrace = 12 * time.Hour

// Errors of the Kerberos sign-in.
var (
	// ErrKerberosDisabled: the Kerberos sign-in is off.
	ErrKerberosDisabled = errors.New("sso: kerberos sign-in is disabled")
	// ErrNegotiate: no ticket was presented; the answer asks for one.
	ErrNegotiate = errors.New("sso: negotiate")
	// ErrKerberosFailed: the ticket is refused (another mechanism such as
	// NTLM, an expired or foreign ticket, an account that must use the
	// form). The browser shows the form.
	ErrKerberosFailed = errors.New("sso: kerberos sign-in failed")
)

// KerberosDirectory manages the service account in the directory.
type KerberosDirectory interface {
	Realm() string
	SetServiceAccount(ctx context.Context, name, description string, spns []string, password string) (int, error)
	SetServicePrincipals(ctx context.Context, name string, spns []string) error
	DeleteServiceAccount(ctx context.Context, name string) error
}

// SetKerberosDirectory connects the Kerberos sign-in to the directory.
func (s *Service) SetKerberosDirectory(f func(ctx context.Context) (KerberosDirectory, error)) {
	s.krbDir = f
}

// SetKerberosNames gives the other names the single sign-on answers on
// (the endpoints restricted to it): the service account holds their
// principals too, and computers let their browsers send tickets to them.
func (s *Service) SetKerberosNames(f func(ctx context.Context) ([]string, error)) {
	s.krbNames = f
}

// kerberosRetry: how long a principal another account holds is left out
// before it is tried again.
const kerberosRetry = time.Hour

// KerberosTaken is a principal of a single sign-on name another account
// of the directory holds: the service account cannot take it.
type KerberosTaken struct {
	Principal string `json:"principal"`
	Holder    string `json:"holder"`
}

// KerberosStatus is the state of the Kerberos sign-in.
type KerberosStatus struct {
	Enabled bool `json:"enabled"`
	// Configured: the service account exists.
	Configured bool       `json:"configured"`
	Account    string     `json:"account,omitempty"`
	Realm      string     `json:"realm,omitempty"`
	SPNs       []string   `json:"spns"`
	KVNO       int        `json:"kvno,omitempty"`
	CreatedAt  *time.Time `json:"created_at,omitempty"`
	RotatedAt  *time.Time `json:"rotated_at,omitempty"`
	// Expected is the principal of the single sign-on name; Stale tells
	// that the account does not hold it (the name changed): configure
	// again.
	Expected string `json:"expected,omitempty"`
	Stale    bool   `json:"stale"`
	// Missing are the principals of the single sign-on's names the
	// account does not hold yet (added within minutes), Taken those
	// another account holds.
	Missing []string        `json:"missing"`
	Taken   []KerberosTaken `json:"taken"`
}

// kerberosSecret is sealed in sso_kerberos.secret.
type kerberosSecret struct {
	Password     string    `json:"password"`
	KVNO         int       `json:"kvno"`
	Previous     string    `json:"previous,omitempty"`
	PreviousKVNO int       `json:"previous_kvno,omitempty"`
	PreviousTill time.Time `json:"previous_till,omitzero"`
}

type kerberosRow struct {
	enabled          bool
	account, realm   string
	spns             []string
	kvno             int
	sealed           []byte
	created, rotated time.Time
}

const kerberosAAD = "sso.kerberos"

func (s *Service) loadKerberos(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (*kerberosRow, error) {
	var r kerberosRow
	err := q.QueryRow(ctx, `SELECT enabled, account, realm, spns, kvno, secret, created_at, rotated_at FROM sso_kerberos`).
		Scan(&r.enabled, &r.account, &r.realm, &r.spns, &r.kvno, &r.sealed, &r.created, &r.rotated)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load kerberos settings: %w", err)
	}
	return &r, nil
}

// expectedSPN is the HTTP service principal of the issuer's host name.
func expectedSPN(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return "HTTP/" + strings.ToLower(u.Hostname())
}

// desiredSPNs are the principals of the single sign-on's names: the
// issuer's first, then the other names it answers on.
func (s *Service) desiredSPNs(ctx context.Context, issuer string) ([]string, error) {
	first := expectedSPN(issuer)
	if first == "" {
		return nil, nil
	}
	out := []string{first}
	if s.krbNames == nil {
		return out, nil
	}
	names, err := s.krbNames(ctx)
	if err != nil {
		return out, fmt.Errorf("single sign-on names: %w", err)
	}
	for _, n := range names {
		n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		if n == "" || strings.ContainsAny(n, "*/@ ") {
			continue
		}
		if spn := "HTTP/" + n; !slices.Contains(out, spn) {
			out = append(out, spn)
		}
	}
	return out, nil
}

func hasSPN(spns []string, spn string) bool {
	return slices.ContainsFunc(spns, func(v string) bool { return strings.EqualFold(v, spn) })
}

func (s *Service) kerberosStatus(ctx context.Context, r *kerberosRow) (KerberosStatus, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return KerberosStatus{}, err
	}
	out := KerberosStatus{SPNs: []string{}, Expected: expectedSPN(st.Issuer), Missing: []string{}, Taken: []KerberosTaken{}}
	if r == nil {
		return out, nil
	}
	out.Enabled, out.Configured = r.enabled, true
	out.Account, out.Realm, out.SPNs, out.KVNO = r.account+"$", r.realm, r.spns, r.kvno
	out.CreatedAt, out.RotatedAt = &r.created, &r.rotated
	out.Stale = out.Expected != "" && !hasSPN(r.spns, out.Expected)
	// The other names are informative: a failure to list them leaves
	// the status as it is.
	desired, _ := s.desiredSPNs(ctx, st.Issuer)
	taken := s.krb.takenNow(s.now())
	for _, spn := range desired {
		if hasSPN(r.spns, spn) {
			continue
		}
		if h, ok := taken[strings.ToLower(spn)]; ok {
			out.Taken = append(out.Taken, KerberosTaken{Principal: spn, Holder: h})
		} else {
			out.Missing = append(out.Missing, spn)
		}
	}
	return out, nil
}

// KerberosStatus returns the state of the Kerberos sign-in.
func (s *Service) KerberosStatus(ctx context.Context) (KerberosStatus, error) {
	r, err := s.loadKerberos(ctx, s.pool)
	if err != nil {
		return KerberosStatus{}, err
	}
	return s.kerberosStatus(ctx, r)
}

// KerberosHosts returns the host names browsers may send Kerberos
// tickets to (none while the sign-in is off), for the computers' policy.
func (s *Service) KerberosHosts(ctx context.Context) ([]string, error) {
	r, err := s.loadKerberos(ctx, s.pool)
	if err != nil || r == nil || !r.enabled {
		return nil, err
	}
	st, err := s.Settings(ctx)
	if err != nil || !st.Enabled {
		return nil, err
	}
	var out []string
	for _, spn := range r.spns {
		if h, ok := strings.CutPrefix(spn, "HTTP/"); ok {
			out = append(out, h)
		}
	}
	return out, nil
}

// ConfigureKerberos creates the service account, or gives it a new
// password and the principal of the current single sign-on name, and
// turns the Kerberos sign-in on.
func (s *Service) ConfigureKerberos(ctx context.Context) (KerberosStatus, error) {
	return s.setKerberosKey(ctx, "sso.kerberos.configure", true)
}

// RotateKerberos gives the service account a new password; the previous
// key stays accepted for kerberosGrace.
func (s *Service) RotateKerberos(ctx context.Context) (KerberosStatus, error) {
	r, err := s.loadKerberos(ctx, s.pool)
	if err != nil {
		return KerberosStatus{}, err
	}
	if r == nil {
		return KerberosStatus{}, ErrNotFound
	}
	return s.setKerberosKey(ctx, "sso.kerberos.rotate", r.enabled)
}

func (s *Service) setKerberosKey(ctx context.Context, action string, enable bool) (KerberosStatus, error) {
	st, err := s.enabled(ctx)
	if err != nil {
		return KerberosStatus{}, err
	}
	spn := expectedSPN(st.Issuer)
	if spn == "" {
		return KerberosStatus{}, FieldErrors{"issuer": "required"}
	}
	if s.krbDir == nil {
		return KerberosStatus{}, errors.New("sso: no directory for the kerberos sign-in")
	}
	dir, err := s.krbDir(ctx)
	if err != nil {
		return KerberosStatus{}, err
	}
	realm := dir.Realm()
	if realm == "" {
		return KerberosStatus{}, errors.New("sso: unknown kerberos realm")
	}
	prev, err := s.loadKerberos(ctx, s.pool)
	if err != nil {
		return KerberosStatus{}, err
	}
	sec := kerberosSecret{Password: randomToken(64)}
	if prev != nil {
		old, err := s.openKerberos(prev.sealed)
		if err != nil {
			return KerberosStatus{}, err
		}
		sec.Previous, sec.PreviousKVNO, sec.PreviousTill = old.Password, old.KVNO, s.now().Add(kerberosGrace)
	}
	spns, err := s.desiredSPNs(ctx, st.Issuer)
	if err != nil {
		// The issuer's principal is enough: the others follow.
		s.log.Warn("sso: kerberos names", "err", err)
	}
	for {
		sec.KVNO, err = dir.SetServiceAccount(ctx, KerberosAccount, "LibreDS : connexion Kerberos au SSO", spns, sec.Password)
		var pt *directory.PrincipalTakenError
		if errors.As(err, &pt) && !strings.EqualFold(pt.Principal, spn) {
			// Another name of the single sign-on: left out.
			s.krb.markTaken(pt, s.now())
			spns = slices.DeleteFunc(spns, func(v string) bool { return strings.EqualFold(v, pt.Principal) })
			continue
		}
		break
	}
	if err != nil {
		if errors.Is(err, directory.ErrExists) {
			return KerberosStatus{}, FieldErrors{"account": "exists"}
		}
		return KerberosStatus{}, fmt.Errorf("service account: %w", err)
	}
	plain, err := json.Marshal(sec) //nolint:gosec // sealed just below, never stored or logged in clear.
	if err != nil {
		return KerberosStatus{}, fmt.Errorf("encode kerberos secret: %w", err)
	}
	sealed, err := s.box.Seal(plain, []byte(kerberosAAD))
	if err != nil {
		return KerberosStatus{}, fmt.Errorf("seal kerberos secret: %w", err)
	}
	var after KerberosStatus
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := s.kerberosStatus(ctx, prev)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO sso_kerberos (enabled, account, realm, spns, kvno, secret)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (id) DO UPDATE SET enabled = $1, account = $2, realm = $3, spns = $4, kvno = $5, secret = $6, rotated_at = now()`,
			enable, KerberosAccount, realm, spns, sec.KVNO, sealed); err != nil {
			return fmt.Errorf("save kerberos settings: %w", err)
		}
		r, err := s.loadKerberos(ctx, tx)
		if err != nil {
			return err
		}
		if after, err = s.kerberosStatus(ctx, r); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: action, TargetType: "sso", TargetName: KerberosAccount + "$", Before: before, After: after,
		})
	})
	if err != nil {
		return KerberosStatus{}, err //nolint:wrapcheck // wrapped above.
	}
	return after, nil
}

// SetKerberosEnabled turns the Kerberos sign-in on or off without
// touching the service account.
func (s *Service) SetKerberosEnabled(ctx context.Context, on bool) (KerberosStatus, error) {
	var after KerberosStatus
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		r, err := s.loadKerberos(ctx, tx)
		if err != nil {
			return err
		}
		if r == nil {
			return ErrNotFound
		}
		before, err := s.kerberosStatus(ctx, r)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE sso_kerberos SET enabled = $1`, on); err != nil {
			return fmt.Errorf("update kerberos settings: %w", err)
		}
		r.enabled = on
		if after, err = s.kerberosStatus(ctx, r); err != nil {
			return err
		}
		if before.Enabled == on {
			return nil
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "sso.kerberos.enable", TargetType: "sso", TargetName: KerberosAccount + "$", Before: before, After: after,
		})
	})
	return after, err //nolint:wrapcheck // wrapped above.
}

// RemoveKerberos deletes the service account and the settings.
func (s *Service) RemoveKerberos(ctx context.Context) error {
	r, err := s.loadKerberos(ctx, s.pool)
	if err != nil {
		return err
	}
	if r == nil {
		return ErrNotFound
	}
	if s.krbDir == nil {
		return errors.New("sso: no directory for the kerberos sign-in")
	}
	dir, err := s.krbDir(ctx)
	if err != nil {
		return err
	}
	if err := dir.DeleteServiceAccount(ctx, r.account); err != nil {
		return fmt.Errorf("delete service account: %w", err)
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		before, err := s.kerberosStatus(ctx, r)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sso_kerberos`); err != nil {
			return fmt.Errorf("delete kerberos settings: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "sso.kerberos.delete", TargetType: "sso", TargetName: r.account + "$", Before: before,
		})
	})
}

// SyncKerberosNames gives the service account the principals of the
// names the single sign-on answers on (the issuer's and the endpoints
// restricted to it), without changing its key: Samba derives a computer
// account's keys from its own name. A principal another account holds is
// left out, and tried again after kerberosRetry. Nothing happens while
// the account does not exist.
func (s *Service) SyncKerberosNames(ctx context.Context) error {
	r, err := s.loadKerberos(ctx, s.pool)
	if err != nil || r == nil || s.krbDir == nil {
		return err
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return err
	}
	desired, err := s.desiredSPNs(ctx, st.Issuer)
	if err != nil || len(desired) == 0 {
		return err
	}
	taken := s.krb.takenNow(s.now())
	want := slices.DeleteFunc(slices.Clone(desired), func(v string) bool {
		_, ok := taken[strings.ToLower(v)]
		return ok && !hasSPN(r.spns, v)
	})
	if sameSPNs(want, r.spns) {
		return nil
	}
	dir, err := s.krbDir(ctx)
	if err != nil {
		return err
	}
	for len(want) > 0 {
		err = dir.SetServicePrincipals(ctx, r.account, want)
		var pt *directory.PrincipalTakenError
		if !errors.As(err, &pt) {
			break
		}
		s.log.Warn("sso: kerberos principal held by another account", "principal", pt.Principal, "holder", pt.Holder)
		s.krb.markTaken(pt, s.now())
		want = slices.DeleteFunc(want, func(v string) bool { return strings.EqualFold(v, pt.Principal) })
		if sameSPNs(want, r.spns) {
			return nil
		}
	}
	if err != nil {
		return fmt.Errorf("kerberos principals: %w", err)
	}
	if len(want) == 0 {
		return nil
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		before, err := s.kerberosStatus(ctx, r)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE sso_kerberos SET spns = $1`, want); err != nil {
			return fmt.Errorf("update kerberos principals: %w", err)
		}
		r.spns = want
		after, err := s.kerberosStatus(ctx, r)
		if err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "sso.kerberos.names", TargetType: "sso", TargetName: r.account + "$", Before: before, After: after,
		})
	})
}

// sameSPNs compares two lists of principals, case and order ignored.
func sameSPNs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, v := range a {
		if !hasSPN(b, v) {
			return false
		}
	}
	return true
}

func (s *Service) openKerberos(sealed []byte) (kerberosSecret, error) {
	var sec kerberosSecret
	plain, err := s.box.Open(sealed, []byte(kerberosAAD))
	if err != nil {
		return sec, fmt.Errorf("open kerberos secret: %w", err)
	}
	if err := json.Unmarshal(plain, &sec); err != nil {
		return sec, fmt.Errorf("decode kerberos secret: %w", err)
	}
	return sec, nil
}

// kerberosKeys is the keytab built from the stored passwords.
type kerberosKeys struct {
	stamp    time.Time
	kvno     int
	realm    string
	spns     []string
	settings *service.Settings
}

type kerberosCache struct {
	mu   sync.Mutex
	keys *kerberosKeys
	// taken: the principals another account holds (lower case), with
	// the holder and when it was seen.
	taken map[string]takenPrincipal
}

type takenPrincipal struct {
	holder string
	at     time.Time
}

func (c *kerberosCache) markTaken(pt *directory.PrincipalTakenError, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.taken == nil {
		c.taken = map[string]takenPrincipal{}
	}
	c.taken[strings.ToLower(pt.Principal)] = takenPrincipal{holder: pt.Holder, at: now}
}

// takenNow returns the principals seen held by another account within
// kerberosRetry, by lower-case principal.
func (c *kerberosCache) takenNow(now time.Time) map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]string{}
	for p, t := range c.taken {
		if now.Sub(t.at) < kerberosRetry {
			out[p] = t.holder
		}
	}
	return out
}

// saltPrincipal is the principal Samba derives the keys of a computer
// account from: host/<name>.<realm> in lower case.
func saltPrincipal(account, realm string) string {
	return "host/" + strings.ToLower(account+"."+realm)
}

func (s *Service) kerberosKeys(r *kerberosRow) (*kerberosKeys, error) {
	s.krb.mu.Lock()
	defer s.krb.mu.Unlock()
	now := s.now()
	if k := s.krb.keys; k != nil && k.stamp.Equal(r.rotated) && k.kvno == r.kvno && slices.Equal(k.spns, r.spns) &&
		now.Before(k.stamp.Add(kerberosGrace)) {
		return k, nil
	}
	sec, err := s.openKerberos(r.sealed)
	if err != nil {
		return nil, err
	}
	princ := saltPrincipal(r.account, r.realm)
	kt := keytab.New()
	add := func(password string, kvno int) error {
		for _, et := range []int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96} {
			if err := kt.AddEntry(princ, r.realm, password, r.rotated, uint8(kvno), et); err != nil { //nolint:gosec // kvno is small.
				return fmt.Errorf("kerberos key: %w", err)
			}
		}
		return nil
	}
	if err := add(sec.Password, sec.KVNO); err != nil {
		return nil, err
	}
	if sec.Previous != "" && now.Before(sec.PreviousTill) {
		if err := add(sec.Previous, sec.PreviousKVNO); err != nil {
			return nil, err
		}
	}
	k := &kerberosKeys{
		stamp: r.rotated, kvno: r.kvno, realm: r.realm, spns: r.spns,
		settings: service.NewSettings(kt, service.KeytabPrincipal(princ), service.DecodePAC(false), service.MaxClockSkew(5*time.Minute)),
	}
	s.krb.keys = k
	return k, nil
}

// verifyNegotiate checks the value of an Authorization: Negotiate header
// and returns the user's name (without realm).
func (k *kerberosKeys) verifyNegotiate(header string) (string, error) {
	scheme, value, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Negotiate") {
		return "", ErrNegotiate
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil || len(b) == 0 {
		return "", fmt.Errorf("%w: invalid token", ErrKerberosFailed)
	}
	var k5 spnego.KRB5Token
	var st spnego.SPNEGOToken
	switch {
	case st.Unmarshal(b) == nil:
		if !st.Init || len(st.NegTokenInit.MechTokenBytes) == 0 {
			return "", fmt.Errorf("%w: no initial token", ErrKerberosFailed)
		}
		if err := k5.Unmarshal(st.NegTokenInit.MechTokenBytes); err != nil {
			// NTLM, when the computer could not get a ticket.
			return "", fmt.Errorf("%w: not a kerberos token", ErrKerberosFailed)
		}
	case k5.Unmarshal(b) == nil:
	default:
		return "", fmt.Errorf("%w: not a kerberos token", ErrKerberosFailed)
	}
	if !k5.IsAPReq() {
		return "", fmt.Errorf("%w: not a kerberos request", ErrKerberosFailed)
	}
	req := k5.APReq
	if !strings.EqualFold(req.Ticket.Realm, k.realm) {
		return "", fmt.Errorf("%w: ticket of realm %s", ErrKerberosFailed, req.Ticket.Realm)
	}
	sname := req.Ticket.SName.PrincipalNameString()
	if !slices.ContainsFunc(k.spns, func(v string) bool { return strings.EqualFold(v, sname) }) {
		return "", fmt.Errorf("%w: ticket for %s", ErrKerberosFailed, sname)
	}
	ok, creds, err := service.VerifyAPREQ(&req, k.settings)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrKerberosFailed, err)
	}
	if !ok || creds == nil {
		return "", fmt.Errorf("%w: ticket not valid", ErrKerberosFailed)
	}
	if !strings.EqualFold(creds.Domain(), k.realm) || strings.Contains(creds.UserName(), "/") || creds.UserName() == "" {
		return "", fmt.Errorf("%w: principal %s@%s", ErrKerberosFailed, creds.UserName(), creds.Domain())
	}
	return creds.UserName(), nil
}

// SignInKerberos opens a session from a Kerberos ticket (an
// Authorization header): the ticket stands for the password; the second
// factor is still asked for. An account that must change its password
// uses the form.
func (s *Service) SignInKerberos(ctx context.Context, header, ip, ua string) (string, UserSession, error) {
	if _, err := s.enabled(ctx); err != nil {
		return "", UserSession{}, err
	}
	r, err := s.loadKerberos(ctx, s.pool)
	if err != nil {
		return "", UserSession{}, err
	}
	if r == nil || !r.enabled {
		return "", UserSession{}, ErrKerberosDisabled
	}
	if strings.TrimSpace(header) == "" {
		return "", UserSession{}, ErrNegotiate
	}
	k, err := s.kerberosKeys(r)
	if err != nil {
		return "", UserSession{}, err
	}
	name, err := k.verifyNegotiate(header)
	if err != nil {
		if errors.Is(err, ErrKerberosFailed) {
			s.log.Info("sso: kerberos sign-in refused", "reason", err.Error(), "ip", ip)
		}
		return "", UserSession{}, err
	}
	u, err := s.dir.FindUser(ctx, name)
	if errors.Is(err, directory.ErrNotFound) {
		s.log.Info("sso: kerberos sign-in refused", "reason", "unknown account", "user", name)
		return "", UserSession{}, ErrKerberosFailed
	}
	if err != nil {
		return "", UserSession{}, fmt.Errorf("find user: %w", err)
	}
	if !strings.EqualFold(u.Login, name) {
		// FindUser accepts e-mail addresses and UPNs: a ticket names the
		// account itself.
		return "", UserSession{}, ErrKerberosFailed
	}
	if !usable(u, s.now()) {
		s.recordSignIn(ctx, u, audit.Failure, "account_disabled")
		return "", UserSession{}, ErrAccountDisabled
	}
	if err := s.refuseService(ctx, u); err != nil {
		return "", UserSession{}, err
	}
	tmp := UserSession{UserID: u.GUID, Methods: []string{MethodKerberos}, IP: ip, CreatedAt: s.now()}
	stage, ca, err := s.nextStage(ctx, u, tmp)
	if err != nil {
		return "", UserSession{}, err
	}
	if stage == StagePassword {
		return "", UserSession{}, ErrKerberosFailed
	}
	token, sess, err := s.newSession(ctx, u, stage, ip, ua, MethodKerberos)
	if err != nil {
		return "", UserSession{}, err
	}
	if stage == StageFull {
		s.recordSignInCA(ctx, u, audit.Success, "", tmp.Methods, ca)
	}
	return token, sess, nil
}
