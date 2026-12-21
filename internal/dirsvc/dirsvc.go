// Package dirsvc is the directory service behind the API: it applies the
// organisation's conventions (login format, mail and UPN addresses,
// temporary passwords, default OUs) on top of a directory connector and
// records every change in the audit log.
package dirsvc

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/org"
)

// Connector is the directory connector the service drives.
type Connector interface {
	directory.Directory
	directory.DNSProvider
	directory.PasswordPolicyProvider
	directory.RecycleBinProvider
	directory.SitesProvider
	LoginTaken(ctx context.Context, login string) (bool, error)
	FindUser(ctx context.Context, name string) (directory.User, error)
	CheckPassword(ctx context.Context, u directory.User, password string) (bool, error)
	CheckTemporaryPassword(ctx context.Context, u directory.User, password string) (bool, error)
	ChangePassword(ctx context.Context, u directory.User, current, next string) error
	GroupsOf(ctx context.Context, dn string) ([]directory.Group, error)
	AddressTaken(ctx context.Context, addr string) (bool, error)
	AddressOwners(ctx context.Context, addr string) ([]string, error)
	UsersOU() string
	GroupsOU() string
	UserAttributes(ctx context.Context, id string) ([]directory.Attribute, error)
}

// ConnectFunc opens the directory; it fails while no domain is installed.
type ConnectFunc func(ctx context.Context) (Connector, error)

// Service manages users, groups and organisational units.
type Service struct {
	pool    *pgxpool.Pool
	connect ConnectFunc
	// hidden are accounts LibreDS uses itself: never listed nor changed.
	hidden []string
	// revoker removes credentials kept outside the directory (application
	// passwords) when a user leaves or is deleted.
	revoker CredentialRevoker
	// sessions ends a leaving user's single sign-on sessions.
	sessions CredentialRevoker
	// certs revokes a leaving user's SSH certificates.
	certs []CertificateRevoker
	// managed is the automatic membership service.
	managed ManagedGroups
}

// CertificateRevoker revokes the certificates issued to a user that are
// still valid (sshca.Service, smartcard.Service); reason is disabled,
// deleted or password_reset.
type CertificateRevoker interface {
	RevokeCertificates(ctx context.Context, u directory.User, reason string) (int, error)
}

// AddCertificateRevoker adds what revokes a leaving user's certificates.
func (s *Service) AddCertificateRevoker(r CertificateRevoker) { s.certs = append(s.certs, r) }

// CredentialRestorer is a CertificateRevoker that gives back what it
// suspended when a disabled account is enabled again (sshkeys.Store).
type CredentialRestorer interface {
	RestoreCredentials(ctx context.Context, u directory.User) (int, error)
}

// CredentialRevoker removes the credentials LibreDS keeps for a user
// outside the directory, and reports how many it removed.
type CredentialRevoker interface {
	RevokeUser(ctx context.Context, u directory.User) (int, error)
}

// ServiceAccountRevoker ends the sessions of an account moved into an OU
// of service accounts (sso.Service).
type ServiceAccountRevoker interface {
	RevokeIfService(ctx context.Context, u directory.User) error
}

// ServiceAccountMatcher tells the service accounts (sso.Service).
type ServiceAccountMatcher interface {
	ServiceAccountMatcher(ctx context.Context) (func(directory.User) bool, error)
}

// serviceAccounts returns the test for service accounts; none when the
// single sign-on is not set up or cannot answer.
func (s *Service) serviceAccounts(ctx context.Context) func(directory.User) bool {
	if m, ok := s.sessions.(ServiceAccountMatcher); ok {
		if f, err := m.ServiceAccountMatcher(ctx); err == nil {
			return f
		}
	}
	return func(directory.User) bool { return false }
}

// markService sets ServiceAccount on accounts.
func (s *Service) markService(ctx context.Context, us []directory.User) []directory.User {
	is := s.serviceAccounts(ctx)
	for i := range us {
		us[i].ServiceAccount = is(us[i])
	}
	return us
}

// SetRevoker sets what removes a leaving user's application passwords.
func (s *Service) SetRevoker(r CredentialRevoker) { s.revoker = r }

// SetSessionRevoker sets what ends a leaving user's sign-in sessions.
func (s *Service) SetSessionRevoker(r CredentialRevoker) { s.sessions = r }

// New returns a Service. hidden lists the logins of the accounts LibreDS
// uses itself (the directory service account).
func New(pool *pgxpool.Pool, connect ConnectFunc, hidden ...string) *Service {
	return &Service{pool: pool, connect: connect, hidden: hidden}
}

// FieldErrors maps an input field to a validation code.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

func (f FieldErrors) err() error {
	if len(f) == 0 {
		return nil
	}
	return f
}

// Audit target types.
const (
	targetUser  = "user"
	targetGroup = "group"
	targetOU    = "ou"
)

func (s *Service) open(ctx context.Context) (Connector, org.Organization, error) {
	o, err := org.Get(ctx, s.pool)
	if err != nil {
		return nil, org.Organization{}, fmt.Errorf("load organization: %w", err)
	}
	d, err := s.connect(ctx)
	if err != nil {
		return nil, org.Organization{}, err
	}
	return d, o, nil
}

func (s *Service) record(ctx context.Context, e audit.Entry) error {
	if err := audit.Record(ctx, s.pool, e); err != nil {
		return fmt.Errorf("audit %s: %w", e.Action, err)
	}
	return nil
}

func (s *Service) isHidden(login string) bool {
	return slices.ContainsFunc(s.hidden, func(h string) bool { return strings.EqualFold(h, login) })
}

// ---------------------------------------------------------------- passwords

const (
	upper  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	lower  = "abcdefghijkmnopqrstuvwxyz"
	digits = "23456789"
)

// TemporaryPassword returns a password meant to be typed once and changed
// at the next logon: three dash-separated groups of four characters
// without look-alikes (about 70 bits), with every character class.
func TemporaryPassword() string { return temporaryPassword(0) }

// temporaryPassword is TemporaryPassword with as many groups as needed
// for at least minLength characters.
func temporaryPassword(minLength int) string {
	groups := max(3, (minLength+5)/5)
	all := upper + lower + digits
	for {
		var b strings.Builder
		for i := range 4 * groups {
			if i > 0 && i%4 == 0 {
				b.WriteByte('-')
			}
			n, err := rand.Int(rand.Reader, big.NewInt(int64(len(all))))
			if err != nil {
				panic(err) // crypto/rand never fails on supported platforms.
			}
			b.WriteByte(all[n.Int64()])
		}
		p := b.String()
		if strings.ContainsAny(p, upper) && strings.ContainsAny(p, lower) && strings.ContainsAny(p, digits) {
			return p
		}
	}
}

// requiredLength is the longest minimum length of the password policies
// (the domain's and the fine-grained ones): a generated password that
// long passes whichever applies.
func requiredLength(ctx context.Context, d Connector) int {
	n := 0
	if p, err := d.DomainPasswordPolicy(ctx); err == nil {
		n = p.MinLength
	}
	if ps, err := d.FineGrainedPolicies(ctx); err == nil {
		for _, p := range ps {
			n = max(n, p.MinLength)
		}
	}
	return n
}

// --------------------------------------------------------------- addresses

var loginRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,19}$`)

// maxLogin is the length limit of sAMAccountName.
const maxLogin = 20

// Identity is what a new account would be called.
type Identity struct {
	Login string `json:"login"`
	Mail  string `json:"mail"`
	UPN   string `json:"upn"`
}

// Propose returns the login, mail and UPN a new user would receive, with a
// numeric suffix (2, 3…) when a namesake already exists.
func (s *Service) Propose(ctx context.Context, given, family string) (Identity, error) {
	d, o, err := s.open(ctx)
	if err != nil {
		return Identity{}, err
	}
	return propose(ctx, d, o, given, family, "")
}

func propose(ctx context.Context, d Connector, o org.Organization, given, family, login string) (Identity, error) {
	base := login
	if base == "" {
		base = org.FormatLogin(o.LoginFormat, given, family)
		if len(base) > maxLogin {
			base = strings.TrimRight(base[:maxLogin], "._-")
		}
	}
	if base == "" {
		return Identity{}, FieldErrors{"family_name": "required"}
	}
	mailLocal, _, _ := strings.Cut(org.MailAddress(given, family, o.MailDomain), "@")
	for n := 1; n < 100; n++ {
		id := Identity{Login: base, Mail: mailLocal}
		if n > 1 {
			suffix := strconv.Itoa(n)
			if login != "" {
				// An explicit login is never changed.
				return Identity{}, FieldErrors{"login": "taken"}
			}
			id.Login = strings.TrimRight(base[:min(len(base), maxLogin-len(suffix))], "._-") + suffix
			id.Mail = mailLocal + suffix
		}
		if id.Mail == "" {
			id.Mail = id.Login
		}
		id.Mail += "@" + o.MailDomain
		id.UPN = id.Login + "@" + o.MailDomain
		taken, err := d.LoginTaken(ctx, id.Login)
		if err != nil {
			return Identity{}, fmt.Errorf("check login: %w", err)
		}
		if !taken {
			if taken, err = d.AddressTaken(ctx, id.Mail); err == nil && !taken {
				taken, err = d.AddressTaken(ctx, id.UPN)
			}
			if err != nil {
				return Identity{}, fmt.Errorf("check address: %w", err)
			}
		}
		if !taken {
			return id, nil
		}
	}
	return Identity{}, FieldErrors{"login": "taken"}
}

// cleanName trims a person's name and rejects control characters.
func cleanName(s string) (string, bool) {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 64 {
		return s, false
	}
	return s, !strings.ContainsFunc(s, unicode.IsControl)
}

func ptr[T any](v T) *T { return &v }

// IsValidation reports whether err is an input validation error.
func IsValidation(err error) (FieldErrors, bool) {
	var fe FieldErrors
	ok := errors.As(err, &fe)
	return fe, ok
}
