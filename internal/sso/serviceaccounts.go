package sso

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/dpnac/libreds/internal/directory"
)

// ErrServiceAccount means the account sits in an organisational unit of
// service accounts, which never sign in to the single sign-on. It is told
// only to whoever proved the account's password or ticket.
var ErrServiceAccount = errors.New("sso: service accounts do not sign in")

// maxServiceOUs bounds the list of service OUs.
const maxServiceOUs = 50

// serviceOUsTTL is how long the DNs of the service OUs are kept: an OU
// renamed or moved is followed within that time.
const serviceOUsTTL = time.Minute

// serviceOUCache keeps the DNs of the service OUs, resolved from their
// GUIDs (which survive a rename or a move).
type serviceOUCache struct {
	mu  sync.Mutex
	key string
	at  time.Time
	dns []*ldap.DN
}

// normalizeServiceOUs checks the OUs chosen as service OUs: existing
// organisational units (not the built-in containers such as CN=Users,
// which hold everyone), each once.
func (s *Service) normalizeServiceOUs(ctx context.Context, ids []string) ([]string, error) {
	out := []string{}
	if len(ids) == 0 {
		return out, nil
	}
	if len(ids) > maxServiceOUs {
		return nil, FieldErrors{"service_ous": "too_many"}
	}
	ous, err := s.dir.OUs(ctx)
	if err != nil {
		return nil, fmt.Errorf("list OUs: %w", err)
	}
	for _, id := range ids {
		id = strings.ToLower(strings.TrimSpace(id))
		i := slices.IndexFunc(ous, func(o directory.OU) bool { return strings.EqualFold(o.GUID, id) })
		if i < 0 || ous[i].Container || ous[i].Builtin {
			return nil, FieldErrors{"service_ous": "invalid"}
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

// serviceOUDNs returns the DNs of the service OUs (none when the list is
// empty: then the directory is not asked).
func (s *Service) serviceOUDNs(ctx context.Context, ids []string) ([]*ldap.DN, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	key := strings.Join(ids, ",")
	c := &s.svcOUs
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.key == key && s.now().Sub(c.at) < serviceOUsTTL {
		return c.dns, nil
	}
	ous, err := s.dir.OUs(ctx)
	if err != nil {
		return nil, fmt.Errorf("list OUs: %w", err)
	}
	var dns []*ldap.DN
	for _, o := range ous {
		if !slices.ContainsFunc(ids, func(id string) bool { return strings.EqualFold(id, o.GUID) }) {
			continue
		}
		dn, err := ldap.ParseDN(o.DN)
		if err != nil {
			return nil, fmt.Errorf("parse OU %q: %w", o.DN, err)
		}
		dns = append(dns, dn)
	}
	c.key, c.at, c.dns = key, s.now(), dns
	return dns, nil
}

// inServiceOU reports whether the account sits in one of the OUs, or
// below one.
func inServiceOU(dns []*ldap.DN, u directory.User) bool {
	if len(dns) == 0 {
		return false
	}
	udn, err := ldap.ParseDN(u.DN)
	if err != nil {
		return false
	}
	for _, dn := range dns {
		if dn.AncestorOfFold(udn) {
			return true
		}
	}
	return false
}

// IsServiceAccount reports whether an account is a service account (it
// sits in a service OU): such accounts never sign in to the single
// sign-on, so they are never asked to set up a second factor either.
func (s *Service) IsServiceAccount(ctx context.Context, u directory.User) (bool, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return false, err
	}
	dns, err := s.serviceOUDNs(ctx, st.ServiceOUs)
	if err != nil {
		return false, err
	}
	return inServiceOU(dns, u), nil
}

// ServiceAccountMatcher returns a test for "is a service account", with
// the service OUs read once (lists of accounts).
func (s *Service) ServiceAccountMatcher(ctx context.Context) (func(directory.User) bool, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	dns, err := s.serviceOUDNs(ctx, st.ServiceOUs)
	if err != nil {
		return nil, err
	}
	return func(u directory.User) bool { return inServiceOU(dns, u) }, nil
}

// RevokeIfService ends the sessions and tokens of an account that became
// a service account (moved into a service OU).
func (s *Service) RevokeIfService(ctx context.Context, u directory.User) error {
	svc, err := s.IsServiceAccount(ctx, u)
	if err != nil || !svc {
		return err
	}
	if _, err := s.RevokeUser(ctx, u); err != nil {
		return err
	}
	return nil
}

// revokeServiceOUs ends the sessions and tokens of the accounts in OUs
// newly chosen as service OUs.
func (s *Service) revokeServiceOUs(ctx context.Context, added []string) {
	if len(added) == 0 {
		return
	}
	s.svcOUs.mu.Lock()
	s.svcOUs.key = ""
	s.svcOUs.mu.Unlock()
	dns, err := s.serviceOUDNs(ctx, added)
	if err != nil {
		s.log.Warn("sso: service OUs", "err", err)
		return
	}
	users, err := s.dir.Users(ctx)
	if err != nil {
		s.log.Warn("sso: service OUs: list users", "err", err)
		return
	}
	n := 0
	for _, u := range users {
		if !inServiceOU(dns, u) {
			continue
		}
		if _, err := s.RevokeUser(ctx, u); err != nil {
			s.log.Warn("sso: service OUs: revoke", "user", u.Login, "err", err)
			continue
		}
		n++
	}
	s.log.Info("sso: service accounts signed out", "accounts", n)
	// The cache now holds the added OUs only: read the whole list again.
	s.svcOUs.mu.Lock()
	s.svcOUs.key = ""
	s.svcOUs.mu.Unlock()
}
