package samba

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/dpnac/libreds/internal/directory"
)

// FindUser returns the user whose sAMAccountName, userPrincipalName or
// e-mail address (mail or an smtp: proxy address) is name. A name that
// matches no account, or several, is directory.ErrNotFound.
func (d *Directory) FindUser(ctx context.Context, name string) (directory.User, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return directory.User{}, directory.ErrNotFound
	}
	c, err := d.conn(ctx)
	if err != nil {
		return directory.User{}, err
	}
	defer c.Close()
	e := ldap.EscapeFilter(name)
	filter := "(&" + userFilter + "(|(sAMAccountName=" + e + ")(userPrincipalName=" + e + ")(mail=" + e + ")(proxyAddresses=smtp:" + e + ")))"
	es, err := search(c, d.base, ldap.ScopeWholeSubtree, filter, userAttrs)
	if err != nil {
		return directory.User{}, err
	}
	if len(es) != 1 {
		return directory.User{}, directory.ErrNotFound
	}
	return toUser(es[0]), nil
}

// CheckPassword checks a user's password with an LDAP simple bind as that
// user on the first reachable controller. A wrong password, or an account
// the domain refuses (disabled, locked, expired), is (false, nil). A failed
// bind counts as a bad password attempt for the domain lockout policy, as
// any other logon would.
func (d *Directory) CheckPassword(ctx context.Context, u directory.User, password string) (bool, error) {
	if password == "" {
		return false, nil // an empty password would be an anonymous bind
	}
	// Bind with the DN found by FindUser: a UPN could also match another
	// account's implicit login@realm name.
	bindAs := u.DN
	if bindAs == "" {
		return false, errors.New("check password: account without DN")
	}
	var errs []error
	for _, s := range d.cfg.Servers {
		c, err := d.dialTLS(ctx, s)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.Hostname, err))
			continue
		}
		err = c.Bind(bindAs, password)
		c.Close()
		if err == nil {
			return true, nil
		}
		var le *ldap.Error
		if errors.As(err, &le) && le.ResultCode == ldap.LDAPResultInvalidCredentials {
			return false, nil
		}
		errs = append(errs, fmt.Errorf("%s: bind: %w", s.Hostname, err))
	}
	return false, fmt.Errorf("%w: %w", directory.ErrUnavailable, errors.Join(errs...))
}
