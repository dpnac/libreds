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
	alt := ""
	// The implicit names of an account, as Windows accepts them:
	// login@<AD domain> and DOMAIN\login (first label of the domain).
	if local, domain, ok := strings.Cut(name, "@"); ok && local != "" && strings.EqualFold(domain, d.cfg.Domain) {
		alt = "(sAMAccountName=" + ldap.EscapeFilter(local) + ")"
	} else if dom, login, ok := strings.Cut(name, `\`); ok && login != "" && strings.EqualFold(dom, strings.Split(d.cfg.Domain, ".")[0]) {
		alt = "(sAMAccountName=" + ldap.EscapeFilter(login) + ")"
	}
	filter := "(&" + userFilter + "(|(sAMAccountName=" + e + ")(userPrincipalName=" + e + ")(mail=" + e + ")(proxyAddresses=smtp:" + e + ")" + alt + "))"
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

// GroupsOf returns every group the account with this DN belongs to,
// directly or through nested groups (LDAP_MATCHING_RULE_IN_CHAIN).
func (d *Directory) GroupsOf(ctx context.Context, dn string) ([]directory.Group, error) {
	if dn == "" {
		return nil, directory.ErrNotFound
	}
	c, err := d.conn(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	filter := "(&" + groupFilter + "(member:1.2.840.113556.1.4.1941:=" + ldap.EscapeFilter(dn) + "))"
	es, err := search(c, d.base, ldap.ScopeWholeSubtree, filter, groupAttrs)
	if err != nil {
		return nil, err
	}
	out := make([]directory.Group, 0, len(es))
	for _, e := range es {
		out = append(out, toGroup(e))
	}
	return out, nil
}

// ChangePassword changes a user's own password with the change operation
// (old value removed, new one added): the domain checks the old password
// and applies its whole policy (history, minimum age) as for a change made
// from a Windows session. It works for temporary and expired passwords,
// which a bind refuses. A wrong current password is
// directory.ErrInvalidCredentials (and counts as a bad password attempt).
func (d *Directory) ChangePassword(ctx context.Context, u directory.User, current, next string) error {
	if u.DN == "" || current == "" {
		return directory.ErrInvalidCredentials
	}
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	m := ldap.NewModifyRequest(u.DN, nil)
	m.Delete("unicodePwd", []string{unicodePwd(current)})
	m.Add("unicodePwd", []string{unicodePwd(next)})
	return changeErr(c.Modify(m))
}

// wrongOldPassword is the Windows error (ERROR_INVALID_PASSWORD) a change
// fails with when the old password does not match; policy failures carry
// 0000052D (ERROR_PASSWORD_RESTRICTION).
const wrongOldPassword = "00000056"

func changeErr(err error) error {
	if err == nil {
		return nil
	}
	var le *ldap.Error
	if errors.As(err, &le) && le.ResultCode == ldap.LDAPResultConstraintViolation &&
		strings.Contains(le.Err.Error(), wrongOldPassword) {
		return directory.ErrInvalidCredentials
	}
	return mapErr(err)
}

// CheckTemporaryPassword checks the password of an account that must
// change it at the next logon, which a bind refuses even when it is right.
// It asks the domain to change the password to itself: a wrong password
// fails with ERROR_INVALID_PASSWORD, a right one with a password
// restriction (history, minimum age). When the domain keeps no history and
// accepts the change, the value is the same and the account is put back
// to "must change at next logon".
func (d *Directory) CheckTemporaryPassword(ctx context.Context, u directory.User, password string) (bool, error) {
	if u.DN == "" || password == "" {
		return false, nil
	}
	c, err := d.conn(ctx)
	if err != nil {
		return false, err
	}
	defer c.Close()
	m := ldap.NewModifyRequest(u.DN, nil)
	m.Delete("unicodePwd", []string{unicodePwd(password)})
	m.Add("unicodePwd", []string{unicodePwd(password)})
	err = changeErr(c.Modify(m))
	switch {
	case errors.Is(err, directory.ErrInvalidCredentials):
		return false, nil
	case errors.Is(err, directory.ErrPasswordPolicy):
		return true, nil
	case err == nil:
		if err := mapErr(c.Modify(pwdLastSetReq(u.DN, true))); err != nil {
			return false, fmt.Errorf("check temporary password: restore must change: %w", err)
		}
		return true, nil
	}
	return false, fmt.Errorf("check temporary password: %w", err)
}
