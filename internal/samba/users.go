package samba

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/dpnac/libreds/internal/directory"
)

const userFilter = "(&(objectCategory=person)(objectClass=user))"

var userAttrs = []string{
	"objectGUID", "objectSid", "sAMAccountName", "userPrincipalName", "givenName", "sn", "displayName", "cn",
	"mail", "proxyAddresses", "title", "department", "company", "physicalDeliveryOfficeName", "l", "co", "employeeType", "telephoneNumber", "mobile", "description", "manager", "memberOf",
	"userAccountControl", "msDS-User-Account-Control-Computed", "pwdLastSet", "lastLogonTimestamp",
	"accountExpires", "whenCreated", "whenChanged", "isCriticalSystemObject", "msDS-UserPasswordExpiryTimeComputed",
}

// msDS-User-Account-Control-Computed flags.
const (
	computedLockout    = 0x10
	computedPwdExpired = 0x800000
)

func toUser(e *ldap.Entry) directory.User {
	uac := attrInt(e, "userAccountControl")
	computed := attrInt(e, "msDS-User-Account-Control-Computed")
	pwdLastSet := attr(e, "pwdLastSet")
	u := directory.User{
		GUID:                 guidString(e.GetRawAttributeValue("objectGUID")),
		DN:                   e.DN,
		Login:                attr(e, "sAMAccountName"),
		UPN:                  attr(e, "userPrincipalName"),
		SID:                  sidString(e.GetRawAttributeValue("objectSid")),
		GivenName:            attr(e, "givenName"),
		FamilyName:           attr(e, "sn"),
		DisplayName:          attr(e, "displayName"),
		Mail:                 attr(e, "mail"),
		Aliases:              aliasesOf(e),
		Title:                attr(e, "title"),
		Department:           attr(e, "department"),
		Company:              attr(e, "company"),
		Office:               attr(e, "physicalDeliveryOfficeName"),
		City:                 attr(e, "l"),
		Country:              attr(e, "co"),
		EmployeeType:         attr(e, "employeeType"),
		Phone:                attr(e, "telephoneNumber"),
		Mobile:               attr(e, "mobile"),
		Description:          attr(e, "description"),
		Manager:              attr(e, "manager"),
		OU:                   parentDN(e.DN),
		MemberOf:             e.GetAttributeValues("memberOf"),
		Enabled:              uac&uacDisabled == 0,
		Locked:               computed&computedLockout != 0,
		MustChangePassword:   pwdLastSet == "0" || computed&computedPwdExpired != 0,
		PasswordLastSet:      fileTime(pwdLastSet),
		LastLogon:            fileTime(attr(e, "lastLogonTimestamp")),
		Expires:              fileTime(attr(e, "accountExpires")),
		PasswordNeverExpires: uac&uacDontExpirePwd != 0,
		PasswordExpires:      fileTime(attr(e, "msDS-UserPasswordExpiryTimeComputed")),
		Created:              generalizedTime(attr(e, "whenCreated")),
		Changed:              generalizedTime(attr(e, "whenChanged")),
		Builtin:              builtin(e),
	}
	if u.DisplayName == "" {
		u.DisplayName = attr(e, "cn")
	}
	if u.MemberOf == nil {
		u.MemberOf = []string{}
	}
	return u
}

// Users implements directory.UserProvider.
func (d *Directory) Users(ctx context.Context) ([]directory.User, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	es, err := search(c, d.base, ldap.ScopeWholeSubtree, userFilter, userAttrs)
	if err != nil {
		return nil, err
	}
	out := make([]directory.User, 0, len(es))
	for _, e := range es {
		out = append(out, toUser(e))
	}
	slices.SortFunc(out, func(a, b directory.User) int {
		return strings.Compare(strings.ToLower(a.Login), strings.ToLower(b.Login))
	})
	return out, nil
}

// User implements directory.UserProvider.
func (d *Directory) User(ctx context.Context, id string) (directory.User, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return directory.User{}, err
	}
	defer c.Close()
	return d.user(c, id)
}

func (d *Directory) user(c *ldap.Conn, id string) (directory.User, error) {
	e, err := d.userEntry(c, id)
	if err != nil {
		return directory.User{}, err
	}
	return toUser(e), nil
}

// userEntry checks that id is a user and returns its entry.
func (d *Directory) userEntry(c *ldap.Conn, id string) (*ldap.Entry, error) {
	raw, err := guidBytes(id)
	if err != nil {
		return nil, directory.ErrNotFound
	}
	es, err := search(c, d.base, ldap.ScopeWholeSubtree,
		"(&"+userFilter+"(objectGUID="+ldapBinary(raw)+"))", userAttrs)
	if err != nil {
		return nil, err
	}
	if len(es) != 1 {
		return nil, directory.ErrNotFound
	}
	return es[0], nil
}

// LoginTaken reports whether a sAMAccountName (of any object) exists.
func (d *Directory) LoginTaken(ctx context.Context, login string) (bool, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return false, err
	}
	defer c.Close()
	es, err := search(c, d.base, ldap.ScopeWholeSubtree,
		"(sAMAccountName="+ldap.EscapeFilter(login)+")", []string{"objectGUID"})
	if err != nil {
		return false, err
	}
	return len(es) > 0, nil
}

// CreateUser implements directory.UserProvider. Login, given and family
// names are required; the password must satisfy the domain policy.
func (d *Directory) CreateUser(ctx context.Context, in directory.UserInput) (directory.User, error) {
	login, given, family := deref(in.Login), deref(in.GivenName), deref(in.FamilyName)
	if login == "" || (given == "" && family == "") {
		return directory.User{}, errors.New("samba: login and name are required")
	}
	if in.Password == "" {
		return directory.User{}, errors.New("samba: a password is required")
	}
	display := deref(in.DisplayName)
	if display == "" {
		display = strings.TrimSpace(given + " " + family)
	}
	ou := deref(in.OU)
	if ou == "" {
		ou = d.UsersOU()
	}
	if !under(ou, d.base) {
		return directory.User{}, fmt.Errorf("%w: OU outside the domain", directory.ErrNotFound)
	}
	upn := deref(in.UPN)
	if upn == "" {
		upn = login + "@" + d.cfg.Domain
	}
	c, err := d.conn(ctx)
	if err != nil {
		return directory.User{}, err
	}
	defer c.Close()

	uac := uacNormalAccount
	if in.Enabled != nil && !*in.Enabled {
		uac |= uacDisabled
	}
	if in.PasswordNeverExpires != nil && *in.PasswordNeverExpires {
		uac |= uacDontExpirePwd
	}
	build := func(cn string) *ldap.AddRequest {
		req := ldap.NewAddRequest("CN="+ldap.EscapeDN(cn)+","+ou, nil)
		req.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user"})
		req.Attribute("sAMAccountName", []string{login})
		req.Attribute("userPrincipalName", []string{upn})
		req.Attribute("displayName", []string{display})
		req.Attribute("unicodePwd", []string{unicodePwd(in.Password)})
		req.Attribute("userAccountControl", []string{strconv.Itoa(uac)})
		addIf(req, "givenName", given)
		addIf(req, "sn", family)
		addIf(req, "mail", deref(in.Mail))
		addIf(req, "title", deref(in.Title))
		addIf(req, "department", deref(in.Department))
		addIf(req, "company", deref(in.Company))
		addIf(req, "physicalDeliveryOfficeName", deref(in.Office))
		addIf(req, "l", deref(in.City))
		addIf(req, "co", deref(in.Country))
		addIf(req, "employeeType", deref(in.EmployeeType))
		addIf(req, "telephoneNumber", deref(in.Phone))
		addIf(req, "mobile", deref(in.Mobile))
		addIf(req, "description", deref(in.Description))
		addIf(req, "manager", deref(in.Manager))
		if in.Expires != nil {
			req.Attribute("accountExpires", []string{toFileTime(in.Expires)})
		}
		return req
	}
	// Two people may share a name in one OU: fall back to "Name (login)".
	err = c.Add(build(display))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
		if taken, _ := d.loginTaken(c, login); !taken {
			err = c.Add(build(display + " (" + login + ")"))
		}
	}
	if err != nil {
		return directory.User{}, mapErr(err)
	}
	es, err := search(c, d.base, ldap.ScopeWholeSubtree, "(&"+userFilter+"(sAMAccountName="+ldap.EscapeFilter(login)+"))", userAttrs)
	if err != nil || len(es) != 1 {
		return directory.User{}, fmt.Errorf("samba: read back %s: %w", login, errors.Join(err, directory.ErrNotFound))
	}
	if in.MustChangePassword != nil && *in.MustChangePassword {
		if err := c.Modify(pwdLastSetReq(es[0].DN, true)); err != nil {
			return directory.User{}, mapErr(err)
		}
		return d.user(c, guidString(es[0].GetRawAttributeValue("objectGUID")))
	}
	return toUser(es[0]), nil
}

func (d *Directory) loginTaken(c *ldap.Conn, login string) (bool, error) {
	es, err := search(c, d.base, ldap.ScopeWholeSubtree, "(sAMAccountName="+ldap.EscapeFilter(login)+")", []string{"objectGUID"})
	return len(es) > 0, err
}

func pwdLastSetReq(dn string, mustChange bool) *ldap.ModifyRequest {
	m := ldap.NewModifyRequest(dn, nil)
	if mustChange {
		m.Replace("pwdLastSet", []string{"0"})
	} else {
		m.Replace("pwdLastSet", []string{"-1"})
	}
	return m
}

// UpdateUser implements directory.UserProvider.
func (d *Directory) UpdateUser(ctx context.Context, id string, in directory.UserInput) (directory.User, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return directory.User{}, err
	}
	defer c.Close()
	e, err := d.userEntry(c, id)
	if err != nil {
		return directory.User{}, err
	}
	m := ldap.NewModifyRequest(e.DN, nil)
	set := func(name string, v *string) {
		if v == nil || *v == attr(e, name) {
			return
		}
		if *v == "" {
			if attr(e, name) != "" {
				m.Delete(name, nil)
			}
			return
		}
		m.Replace(name, []string{*v})
	}
	set("sAMAccountName", in.Login)
	set("userPrincipalName", in.UPN)
	set("givenName", in.GivenName)
	set("sn", in.FamilyName)
	set("displayName", in.DisplayName)
	set("mail", in.Mail)
	setProxyAddresses(m, e, in.Mail, in.Aliases)
	set("title", in.Title)
	set("department", in.Department)
	set("company", in.Company)
	set("physicalDeliveryOfficeName", in.Office)
	set("l", in.City)
	set("co", in.Country)
	set("employeeType", in.EmployeeType)
	set("telephoneNumber", in.Phone)
	set("mobile", in.Mobile)
	set("description", in.Description)
	set("manager", in.Manager)
	if in.Enabled != nil || in.PasswordNeverExpires != nil {
		uac := attrInt(e, "userAccountControl")
		next := uac
		if in.Enabled != nil {
			next &^= uacDisabled
			if !*in.Enabled {
				next |= uacDisabled
			}
		}
		if in.PasswordNeverExpires != nil {
			next &^= uacDontExpirePwd
			if *in.PasswordNeverExpires {
				next |= uacDontExpirePwd
			}
		}
		if next != uac {
			m.Replace("userAccountControl", []string{strconv.FormatInt(next, 10)})
		}
	}
	if in.Expires != nil {
		m.Replace("accountExpires", []string{toFileTime(in.Expires)})
	}
	if len(m.Changes) > 0 {
		if err := c.Modify(m); err != nil {
			return directory.User{}, mapErr(err)
		}
	}
	if in.MustChangePassword != nil {
		if err := c.Modify(pwdLastSetReq(e.DN, *in.MustChangePassword)); err != nil {
			return directory.User{}, mapErr(err)
		}
	}
	// Keep the CN in step with the display name.
	if in.DisplayName != nil && *in.DisplayName != "" && *in.DisplayName != attr(e, "cn") {
		req := ldap.NewModifyDNRequest(e.DN, "CN="+ldap.EscapeDN(*in.DisplayName), true, "")
		if err := c.ModifyDN(req); err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
			return directory.User{}, mapErr(err)
		}
	}
	return d.user(c, id)
}

// SetPassword implements directory.UserProvider.
func (d *Directory) SetPassword(ctx context.Context, id, password string, mustChange bool) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.userEntry(c, id)
	if err != nil {
		return err
	}
	m := ldap.NewModifyRequest(e.DN, nil)
	m.Replace("unicodePwd", []string{unicodePwd(password)})
	if err := c.Modify(m); err != nil {
		return mapErr(err)
	}
	if mustChange {
		return mapErr(c.Modify(pwdLastSetReq(e.DN, true)))
	}
	return nil
}

// SetPasswordByLogin resets the password of the account with this
// sAMAccountName: for built-in accounts LibreDS does not list
// (Administrator).
func (d *Directory) SetPasswordByLogin(ctx context.Context, login, password string) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	es, err := search(c, d.base, ldap.ScopeWholeSubtree,
		"(&(objectClass=user)(sAMAccountName="+ldap.EscapeFilter(login)+"))", []string{"objectGUID"})
	if err != nil {
		return err
	}
	if len(es) != 1 {
		return fmt.Errorf("samba: %s: %w", login, directory.ErrNotFound)
	}
	m := ldap.NewModifyRequest(es[0].DN, nil)
	m.Replace("unicodePwd", []string{unicodePwd(password)})
	return mapErr(c.Modify(m))
}

// Unlock implements directory.UserProvider.
func (d *Directory) Unlock(ctx context.Context, id string) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.userEntry(c, id)
	if err != nil {
		return err
	}
	m := ldap.NewModifyRequest(e.DN, nil)
	m.Replace("lockoutTime", []string{"0"})
	return mapErr(c.Modify(m))
}

// MoveUser implements directory.UserProvider.
func (d *Directory) MoveUser(ctx context.Context, id, ou string) (directory.User, error) {
	if !under(ou, d.base) {
		return directory.User{}, fmt.Errorf("%w: OU outside the domain", directory.ErrNotFound)
	}
	c, err := d.conn(ctx)
	if err != nil {
		return directory.User{}, err
	}
	defer c.Close()
	e, err := d.userEntry(c, id)
	if err != nil {
		return directory.User{}, err
	}
	if !sameDN(parentDN(e.DN), ou) {
		p, _ := ldap.ParseDN(e.DN)
		err := c.ModifyDN(ldap.NewModifyDNRequest(e.DN, rdnString(p.RDNs[0]), true, ou))
		// A namesake already lives there: fall back to "Name (login)".
		if ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
			cn := attr(e, "displayName")
			if cn == "" {
				cn = attr(e, "cn")
			}
			cn += " (" + attr(e, "sAMAccountName") + ")"
			err = c.ModifyDN(ldap.NewModifyDNRequest(e.DN, "CN="+ldap.EscapeDN(cn), true, ou))
		}
		if err != nil {
			return directory.User{}, mapErr(err)
		}
	}
	return d.user(c, id)
}

// DeleteUser implements directory.UserProvider. Built-in accounts are
// refused.
func (d *Directory) DeleteUser(ctx context.Context, id string) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.userEntry(c, id)
	if err != nil {
		return err
	}
	if builtin(e) {
		return directory.ErrProtected
	}
	return mapErr(c.Del(ldap.NewDelRequest(e.DN, nil)))
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(*s)
}

func addIf(req *ldap.AddRequest, name, v string) {
	if v != "" {
		req.Attribute(name, []string{v})
	}
}

// AddressTaken reports whether an object already uses addr as its mail,
// one of its SMTP proxy addresses or its UPN.
func (d *Directory) AddressTaken(ctx context.Context, addr string) (bool, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return false, err
	}
	defer c.Close()
	e := ldap.EscapeFilter(addr)
	es, err := search(c, d.base, ldap.ScopeWholeSubtree,
		"(|(mail="+e+")(proxyAddresses=smtp:"+e+")(userPrincipalName="+e+"))", []string{"objectGUID"})
	if err != nil {
		return false, err
	}
	return len(es) > 0, nil
}
