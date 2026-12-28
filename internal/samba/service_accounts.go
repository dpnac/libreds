package samba

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/dpnac/libreds/internal/directory"
)

// ServiceAccountMarker ends the description of the service accounts
// LibreDS manages: an existing account without it is never taken over.
const ServiceAccountMarker = "(compte géré par LibreDS)"

// Encryption types of a service account: AES 128 and 256 only
// (msDS-SupportedEncryptionTypes).
const aesOnly = 0x18

// uacDontExpirePassword: the service account's password is rotated by
// LibreDS, not by the domain's maximum password age.
const uacDontExpirePassword = 0x10000

// Realm is the Kerberos realm of the domain (its DNS name, upper case).
func (d *Directory) Realm() string {
	dn, err := ldap.ParseDN(d.base)
	if err != nil {
		return ""
	}
	var parts []string
	for _, r := range dn.RDNs {
		for _, a := range r.Attributes {
			if strings.EqualFold(a.Type, "DC") {
				parts = append(parts, a.Value)
			}
		}
	}
	return strings.ToUpper(strings.Join(parts, "."))
}

// SetServiceAccount creates or updates a service account: a computer
// account NAME$ (not a person: it is neither listed among the users nor
// able to sign in to the console or the single sign-on) holding the
// service principal names spns, AES keys only, with the given password.
// It returns the key version number. A computer named NAME that LibreDS
// did not create is refused (directory.ErrExists), as is a principal
// name another account holds.
func (d *Directory) SetServiceAccount(ctx context.Context, name, description string, spns []string, password string) (int, error) {
	if !ValidComputerName(name) {
		return 0, fmt.Errorf("%w: account name %q", directory.ErrInvalidValue, name)
	}
	if password == "" || len(spns) == 0 {
		return 0, errors.New("samba: a password and service principal names are required")
	}
	description = strings.TrimSpace(description) + " " + ServiceAccountMarker
	c, err := d.conn(ctx)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	upper := strings.ToUpper(name)
	sam := upper + "$"
	if err := d.principalsFree(c, sam, spns); err != nil {
		return 0, err
	}
	e, err := d.serviceAccountEntry(c, upper)
	switch {
	case errors.Is(err, directory.ErrNotFound):
		if taken, err := d.loginTaken(c, sam); err != nil {
			return 0, err
		} else if taken {
			return 0, fmt.Errorf("%w: account %s", directory.ErrExists, sam)
		}
		req := ldap.NewAddRequest("CN="+ldap.EscapeDN(upper)+","+d.ComputersOU(), nil)
		req.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user", "computer"})
		req.Attribute("sAMAccountName", []string{sam})
		req.Attribute("userAccountControl", []string{strconv.Itoa(uacWorkstationTrust | uacDontExpirePassword)})
		req.Attribute("description", []string{description})
		req.Attribute("servicePrincipalName", spns)
		req.Attribute("msDS-SupportedEncryptionTypes", []string{strconv.Itoa(aesOnly)})
		req.Attribute("unicodePwd", []string{unicodePwd(password)})
		if err := c.Add(req); err != nil {
			return 0, mapErr(err)
		}
	case err != nil:
		return 0, err
	default:
		if !strings.HasSuffix(attr(e, "description"), ServiceAccountMarker) {
			return 0, fmt.Errorf("%w: computer %s not managed by LibreDS", directory.ErrExists, upper)
		}
		req := ldap.NewModifyRequest(e.DN, nil)
		req.Replace("description", []string{description})
		req.Replace("servicePrincipalName", spns)
		req.Replace("msDS-SupportedEncryptionTypes", []string{strconv.Itoa(aesOnly)})
		req.Replace("unicodePwd", []string{unicodePwd(password)})
		if err := c.Modify(req); err != nil {
			return 0, mapErr(err)
		}
	}
	if e, err = d.serviceAccountEntry(c, upper); err != nil {
		return 0, fmt.Errorf("samba: read back %s: %w", sam, err)
	}
	kvno := int(attrInt(e, "msDS-KeyVersionNumber"))
	if kvno == 0 {
		return 0, fmt.Errorf("samba: no key version number for %s", sam)
	}
	return kvno, nil
}

// principalsFree refuses a service principal name an account other than
// sam holds (*directory.PrincipalTakenError).
func (d *Directory) principalsFree(c *ldap.Conn, sam string, spns []string) error {
	for _, spn := range spns {
		es, err := search(c, d.base, ldap.ScopeWholeSubtree,
			"(servicePrincipalName="+ldap.EscapeFilter(spn)+")", []string{"sAMAccountName"})
		if err != nil {
			return err
		}
		for _, e := range es {
			if !strings.EqualFold(attr(e, "sAMAccountName"), sam) {
				return &directory.PrincipalTakenError{Principal: spn, Holder: attr(e, "sAMAccountName")}
			}
		}
	}
	return nil
}

// SetServicePrincipals replaces the service principal names of a service
// account LibreDS created, keeping its password and keys (Samba derives
// a computer account's keys from its own name, not from its principals).
// A principal name another account holds is refused
// (*directory.PrincipalTakenError).
func (d *Directory) SetServicePrincipals(ctx context.Context, name string, spns []string) error {
	if len(spns) == 0 {
		return errors.New("samba: service principal names are required")
	}
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	upper := strings.ToUpper(name)
	e, err := d.serviceAccountEntry(c, upper)
	if err != nil {
		return err
	}
	if !strings.HasSuffix(attr(e, "description"), ServiceAccountMarker) {
		return fmt.Errorf("%w: computer %s not managed by LibreDS", directory.ErrExists, upper)
	}
	if err := d.principalsFree(c, upper+"$", spns); err != nil {
		return err
	}
	req := ldap.NewModifyRequest(e.DN, nil)
	req.Replace("servicePrincipalName", spns)
	return mapErr(c.Modify(req))
}

// DeleteServiceAccount deletes a service account LibreDS created; a
// missing one is no error.
func (d *Directory) DeleteServiceAccount(ctx context.Context, name string) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.serviceAccountEntry(c, strings.ToUpper(name))
	if errors.Is(err, directory.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !strings.HasSuffix(attr(e, "description"), ServiceAccountMarker) {
		return directory.ErrProtected
	}
	return mapErr(c.Del(ldap.NewDelRequest(e.DN, nil)))
}

func (d *Directory) serviceAccountEntry(c *ldap.Conn, upper string) (*ldap.Entry, error) {
	if !ValidComputerName(upper) {
		return nil, fmt.Errorf("%w: account name %q", directory.ErrInvalidValue, upper)
	}
	es, err := search(c, d.base, ldap.ScopeWholeSubtree,
		"(&(objectClass=computer)(sAMAccountName="+ldap.EscapeFilter(upper+"$")+"))",
		[]string{"sAMAccountName", "description", "msDS-KeyVersionNumber"})
	if err != nil {
		return nil, err
	}
	if len(es) == 0 {
		return nil, directory.ErrNotFound
	}
	return es[0], nil
}
