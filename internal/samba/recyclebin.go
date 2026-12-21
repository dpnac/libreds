package samba

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/dpnac/libreds/internal/directory"
)

// The AD Recycle Bin optional feature is never enabled: Samba keeps the
// attributes of the objects deleted under it but cannot bring them back
// (the reanimation fails on the attributes it kept). Deleted objects are
// plain tombstones, reanimated as Windows does without the feature: same
// objectGUID and objectSid, the other attributes are set again by LibreDS
// from the copy it keeps (dirsvc).

// showDeletedOID is the LDAP_SERVER_SHOW_DELETED control: searches and
// modifications reach the tombstones.
const showDeletedOID = "1.2.840.113556.1.4.417"

// defaultTombstoneLifetime is the lifetime when tombstoneLifetime is not
// set, as in Samba (and Windows since 2003 SP1).
const defaultTombstoneLifetime = 180 * 24 * time.Hour

// delMark separates the former RDN value from the GUID in a tombstone's
// name ("Name\nDEL:<guid>").
const delMark = "\nDEL:"

var deletedAttrs = []string{
	"objectGUID", "objectClass", "name", "sAMAccountName", "objectSid", "lastKnownParent",
	"userAccountControl", "whenChanged",
}

const deletedFilter = "(&(isDeleted=TRUE)(|(objectClass=user)(objectClass=group)(objectClass=organizationalUnit)))"

func showDeleted() []ldap.Control {
	return []ldap.Control{ldap.NewControlString(showDeletedOID, true, "")}
}

// deletedObjectsDN is the well-known container of the tombstones.
func (d *Directory) deletedObjectsDN() string { return "CN=Deleted Objects," + d.base }

// toDeleted reads a tombstone; ok is false for objects LibreDS does not
// restore (computers, other classes).
func toDeleted(e *ldap.Entry) (directory.DeletedObject, bool) {
	classes := e.GetAttributeValues("objectClass")
	has := func(c string) bool {
		return slices.ContainsFunc(classes, func(v string) bool { return strings.EqualFold(v, c) })
	}
	o := directory.DeletedObject{
		GUID:            guidString(e.GetRawAttributeValue("objectGUID")),
		Login:           attr(e, "sAMAccountName"),
		SID:             sidString(e.GetRawAttributeValue("objectSid")),
		LastKnownParent: attr(e, "lastKnownParent"),
		DeletedAt:       generalizedTime(attr(e, "whenChanged")),
		DN:              e.DN,
	}
	switch {
	case has("computer"):
		return o, false
	case has("user"):
		o.Kind = directory.KindUser
		o.Enabled = attrInt(e, "userAccountControl")&uacDisabled == 0
	case has("group"):
		o.Kind = directory.KindGroup
	case has("organizationalUnit"):
		o.Kind = directory.KindOU
	default:
		return o, false
	}
	if o.GUID == "" {
		return o, false
	}
	o.Name = tombstoneName(attr(e, "name"))
	o.ParentGUID = deletedGUID(o.LastKnownParent)
	return o, true
}

// tombstoneName returns the former RDN value of a tombstone's name.
func tombstoneName(name string) string {
	if i := strings.LastIndex(name, delMark); i >= 0 {
		return name[:i]
	}
	return name
}

// deletedGUID returns the GUID of a tombstone from its DN; "" for the DN
// of a live object.
func deletedGUID(dn string) string {
	p, err := ldap.ParseDN(dn)
	if err != nil || len(p.RDNs) == 0 || len(p.RDNs[0].Attributes) != 1 {
		return ""
	}
	v := p.RDNs[0].Attributes[0].Value
	i := strings.LastIndex(v, delMark)
	if i < 0 {
		return ""
	}
	if _, err := guidBytes(v[i+len(delMark):]); err != nil {
		return ""
	}
	return strings.ToLower(v[i+len(delMark):])
}

// DeletedObjects implements directory.RecycleBinProvider: the deleted
// users, groups and organisational units, most recent first.
func (d *Directory) DeletedObjects(ctx context.Context) ([]directory.DeletedObject, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	req := ldap.NewSearchRequest(d.deletedObjectsDN(), ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 0, 0, false,
		deletedFilter, deletedAttrs, showDeleted())
	res, err := c.SearchWithPaging(req, 500)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return []directory.DeletedObject{}, nil
		}
		return nil, fmt.Errorf("ldap search deleted objects: %w", err)
	}
	out := make([]directory.DeletedObject, 0, len(res.Entries))
	for _, e := range res.Entries {
		if o, ok := toDeleted(e); ok {
			out = append(out, o)
		}
	}
	slices.SortFunc(out, func(a, b directory.DeletedObject) int {
		if c := b.DeletedAt.Compare(a.DeletedAt); c != 0 {
			return c
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out, nil
}

// DeletedObject implements directory.RecycleBinProvider.
func (d *Directory) DeletedObject(ctx context.Context, id string) (directory.DeletedObject, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return directory.DeletedObject{}, err
	}
	defer c.Close()
	o, _, err := d.deletedEntry(c, id)
	return o, err
}

// deletedEntry returns a tombstone and its userAccountControl.
func (d *Directory) deletedEntry(c *ldap.Conn, id string) (directory.DeletedObject, int64, error) {
	raw, err := guidBytes(id)
	if err != nil {
		return directory.DeletedObject{}, 0, directory.ErrNotFound
	}
	req := ldap.NewSearchRequest(d.deletedObjectsDN(), ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 0, 0, false,
		"(&"+deletedFilter+"(objectGUID="+ldapBinary(raw)+"))", deletedAttrs, showDeleted())
	res, err := c.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.DeletedObject{}, 0, directory.ErrNotFound
		}
		return directory.DeletedObject{}, 0, fmt.Errorf("ldap search deleted object: %w", err)
	}
	if len(res.Entries) != 1 {
		return directory.DeletedObject{}, 0, directory.ErrNotFound
	}
	o, ok := toDeleted(res.Entries[0])
	if !ok {
		return directory.DeletedObject{}, 0, directory.ErrNotFound
	}
	return o, attrInt(res.Entries[0], "userAccountControl"), nil
}

// RestoreObject implements directory.RecycleBinProvider. The tombstone is
// reanimated by one modification (isDeleted removed, new DN); a user
// account never comes back usable before LibreDS has given it a password.
func (d *Directory) RestoreObject(ctx context.Context, id, parent string) (string, error) {
	if !under(parent, d.base) || under(parent, d.deletedObjectsDN()) {
		return "", directory.ErrParentMissing
	}
	c, err := d.conn(ctx)
	if err != nil {
		return "", err
	}
	defer c.Close()
	o, uac, err := d.deletedEntry(c, id)
	if err != nil {
		return "", err
	}
	ps, err := search(c, parent, ldap.ScopeBaseObject, "(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=domainDNS))", []string{"objectGUID"})
	if errors.Is(err, directory.ErrNotFound) || (err == nil && len(ps) != 1) {
		return "", directory.ErrParentMissing
	}
	if err != nil {
		return "", err
	}
	if o.Login != "" {
		taken, err := d.loginTaken(c, o.Login)
		if err != nil {
			return "", err
		}
		if taken {
			return "", fmt.Errorf("%w: %s", directory.ErrLoginTaken, o.Login)
		}
	}
	rdn := "CN="
	if o.Kind == directory.KindOU {
		rdn = "OU="
	}
	dn := rdn + ldap.EscapeDN(o.Name) + "," + ps[0].DN
	m := ldap.NewModifyRequest(o.DN, showDeleted())
	m.Delete("isDeleted", nil)
	m.Replace("distinguishedName", []string{dn})
	if o.Kind == directory.KindUser {
		// Samba refuses userAccountControl in the reanimation request:
		// the account comes back expired (no logon at all), then
		// disabled; LibreDS sets the expiry date again afterwards.
		m.Replace("accountExpires", []string{"1"})
	}
	if err := c.Modify(m); err != nil {
		return "", mapErr(err)
	}
	if o.Kind == directory.KindUser {
		if uac == 0 {
			uac = uacNormalAccount
		}
		m := ldap.NewModifyRequest(dn, nil)
		m.Replace("userAccountControl", []string{strconv.FormatInt(uac|uacDisabled, 10)})
		m.Replace("accountExpires", []string{"0"})
		if err := c.Modify(m); err != nil {
			return "", fmt.Errorf("disable restored account %s (left expired): %w", dn, mapErr(err))
		}
	}
	return dn, nil
}

// TombstoneLifetime implements directory.RecycleBinProvider: the
// tombstoneLifetime of the forest (CN=Directory Service), 180 days when
// it is not set.
func (d *Directory) TombstoneLifetime(ctx context.Context) (time.Duration, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	es, err := search(c, "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,"+d.base,
		ldap.ScopeBaseObject, "(objectClass=*)", []string{"tombstoneLifetime"})
	if errors.Is(err, directory.ErrNotFound) || (err == nil && len(es) != 1) {
		return defaultTombstoneLifetime, nil
	}
	if err != nil {
		return 0, err
	}
	days := attrInt(es[0], "tombstoneLifetime")
	if days <= 0 {
		return defaultTombstoneLifetime, nil
	}
	return time.Duration(days) * 24 * time.Hour, nil
}
