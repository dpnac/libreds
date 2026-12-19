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

const groupFilter = "(objectClass=group)"

var groupAttrs = []string{
	"objectGUID", "sAMAccountName", "cn", "description", "mail", "proxyAddresses", "groupType", "managedBy",
	"member", "memberOf", "whenCreated", "whenChanged", "isCriticalSystemObject",
}

func toGroup(e *ldap.Entry) directory.Group {
	gt := attrInt(e, "groupType")
	g := directory.Group{
		GUID:        guidString(e.GetRawAttributeValue("objectGUID")),
		DN:          e.DN,
		Name:        attr(e, "sAMAccountName"),
		Description: attr(e, "description"),
		Mail:        attr(e, "mail"),
		Aliases:     aliasesOf(e),
		Type:        directory.GroupDistribution,
		OU:          parentDN(e.DN),
		ManagedBy:   attr(e, "managedBy"),
		Members:     e.GetAttributeValues("member"),
		MemberOf:    e.GetAttributeValues("memberOf"),
		Created:     generalizedTime(attr(e, "whenCreated")),
		Changed:     generalizedTime(attr(e, "whenChanged")),
		Builtin:     builtin(e),
	}
	if g.Name == "" {
		g.Name = attr(e, "cn")
	}
	if gt < 0 { // the security flag is the sign bit of the int32
		g.Type = directory.GroupSecurity
	}
	switch {
	case gt&gtDomainLocal != 0:
		g.Scope = directory.ScopeDomainLocal
	case gt&gtUniversal != 0:
		g.Scope = directory.ScopeUniversal
	default:
		g.Scope = directory.ScopeGlobal
	}
	if g.Members == nil {
		g.Members = []string{}
	}
	if g.MemberOf == nil {
		g.MemberOf = []string{}
	}
	return g
}

// groupTypeValue encodes type and scope as a groupType integer.
func groupTypeValue(typ, scope string) (int32, error) {
	var v int32
	switch scope {
	case directory.ScopeGlobal, "":
		v = gtGlobal
	case directory.ScopeDomainLocal:
		v = gtDomainLocal
	case directory.ScopeUniversal:
		v = gtUniversal
	default:
		return 0, fmt.Errorf("samba: unknown group scope %q", scope)
	}
	switch typ {
	case directory.GroupSecurity, "":
		v |= gtSecurity
	case directory.GroupDistribution:
	default:
		return 0, fmt.Errorf("samba: unknown group type %q", typ)
	}
	return v, nil
}

// Groups implements directory.GroupProvider.
func (d *Directory) Groups(ctx context.Context) ([]directory.Group, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	es, err := search(c, d.base, ldap.ScopeWholeSubtree, groupFilter, groupAttrs)
	if err != nil {
		return nil, err
	}
	out := make([]directory.Group, 0, len(es))
	for _, e := range es {
		out = append(out, toGroup(e))
	}
	slices.SortFunc(out, func(a, b directory.Group) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out, nil
}

func (d *Directory) groupEntry(c *ldap.Conn, id string) (*ldap.Entry, error) {
	raw, err := guidBytes(id)
	if err != nil {
		return nil, directory.ErrNotFound
	}
	es, err := search(c, d.base, ldap.ScopeWholeSubtree, "(&"+groupFilter+"(objectGUID="+ldapBinary(raw)+"))", groupAttrs)
	if err != nil {
		return nil, err
	}
	if len(es) != 1 {
		return nil, directory.ErrNotFound
	}
	return es[0], nil
}

// Group implements directory.GroupProvider.
func (d *Directory) Group(ctx context.Context, id string) (directory.Group, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return directory.Group{}, err
	}
	defer c.Close()
	e, err := d.groupEntry(c, id)
	if err != nil {
		return directory.Group{}, err
	}
	return toGroup(e), nil
}

// CreateGroup implements directory.GroupProvider. Groups go to
// OU=Groupes unless in.OU says otherwise.
func (d *Directory) CreateGroup(ctx context.Context, in directory.GroupInput) (directory.Group, error) {
	name := deref(in.Name)
	if name == "" {
		return directory.Group{}, errors.New("samba: a group name is required")
	}
	typ := deref(in.Type)
	scope := deref(in.Scope)
	if scope == "" && typ == directory.GroupDistribution {
		scope = directory.ScopeUniversal
	}
	gt, err := groupTypeValue(typ, scope)
	if err != nil {
		return directory.Group{}, err
	}
	ou := deref(in.OU)
	if ou == "" {
		ou = d.GroupsOU()
	}
	if !under(ou, d.base) {
		return directory.Group{}, fmt.Errorf("%w: OU outside the domain", directory.ErrNotFound)
	}
	c, err := d.conn(ctx)
	if err != nil {
		return directory.Group{}, err
	}
	defer c.Close()
	if taken, err := d.loginTaken(c, name); err != nil {
		return directory.Group{}, err
	} else if taken {
		return directory.Group{}, directory.ErrExists
	}
	req := ldap.NewAddRequest("CN="+ldap.EscapeDN(name)+","+ou, nil)
	req.Attribute("objectClass", []string{"top", "group"})
	req.Attribute("sAMAccountName", []string{name})
	req.Attribute("groupType", []string{strconv.FormatInt(int64(gt), 10)})
	addIf(req, "description", deref(in.Description))
	addIf(req, "mail", deref(in.Mail))
	addIf(req, "managedBy", deref(in.ManagedBy))
	if err := c.Add(req); err != nil {
		return directory.Group{}, mapErr(err)
	}
	es, err := search(c, req.DN, ldap.ScopeBaseObject, groupFilter, groupAttrs)
	if err != nil || len(es) != 1 {
		return directory.Group{}, fmt.Errorf("samba: read back %s: %w", name, errors.Join(err, directory.ErrNotFound))
	}
	return toGroup(es[0]), nil
}

// UpdateGroup implements directory.GroupProvider. Renaming changes both
// sAMAccountName and CN.
func (d *Directory) UpdateGroup(ctx context.Context, id string, in directory.GroupInput) (directory.Group, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return directory.Group{}, err
	}
	defer c.Close()
	e, err := d.groupEntry(c, id)
	if err != nil {
		return directory.Group{}, err
	}
	if builtin(e) && in.Name != nil && *in.Name != attr(e, "sAMAccountName") {
		return directory.Group{}, directory.ErrProtected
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
	set("description", in.Description)
	set("mail", in.Mail)
	setProxyAddresses(m, e, in.Mail, in.Aliases)
	set("managedBy", in.ManagedBy)
	set("sAMAccountName", in.Name)
	if in.Type != nil || in.Scope != nil {
		cur := toGroup(e)
		typ, scope := cur.Type, cur.Scope
		if in.Type != nil {
			typ = *in.Type
		}
		if in.Scope != nil {
			scope = *in.Scope
		}
		gt, err := groupTypeValue(typ, scope)
		if err != nil {
			return directory.Group{}, err
		}
		if int64(gt) != attrInt(e, "groupType") {
			m.Replace("groupType", []string{strconv.FormatInt(int64(gt), 10)})
		}
	}
	if len(m.Changes) > 0 {
		if err := c.Modify(m); err != nil {
			return directory.Group{}, mapErr(err)
		}
	}
	if in.Name != nil && *in.Name != "" && *in.Name != attr(e, "cn") {
		if err := c.ModifyDN(ldap.NewModifyDNRequest(e.DN, "CN="+ldap.EscapeDN(*in.Name), true, "")); err != nil {
			return directory.Group{}, mapErr(err)
		}
	}
	e, err = d.groupEntry(c, id)
	if err != nil {
		return directory.Group{}, err
	}
	return toGroup(e), nil
}

// DeleteGroup implements directory.GroupProvider.
func (d *Directory) DeleteGroup(ctx context.Context, id string) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.groupEntry(c, id)
	if err != nil {
		return err
	}
	if builtin(e) {
		return directory.ErrProtected
	}
	return mapErr(c.Del(ldap.NewDelRequest(e.DN, nil)))
}

// AddMembers implements directory.GroupProvider. Members already present
// are skipped.
func (d *Directory) AddMembers(ctx context.Context, id string, members []string) error {
	return d.changeMembers(ctx, id, members, true)
}

// RemoveMembers implements directory.GroupProvider. Absent members are
// skipped.
func (d *Directory) RemoveMembers(ctx context.Context, id string, members []string) error {
	return d.changeMembers(ctx, id, members, false)
}

func (d *Directory) changeMembers(ctx context.Context, id string, members []string, add bool) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.groupEntry(c, id)
	if err != nil {
		return err
	}
	current := e.GetAttributeValues("member")
	var change []string
	for _, m := range members {
		present := slices.ContainsFunc(current, func(s string) bool { return sameDN(s, m) })
		if add && !present && !slices.Contains(change, m) {
			if sameDN(m, e.DN) {
				return fmt.Errorf("samba: a group cannot contain itself")
			}
			if !under(m, d.base) {
				return fmt.Errorf("%w: member outside the domain", directory.ErrNotFound)
			}
			change = append(change, m)
		}
		if !add && present {
			change = append(change, m)
		}
	}
	if len(change) == 0 {
		return nil
	}
	mod := ldap.NewModifyRequest(e.DN, nil)
	if add {
		mod.Add("member", change)
	} else {
		mod.Delete("member", change)
	}
	return mapErr(c.Modify(mod))
}
