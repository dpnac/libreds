package samba

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/dpnac/libreds/internal/directory"
)

var ouAttrs = []string{"objectGUID", "objectClass", "ou", "cn", "description", "whenCreated", "isCriticalSystemObject"}

func toOU(e *ldap.Entry) directory.OU {
	o := directory.OU{
		GUID:        guidString(e.GetRawAttributeValue("objectGUID")),
		DN:          e.DN,
		Name:        attr(e, "ou"),
		Description: attr(e, "description"),
		Parent:      parentDN(e.DN),
		Created:     generalizedTime(attr(e, "whenCreated")),
		Builtin:     builtin(e),
	}
	if o.Name == "" {
		o.Name = attr(e, "cn")
		o.Container = true
	}
	return o
}

// OUs implements directory.OUProvider: organisational units plus the
// top-level containers that can hold accounts (CN=Users, CN=Computers).
func (d *Directory) OUs(ctx context.Context) ([]directory.OU, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	es, err := search(c, d.base, ldap.ScopeWholeSubtree, "(objectClass=organizationalUnit)", ouAttrs)
	if err != nil {
		return nil, err
	}
	cs, err := search(c, d.base, ldap.ScopeSingleLevel, "(&(objectClass=container)(|(cn=Users)(cn=Computers)))", ouAttrs)
	if err != nil {
		return nil, err
	}
	out := make([]directory.OU, 0, len(es)+len(cs))
	for _, e := range append(es, cs...) {
		out = append(out, toOU(e))
	}
	slices.SortFunc(out, func(a, b directory.OU) int { return strings.Compare(reverseDN(a.DN), reverseDN(b.DN)) })
	return out, nil
}

// reverseDN sorts parents before children: "OU=b,OU=a,DC=x" → "dc=x,ou=a,ou=b".
func reverseDN(dn string) string {
	p, err := ldap.ParseDN(dn)
	if err != nil {
		return strings.ToLower(dn)
	}
	parts := make([]string, len(p.RDNs))
	for i, r := range p.RDNs {
		parts[len(p.RDNs)-1-i] = strings.ToLower(rdnString(r))
	}
	return strings.Join(parts, ",")
}

func (d *Directory) ouEntry(c *ldap.Conn, id string) (*ldap.Entry, error) {
	raw, err := guidBytes(id)
	if err != nil {
		return nil, directory.ErrNotFound
	}
	es, err := search(c, d.base, ldap.ScopeWholeSubtree, "(&(objectClass=organizationalUnit)(objectGUID="+ldapBinary(raw)+"))", ouAttrs)
	if err != nil {
		return nil, err
	}
	if len(es) != 1 {
		return nil, directory.ErrNotFound
	}
	return es[0], nil
}

// CreateOU implements directory.OUProvider. An empty parent means the
// domain root.
func (d *Directory) CreateOU(ctx context.Context, name, parent, description string) (directory.OU, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return directory.OU{}, errors.New("samba: an OU name is required")
	}
	if parent == "" {
		parent = d.base
	}
	if !under(parent, d.base) {
		return directory.OU{}, fmt.Errorf("%w: parent outside the domain", directory.ErrNotFound)
	}
	c, err := d.conn(ctx)
	if err != nil {
		return directory.OU{}, err
	}
	defer c.Close()
	req := ldap.NewAddRequest("OU="+ldap.EscapeDN(name)+","+parent, nil)
	req.Attribute("objectClass", []string{"top", "organizationalUnit"})
	req.Attribute("ou", []string{name})
	addIf(req, "description", strings.TrimSpace(description))
	if err := c.Add(req); err != nil {
		return directory.OU{}, mapErr(err)
	}
	es, err := search(c, req.DN, ldap.ScopeBaseObject, "(objectClass=organizationalUnit)", ouAttrs)
	if err != nil || len(es) != 1 {
		return directory.OU{}, fmt.Errorf("samba: read back %s: %w", name, errors.Join(err, directory.ErrNotFound))
	}
	return toOU(es[0]), nil
}

// EnsureOU creates the OU at dn if it is missing (used to lay out
// OU=Utilisateurs and OU=Groupes).
func (d *Directory) EnsureOU(ctx context.Context, dn string) error {
	p, err := ldap.ParseDN(dn)
	if err != nil || len(p.RDNs) < 2 || !strings.EqualFold(p.RDNs[0].Attributes[0].Type, "OU") {
		return fmt.Errorf("samba: not an OU DN: %q", dn)
	}
	_, err = d.CreateOU(ctx, p.RDNs[0].Attributes[0].Value, parentDN(dn), "")
	if errors.Is(err, directory.ErrExists) {
		return nil
	}
	return err
}

// UpdateOU implements directory.OUProvider.
func (d *Directory) UpdateOU(ctx context.Context, id string, name, description *string) (directory.OU, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return directory.OU{}, err
	}
	defer c.Close()
	e, err := d.ouEntry(c, id)
	if err != nil {
		return directory.OU{}, err
	}
	if builtin(e) {
		return directory.OU{}, directory.ErrProtected
	}
	if description != nil && *description != attr(e, "description") {
		m := ldap.NewModifyRequest(e.DN, nil)
		if *description == "" {
			m.Delete("description", nil)
		} else {
			m.Replace("description", []string{*description})
		}
		if err := c.Modify(m); err != nil {
			return directory.OU{}, mapErr(err)
		}
	}
	if name != nil && strings.TrimSpace(*name) != "" && *name != attr(e, "ou") {
		if err := c.ModifyDN(ldap.NewModifyDNRequest(e.DN, "OU="+ldap.EscapeDN(strings.TrimSpace(*name)), true, "")); err != nil {
			return directory.OU{}, mapErr(err)
		}
	}
	e, err = d.ouEntry(c, id)
	if err != nil {
		return directory.OU{}, err
	}
	return toOU(e), nil
}

// MoveOU implements directory.OUProvider.
func (d *Directory) MoveOU(ctx context.Context, id, parent string) (directory.OU, error) {
	if !under(parent, d.base) {
		return directory.OU{}, fmt.Errorf("%w: parent outside the domain", directory.ErrNotFound)
	}
	c, err := d.conn(ctx)
	if err != nil {
		return directory.OU{}, err
	}
	defer c.Close()
	e, err := d.ouEntry(c, id)
	if err != nil {
		return directory.OU{}, err
	}
	if builtin(e) {
		return directory.OU{}, directory.ErrProtected
	}
	if under(parent, e.DN) {
		return directory.OU{}, errors.New("samba: an OU cannot move below itself")
	}
	if !sameDN(parentDN(e.DN), parent) {
		p, _ := ldap.ParseDN(e.DN)
		if err := c.ModifyDN(ldap.NewModifyDNRequest(e.DN, rdnString(p.RDNs[0]), true, parent)); err != nil {
			return directory.OU{}, mapErr(err)
		}
	}
	e, err = d.ouEntry(c, id)
	if err != nil {
		return directory.OU{}, err
	}
	return toOU(e), nil
}

// DeleteOU implements directory.OUProvider. Only empty OUs are deleted.
func (d *Directory) DeleteOU(ctx context.Context, id string) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.ouEntry(c, id)
	if err != nil {
		return err
	}
	if builtin(e) {
		return directory.ErrProtected
	}
	return mapErr(c.Del(ldap.NewDelRequest(e.DN, nil)))
}
