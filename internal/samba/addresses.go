package samba

import (
	"context"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// Mail addresses live in mail (the primary address) and proxyAddresses,
// as Exchange writes them: "SMTP:" for the primary address, "smtp:" for
// each secondary one (an alias), other prefixes (X500:, SIP:...) for other
// systems, which LibreDS keeps as they are.
const (
	primaryPrefix = "SMTP:"
	aliasPrefix   = "smtp:"
)

// aliasesOf returns an entry's secondary SMTP addresses, in lower case.
func aliasesOf(e *ldap.Entry) []string {
	mail := strings.ToLower(attr(e, "mail"))
	out := []string{}
	for _, v := range e.GetAttributeValues("proxyAddresses") {
		if !strings.HasPrefix(v, aliasPrefix) {
			continue
		}
		a := strings.ToLower(strings.TrimPrefix(v, aliasPrefix))
		if a != "" && a != mail && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// proxyAddresses returns the proxyAddresses an entry gets for its primary
// address and aliases: the entries of other systems are kept, the SMTP
// ones rewritten. The primary address is written when there are aliases,
// or when it was already there.
func proxyAddresses(current []string, mail string, aliases []string) []string {
	out := []string{}
	hadPrimary := false
	for _, v := range current {
		if len(v) >= len(primaryPrefix) && strings.EqualFold(v[:len(primaryPrefix)], primaryPrefix) {
			hadPrimary = hadPrimary || strings.HasPrefix(v, primaryPrefix)
			continue
		}
		out = append(out, v)
	}
	if mail != "" && (len(aliases) > 0 || hadPrimary) {
		out = append(out, primaryPrefix+mail)
	}
	if mail != "" {
		for _, a := range aliases {
			out = append(out, aliasPrefix+a)
		}
	}
	return out
}

// setProxyAddresses adds to m the change of proxyAddresses that mail and
// aliases (nil: unchanged) need.
func setProxyAddresses(m *ldap.ModifyRequest, e *ldap.Entry, mail *string, aliases *[]string) {
	if mail == nil && aliases == nil {
		return
	}
	cur := e.GetAttributeValues("proxyAddresses")
	nm := attr(e, "mail")
	if mail != nil {
		nm = *mail
	}
	na := aliasesOf(e)
	if aliases != nil {
		na = *aliases
	}
	next := proxyAddresses(cur, nm, na)
	a, b := slices.Clone(cur), slices.Clone(next)
	slices.Sort(a)
	slices.Sort(b)
	switch {
	case slices.Equal(a, b):
	case len(next) == 0:
		m.Delete("proxyAddresses", nil)
	default:
		m.Replace("proxyAddresses", next)
	}
}

// AddressOwners returns the GUIDs of the objects that use addr as their
// mail, one of their SMTP addresses or their UPN.
func (d *Directory) AddressOwners(ctx context.Context, addr string) ([]string, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	e := ldap.EscapeFilter(addr)
	es, err := search(c, d.base, ldap.ScopeWholeSubtree,
		"(|(mail="+e+")(proxyAddresses=smtp:"+e+")(userPrincipalName="+e+"))", []string{"objectGUID"})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(es))
	for _, x := range es {
		out = append(out, guidString(x.GetRawAttributeValue("objectGUID")))
	}
	return out, nil
}
