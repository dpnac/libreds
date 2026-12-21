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

// Sites, subnets and site links live in the configuration partition
// (CN=Sites,CN=Configuration,<forest root>); a single-domain forest's root
// is the domain.

func (d *Directory) sitesDN() string { return "CN=Sites,CN=Configuration," + d.base }

func (d *Directory) subnetsDN() string { return "CN=Subnets," + d.sitesDN() }

func (d *Directory) ipTransportDN() string { return "CN=IP,CN=Inter-Site Transports," + d.sitesDN() }

var (
	siteAttrs   = []string{"objectGUID", "cn", "description"}
	serverAttrs = []string{"cn", "dNSHostName"}
	subnetAttrs = []string{"objectGUID", "cn", "siteObject", "description", "location"}
	linkAttrs   = []string{"objectGUID", "cn", "siteList", "cost", "replInterval", "description"}
)

// Topology implements directory.SitesProvider.
func (d *Directory) Topology(ctx context.Context) (directory.Topology, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return directory.Topology{}, err
	}
	defer c.Close()
	return d.topology(c)
}

func (d *Directory) topology(c *ldap.Conn) (directory.Topology, error) {
	var t directory.Topology
	sites, err := search(c, d.sitesDN(), ldap.ScopeSingleLevel, "(objectClass=site)", siteAttrs)
	if err != nil {
		return t, err
	}
	byDN := map[string]string{}
	for _, e := range sites {
		s := directory.Site{ID: guidString(e.GetRawAttributeValue("objectGUID")), Name: attr(e, "cn"),
			Description: attr(e, "description"), Servers: []directory.SiteServer{}}
		byDN[strings.ToLower(e.DN)] = s.ID
		servers, err := search(c, "CN=Servers,"+e.DN, ldap.ScopeSingleLevel, "(objectClass=server)", serverAttrs)
		if err != nil && !errors.Is(err, directory.ErrNotFound) {
			return t, err
		}
		for _, se := range servers {
			s.Servers = append(s.Servers, directory.SiteServer{Name: attr(se, "cn"), DNSHostName: strings.ToLower(attr(se, "dNSHostName"))})
		}
		slices.SortFunc(s.Servers, func(a, b directory.SiteServer) int { return strings.Compare(a.DNSHostName, b.DNSHostName) })
		t.Sites = append(t.Sites, s)
	}
	slices.SortFunc(t.Sites, func(a, b directory.Site) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	siteID := func(dn string) string { return byDN[strings.ToLower(dn)] }

	subnets, err := search(c, d.subnetsDN(), ldap.ScopeSingleLevel, "(objectClass=subnet)", subnetAttrs)
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		return t, err
	}
	for _, e := range subnets {
		t.Subnets = append(t.Subnets, directory.Subnet{ID: guidString(e.GetRawAttributeValue("objectGUID")), Prefix: attr(e, "cn"),
			SiteID: siteID(attr(e, "siteObject")), Description: attr(e, "description"), Location: attr(e, "location")})
	}
	slices.SortFunc(t.Subnets, func(a, b directory.Subnet) int { return strings.Compare(a.Prefix, b.Prefix) })

	links, err := search(c, d.ipTransportDN(), ldap.ScopeSingleLevel, "(objectClass=siteLink)", linkAttrs)
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		return t, err
	}
	for _, e := range links {
		l := directory.SiteLink{ID: guidString(e.GetRawAttributeValue("objectGUID")), Name: attr(e, "cn"),
			Description: attr(e, "description"), SiteIDs: []string{}}
		l.Cost, _ = strconv.Atoi(attr(e, "cost"))
		l.ReplInterval, _ = strconv.Atoi(attr(e, "replInterval"))
		for _, dn := range e.GetAttributeValues("siteList") {
			if id := siteID(dn); id != "" {
				l.SiteIDs = append(l.SiteIDs, id)
			}
		}
		t.Links = append(t.Links, l)
	}
	slices.SortFunc(t.Links, func(a, b directory.SiteLink) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	if t.Subnets == nil {
		t.Subnets = []directory.Subnet{}
	}
	if t.Links == nil {
		t.Links = []directory.SiteLink{}
	}
	return t, nil
}

// entryByGUID finds an object of a class directly under base.
func (d *Directory) entryByGUID(c *ldap.Conn, base, class, id string, attrs []string) (*ldap.Entry, error) {
	raw, err := guidBytes(id)
	if err != nil {
		return nil, directory.ErrNotFound
	}
	es, err := search(c, base, ldap.ScopeSingleLevel, "(&(objectClass="+class+")(objectGUID="+ldapBinary(raw)+"))", attrs)
	if err != nil {
		return nil, err
	}
	if len(es) != 1 {
		return nil, directory.ErrNotFound
	}
	return es[0], nil
}

func (d *Directory) siteEntry(c *ldap.Conn, id string) (*ldap.Entry, error) {
	return d.entryByGUID(c, d.sitesDN(), "site", id, siteAttrs)
}

// guidOf reads the objectGUID of an entry just created.
func guidOf(c *ldap.Conn, dn string) (string, error) {
	es, err := search(c, dn, ldap.ScopeBaseObject, "(objectClass=*)", []string{"objectGUID"})
	if err != nil {
		return "", err
	}
	if len(es) != 1 {
		return "", directory.ErrNotFound
	}
	return guidString(es[0].GetRawAttributeValue("objectGUID")), nil
}

// CreateSite implements directory.SitesProvider: the site with its NTDS
// Site Settings and Servers container (as samba-tool sites create).
func (d *Directory) CreateSite(ctx context.Context, name, description string) (string, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return "", err
	}
	defer c.Close()
	dn := "CN=" + ldap.EscapeDN(name) + "," + d.sitesDN()
	req := ldap.NewAddRequest(dn, nil)
	req.Attribute("objectClass", []string{"site"})
	if description != "" {
		req.Attribute("description", []string{description})
	}
	if err := c.Add(req); err != nil {
		return "", mapErr(err)
	}
	for _, child := range []struct{ cn, class string }{{"NTDS Site Settings", "nTDSSiteSettings"}, {"Servers", "serversContainer"}} {
		r := ldap.NewAddRequest("CN="+child.cn+","+dn, nil)
		r.Attribute("objectClass", []string{child.class})
		if err := c.Add(r); err != nil {
			_ = d.deleteSiteTree(c, dn)
			return "", fmt.Errorf("create site %s: %w", child.cn, mapErr(err))
		}
	}
	return guidOf(c, dn)
}

// UpdateSite implements directory.SitesProvider.
func (d *Directory) UpdateSite(ctx context.Context, id, name, description string) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.siteEntry(c, id)
	if err != nil {
		return err
	}
	if description != attr(e, "description") {
		m := ldap.NewModifyRequest(e.DN, nil)
		setOrClear(m, "description", description, attr(e, "description"))
		if err := c.Modify(m); err != nil {
			return mapErr(err)
		}
	}
	if name != "" && name != attr(e, "cn") {
		if err := c.ModifyDN(ldap.NewModifyDNRequest(e.DN, "CN="+ldap.EscapeDN(name), true, "")); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// setOrClear replaces an attribute, or deletes it when the new value is
// empty (and there was one).
func setOrClear(m *ldap.ModifyRequest, name, value, old string) {
	switch {
	case value != "":
		m.Replace(name, []string{value})
	case old != "":
		m.Delete(name, nil)
	}
}

// DeleteSite implements directory.SitesProvider.
func (d *Directory) DeleteSite(ctx context.Context, id string) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	t, err := d.topology(c)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(t.Sites, func(s directory.Site) bool { return s.ID == id })
	if i < 0 {
		return directory.ErrNotFound
	}
	if len(t.Sites[i].Servers) > 0 || slices.ContainsFunc(t.Subnets, func(s directory.Subnet) bool { return s.SiteID == id }) {
		return directory.ErrSiteNotEmpty
	}
	e, err := d.siteEntry(c, id)
	if err != nil {
		return err
	}
	// Out of the site links first: a link must not point at nothing.
	links, err := search(c, d.ipTransportDN(), ldap.ScopeSingleLevel, "(&(objectClass=siteLink)(siteList="+ldap.EscapeFilter(e.DN)+"))", []string{"cn"})
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		return err
	}
	for _, l := range links {
		m := ldap.NewModifyRequest(l.DN, nil)
		m.Delete("siteList", []string{e.DN})
		if err := c.Modify(m); err != nil {
			return mapErr(err)
		}
	}
	return d.deleteSiteTree(c, e.DN)
}

// deleteSiteTree removes a site and what it holds (leaves first).
func (d *Directory) deleteSiteTree(c *ldap.Conn, dn string) error {
	es, err := search(c, dn, ldap.ScopeWholeSubtree, "(objectClass=*)", []string{"cn"})
	if err != nil {
		return err
	}
	slices.SortFunc(es, func(a, b *ldap.Entry) int { return len(b.DN) - len(a.DN) })
	for _, e := range es {
		if err := c.Del(ldap.NewDelRequest(e.DN, nil)); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// siteDN returns the DN of a site by its id.
func (d *Directory) siteDN(c *ldap.Conn, id string) (string, error) {
	e, err := d.siteEntry(c, id)
	if err != nil {
		if errors.Is(err, directory.ErrNotFound) {
			return "", fmt.Errorf("%w: site %s", directory.ErrInvalidValue, id)
		}
		return "", err
	}
	return e.DN, nil
}

// CreateSubnet implements directory.SitesProvider.
func (d *Directory) CreateSubnet(ctx context.Context, s directory.Subnet) (string, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return "", err
	}
	defer c.Close()
	site, err := d.siteDN(c, s.SiteID)
	if err != nil {
		return "", err
	}
	dn := "CN=" + ldap.EscapeDN(s.Prefix) + "," + d.subnetsDN()
	req := ldap.NewAddRequest(dn, nil)
	req.Attribute("objectClass", []string{"subnet"})
	req.Attribute("siteObject", []string{site})
	if s.Description != "" {
		req.Attribute("description", []string{s.Description})
	}
	if s.Location != "" {
		req.Attribute("location", []string{s.Location})
	}
	if err := c.Add(req); err != nil {
		return "", mapErr(err)
	}
	return guidOf(c, dn)
}

// UpdateSubnet implements directory.SitesProvider.
func (d *Directory) UpdateSubnet(ctx context.Context, s directory.Subnet) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.entryByGUID(c, d.subnetsDN(), "subnet", s.ID, subnetAttrs)
	if err != nil {
		return err
	}
	site, err := d.siteDN(c, s.SiteID)
	if err != nil {
		return err
	}
	m := ldap.NewModifyRequest(e.DN, nil)
	if !sameDN(site, attr(e, "siteObject")) {
		m.Replace("siteObject", []string{site})
	}
	if s.Description != attr(e, "description") {
		setOrClear(m, "description", s.Description, attr(e, "description"))
	}
	if s.Location != attr(e, "location") {
		setOrClear(m, "location", s.Location, attr(e, "location"))
	}
	if len(m.Changes) > 0 {
		if err := c.Modify(m); err != nil {
			return mapErr(err)
		}
	}
	if s.Prefix != "" && s.Prefix != attr(e, "cn") {
		if err := c.ModifyDN(ldap.NewModifyDNRequest(e.DN, "CN="+ldap.EscapeDN(s.Prefix), true, "")); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// DeleteSubnet implements directory.SitesProvider.
func (d *Directory) DeleteSubnet(ctx context.Context, id string) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.entryByGUID(c, d.subnetsDN(), "subnet", id, subnetAttrs)
	if err != nil {
		return err
	}
	return mapErr(c.Del(ldap.NewDelRequest(e.DN, nil)))
}

// siteDNs resolves site ids for a siteList.
func (d *Directory) siteDNs(c *ldap.Conn, ids []string) ([]string, error) {
	dns := make([]string, 0, len(ids))
	for _, id := range ids {
		dn, err := d.siteDN(c, id)
		if err != nil {
			return nil, err
		}
		dns = append(dns, dn)
	}
	return dns, nil
}

// CreateSiteLink implements directory.SitesProvider.
func (d *Directory) CreateSiteLink(ctx context.Context, l directory.SiteLink) (string, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return "", err
	}
	defer c.Close()
	sites, err := d.siteDNs(c, l.SiteIDs)
	if err != nil {
		return "", err
	}
	dn := "CN=" + ldap.EscapeDN(l.Name) + "," + d.ipTransportDN()
	req := ldap.NewAddRequest(dn, nil)
	req.Attribute("objectClass", []string{"siteLink"})
	req.Attribute("siteList", sites)
	req.Attribute("cost", []string{strconv.Itoa(l.Cost)})
	req.Attribute("replInterval", []string{strconv.Itoa(l.ReplInterval)})
	if l.Description != "" {
		req.Attribute("description", []string{l.Description})
	}
	if err := c.Add(req); err != nil {
		return "", mapErr(err)
	}
	return guidOf(c, dn)
}

// UpdateSiteLink implements directory.SitesProvider.
func (d *Directory) UpdateSiteLink(ctx context.Context, l directory.SiteLink) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.entryByGUID(c, d.ipTransportDN(), "siteLink", l.ID, linkAttrs)
	if err != nil {
		return err
	}
	sites, err := d.siteDNs(c, l.SiteIDs)
	if err != nil {
		return err
	}
	m := ldap.NewModifyRequest(e.DN, nil)
	m.Replace("siteList", sites)
	m.Replace("cost", []string{strconv.Itoa(l.Cost)})
	m.Replace("replInterval", []string{strconv.Itoa(l.ReplInterval)})
	if l.Description != attr(e, "description") {
		setOrClear(m, "description", l.Description, attr(e, "description"))
	}
	if err := c.Modify(m); err != nil {
		return mapErr(err)
	}
	if l.Name != "" && l.Name != attr(e, "cn") {
		if err := c.ModifyDN(ldap.NewModifyDNRequest(e.DN, "CN="+ldap.EscapeDN(l.Name), true, "")); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// DeleteSiteLink implements directory.SitesProvider.
func (d *Directory) DeleteSiteLink(ctx context.Context, id string) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	e, err := d.entryByGUID(c, d.ipTransportDN(), "siteLink", id, linkAttrs)
	if err != nil {
		return err
	}
	return mapErr(c.Del(ldap.NewDelRequest(e.DN, nil)))
}

// MoveServer implements directory.SitesProvider.
func (d *Directory) MoveServer(ctx context.Context, dnsHostName, siteID string) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	site, err := d.siteDN(c, siteID)
	if err != nil {
		return err
	}
	es, err := search(c, d.sitesDN(), ldap.ScopeWholeSubtree, "(&(objectClass=server)(dNSHostName="+ldap.EscapeFilter(dnsHostName)+"))", serverAttrs)
	if err != nil {
		return err
	}
	if len(es) != 1 {
		return directory.ErrNotFound
	}
	target := "CN=Servers," + site
	if sameDN(parentDN(es[0].DN), target) {
		return nil
	}
	p, err := ldap.ParseDN(es[0].DN)
	if err != nil {
		return fmt.Errorf("parse server DN: %w", err)
	}
	return mapErr(c.ModifyDN(ldap.NewModifyDNRequest(es[0].DN, rdnString(p.RDNs[0]), true, target)))
}

var _ directory.SitesProvider = (*Directory)(nil)
