package dirsvc

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// Sites, subnets and site links (configuration partition). The computers
// find their closest controllers through the subnets; the site links say
// which sites replicate together, at what cost and how often.

// Audit target types of the topology.
const (
	targetSite     = "site"
	targetSubnet   = "subnet"
	targetSiteLink = "site_link"
)

// Limits of the site links (as the directory accepts them).
const (
	MinLinkCost     = 1
	MaxLinkCost     = 32767
	MinReplInterval = 15
	MaxReplInterval = 10080
	maxDescription  = 1024
)

// ErrSiteUnlinked means the change would leave a site holding controllers
// without a link to the other sites; they would no longer replicate.
var ErrSiteUnlinked = errors.New("site without a link to the other sites")

// UnlinkedError names the sites a change would cut off.
type UnlinkedError struct{ Sites []string }

func (e *UnlinkedError) Error() string {
	return fmt.Sprintf("%v: %s", ErrSiteUnlinked, strings.Join(e.Sites, ", "))
}

func (e *UnlinkedError) Unwrap() error { return ErrSiteUnlinked }

// siteName: a site's name is a DNS label (it appears in the SRV records
// of the site, _ldap._tcp.<site>._sites.<domain>).
var siteName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func validText(s string) bool {
	return len([]rune(s)) <= maxDescription && !strings.ContainsFunc(s, unicode.IsControl)
}

// SiteInput creates or changes a site.
type SiteInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// SubnetInput creates or changes a subnet.
type SubnetInput struct {
	Prefix      string `json:"prefix"`
	SiteID      string `json:"site_id"`
	Description string `json:"description"`
	Location    string `json:"location"`
}

// SiteLinkInput creates or changes a site link.
type SiteLinkInput struct {
	Name         string   `json:"name"`
	SiteIDs      []string `json:"site_ids"`
	Cost         int      `json:"cost"`
	ReplInterval int      `json:"repl_interval"`
	Description  string   `json:"description"`
}

// CanonicalPrefix checks a subnet and returns its canonical form: a
// network address (198.51.100.0/24, not 198.51.100.7/24).
func CanonicalPrefix(s string) (string, string) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil || p.Addr().Zone() != "" {
		return "", "invalid"
	}
	if p.Addr().Is4In6() {
		return "", "invalid"
	}
	if p.Bits() == 0 {
		return "", "too_wide"
	}
	if p.Masked() != p {
		return "", "not_network"
	}
	return p.String(), ""
}

// Topology returns the sites, subnets and site links.
func (s *Service) Topology(ctx context.Context) (directory.Topology, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return directory.Topology{}, err
	}
	t, err := d.Topology(ctx)
	if err != nil {
		return directory.Topology{}, fmt.Errorf("read the sites: %w", err)
	}
	return t, nil
}

// unlinked returns the sites holding controllers that no link joins to
// another site holding controllers (only when several sites hold some).
func unlinked(t directory.Topology) []string {
	busy := map[string]string{}
	for _, s := range t.Sites {
		if len(s.Servers) > 0 {
			busy[s.ID] = s.Name
		}
	}
	if len(busy) < 2 {
		return nil
	}
	var out []string
	for id, name := range busy {
		joined := slices.ContainsFunc(t.Links, func(l directory.SiteLink) bool {
			return slices.Contains(l.SiteIDs, id) && slices.ContainsFunc(l.SiteIDs, func(o string) bool { _, ok := busy[o]; return ok && o != id })
		})
		if !joined {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func siteByID(t directory.Topology, id string) (directory.Site, bool) {
	i := slices.IndexFunc(t.Sites, func(s directory.Site) bool { return s.ID == id })
	if i < 0 {
		return directory.Site{}, false
	}
	return t.Sites[i], true
}

func (s *Service) topology(ctx context.Context, d Connector) (directory.Topology, error) {
	t, err := d.Topology(ctx)
	if err != nil {
		return t, fmt.Errorf("read the sites: %w", err)
	}
	return t, nil
}

func checkSite(in SiteInput, t directory.Topology, id string) (SiteInput, FieldErrors) {
	in.Name, in.Description = strings.TrimSpace(in.Name), strings.TrimSpace(in.Description)
	fe := FieldErrors{}
	switch {
	case !siteName.MatchString(in.Name):
		fe["name"] = "invalid"
	case slices.ContainsFunc(t.Sites, func(s directory.Site) bool { return s.ID != id && strings.EqualFold(s.Name, in.Name) }):
		fe["name"] = "taken"
	}
	if !validText(in.Description) {
		fe["description"] = "invalid"
	}
	return in, fe
}

// CreateSite adds a site.
func (s *Service) CreateSite(ctx context.Context, in SiteInput) (directory.Site, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return directory.Site{}, err
	}
	t, err := s.topology(ctx, d)
	if err != nil {
		return directory.Site{}, err
	}
	in, fe := checkSite(in, t, "")
	if err := fe.err(); err != nil {
		return directory.Site{}, err
	}
	id, err := d.CreateSite(ctx, in.Name, in.Description)
	if err != nil {
		return directory.Site{}, fmt.Errorf("create site: %w", err)
	}
	site := directory.Site{ID: id, Name: in.Name, Description: in.Description, Servers: []directory.SiteServer{}}
	return site, s.record(ctx, audit.Entry{Action: "site.create", TargetType: targetSite, TargetID: id, TargetName: in.Name, After: site})
}

// UpdateSite renames a site or changes its description.
func (s *Service) UpdateSite(ctx context.Context, id string, in SiteInput) (directory.Site, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return directory.Site{}, err
	}
	t, err := s.topology(ctx, d)
	if err != nil {
		return directory.Site{}, err
	}
	before, ok := siteByID(t, id)
	if !ok {
		return directory.Site{}, directory.ErrNotFound
	}
	in, fe := checkSite(in, t, id)
	if err := fe.err(); err != nil {
		return directory.Site{}, err
	}
	if err := d.UpdateSite(ctx, id, in.Name, in.Description); err != nil {
		return directory.Site{}, fmt.Errorf("update site: %w", err)
	}
	after := before
	after.Name, after.Description = in.Name, in.Description
	return after, s.record(ctx, audit.Entry{Action: "site.update", TargetType: targetSite, TargetID: id, TargetName: in.Name,
		Before: before, After: after})
}

// DeleteSite removes a site without controllers nor subnets.
func (s *Service) DeleteSite(ctx context.Context, id string) error {
	d, err := s.connect(ctx)
	if err != nil {
		return err
	}
	t, err := s.topology(ctx, d)
	if err != nil {
		return err
	}
	site, ok := siteByID(t, id)
	if !ok {
		return directory.ErrNotFound
	}
	if err := d.DeleteSite(ctx, id); err != nil {
		return fmt.Errorf("delete site: %w", err)
	}
	return s.record(ctx, audit.Entry{Action: "site.delete", TargetType: targetSite, TargetID: id, TargetName: site.Name, Before: site})
}

func checkSubnet(in SubnetInput, t directory.Topology, id string) (directory.Subnet, FieldErrors) {
	fe := FieldErrors{}
	prefix, code := CanonicalPrefix(in.Prefix)
	switch {
	case code != "":
		fe["prefix"] = code
	case slices.ContainsFunc(t.Subnets, func(n directory.Subnet) bool { return n.ID != id && n.Prefix == prefix }):
		fe["prefix"] = "taken"
	}
	if _, ok := siteByID(t, in.SiteID); !ok {
		fe["site_id"] = "invalid"
	}
	out := directory.Subnet{ID: id, Prefix: prefix, SiteID: in.SiteID,
		Description: strings.TrimSpace(in.Description), Location: strings.TrimSpace(in.Location)}
	if !validText(out.Description) {
		fe["description"] = "invalid"
	}
	if !validText(out.Location) {
		fe["location"] = "invalid"
	}
	return out, fe
}

func subnetByID(t directory.Topology, id string) (directory.Subnet, bool) {
	i := slices.IndexFunc(t.Subnets, func(n directory.Subnet) bool { return n.ID == id })
	if i < 0 {
		return directory.Subnet{}, false
	}
	return t.Subnets[i], true
}

// CreateSubnet maps a network to a site.
func (s *Service) CreateSubnet(ctx context.Context, in SubnetInput) (directory.Subnet, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return directory.Subnet{}, err
	}
	t, err := s.topology(ctx, d)
	if err != nil {
		return directory.Subnet{}, err
	}
	n, fe := checkSubnet(in, t, "")
	if err := fe.err(); err != nil {
		return directory.Subnet{}, err
	}
	if n.ID, err = d.CreateSubnet(ctx, n); err != nil {
		return directory.Subnet{}, fmt.Errorf("create subnet: %w", err)
	}
	return n, s.record(ctx, audit.Entry{Action: "subnet.create", TargetType: targetSubnet, TargetID: n.ID, TargetName: n.Prefix, After: n})
}

// UpdateSubnet changes a subnet (its network, site, description).
func (s *Service) UpdateSubnet(ctx context.Context, id string, in SubnetInput) (directory.Subnet, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return directory.Subnet{}, err
	}
	t, err := s.topology(ctx, d)
	if err != nil {
		return directory.Subnet{}, err
	}
	before, ok := subnetByID(t, id)
	if !ok {
		return directory.Subnet{}, directory.ErrNotFound
	}
	n, fe := checkSubnet(in, t, id)
	if err := fe.err(); err != nil {
		return directory.Subnet{}, err
	}
	if err := d.UpdateSubnet(ctx, n); err != nil {
		return directory.Subnet{}, fmt.Errorf("update subnet: %w", err)
	}
	return n, s.record(ctx, audit.Entry{Action: "subnet.update", TargetType: targetSubnet, TargetID: id, TargetName: n.Prefix,
		Before: before, After: n})
}

// DeleteSubnet removes a subnet.
func (s *Service) DeleteSubnet(ctx context.Context, id string) error {
	d, err := s.connect(ctx)
	if err != nil {
		return err
	}
	t, err := s.topology(ctx, d)
	if err != nil {
		return err
	}
	n, ok := subnetByID(t, id)
	if !ok {
		return directory.ErrNotFound
	}
	if err := d.DeleteSubnet(ctx, id); err != nil {
		return fmt.Errorf("delete subnet: %w", err)
	}
	return s.record(ctx, audit.Entry{Action: "subnet.delete", TargetType: targetSubnet, TargetID: id, TargetName: n.Prefix, Before: n})
}

func validLinkName(n string) bool {
	return n != "" && len([]rune(n)) <= 64 && !strings.ContainsAny(n, `"/\[]:;|=,+*?<>#`) &&
		!strings.ContainsFunc(n, unicode.IsControl) && n == strings.TrimSpace(n)
}

func checkLink(in SiteLinkInput, t directory.Topology, id string) (directory.SiteLink, FieldErrors) {
	fe := FieldErrors{}
	l := directory.SiteLink{ID: id, Name: strings.TrimSpace(in.Name), Cost: in.Cost, ReplInterval: in.ReplInterval,
		Description: strings.TrimSpace(in.Description), SiteIDs: []string{}}
	switch {
	case !validLinkName(l.Name):
		fe["name"] = "invalid"
	case slices.ContainsFunc(t.Links, func(o directory.SiteLink) bool { return o.ID != id && strings.EqualFold(o.Name, l.Name) }):
		fe["name"] = "taken"
	}
	for _, sid := range in.SiteIDs {
		if _, ok := siteByID(t, sid); !ok {
			fe["site_ids"] = "invalid"
			break
		}
		if !slices.Contains(l.SiteIDs, sid) {
			l.SiteIDs = append(l.SiteIDs, sid)
		}
	}
	minSites := 2
	if id != "" {
		// The default link of a new forest holds a single site.
		minSites = 1
	}
	if fe["site_ids"] == "" && len(l.SiteIDs) < minSites {
		fe["site_ids"] = "too_few"
	}
	if !between(l.Cost, MinLinkCost, MaxLinkCost) {
		fe["cost"] = "out_of_range"
	}
	switch {
	case !between(l.ReplInterval, MinReplInterval, MaxReplInterval):
		fe["repl_interval"] = "out_of_range"
	case l.ReplInterval%15 != 0:
		// The directory rounds it to a multiple of 15 minutes.
		fe["repl_interval"] = "not_multiple_of_15"
	}
	if !validText(l.Description) {
		fe["description"] = "invalid"
	}
	return l, fe
}

func linkByID(t directory.Topology, id string) (directory.SiteLink, bool) {
	i := slices.IndexFunc(t.Links, func(l directory.SiteLink) bool { return l.ID == id })
	if i < 0 {
		return directory.SiteLink{}, false
	}
	return t.Links[i], true
}

// withLink returns the topology as it would be with l (nil: id removed).
func withLink(t directory.Topology, id string, l *directory.SiteLink) directory.Topology {
	out := t
	out.Links = slices.DeleteFunc(slices.Clone(t.Links), func(o directory.SiteLink) bool { return o.ID == id && id != "" })
	if l != nil {
		out.Links = append(out.Links, *l)
	}
	return out
}

func refuseUnlinked(before, after directory.Topology) error {
	cut := unlinked(after)
	if len(cut) == 0 {
		return nil
	}
	// Only refuse what the change makes worse.
	was := unlinked(before)
	if len(cut) <= len(was) && !slices.ContainsFunc(cut, func(n string) bool { return !slices.Contains(was, n) }) {
		return nil
	}
	return &UnlinkedError{Sites: cut}
}

// CreateSiteLink joins sites.
func (s *Service) CreateSiteLink(ctx context.Context, in SiteLinkInput) (directory.SiteLink, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return directory.SiteLink{}, err
	}
	t, err := s.topology(ctx, d)
	if err != nil {
		return directory.SiteLink{}, err
	}
	l, fe := checkLink(in, t, "")
	if err := fe.err(); err != nil {
		return directory.SiteLink{}, err
	}
	if l.ID, err = d.CreateSiteLink(ctx, l); err != nil {
		return directory.SiteLink{}, fmt.Errorf("create site link: %w", err)
	}
	return l, s.record(ctx, audit.Entry{Action: "site_link.create", TargetType: targetSiteLink, TargetID: l.ID, TargetName: l.Name, After: l})
}

// UpdateSiteLink changes a site link.
func (s *Service) UpdateSiteLink(ctx context.Context, id string, in SiteLinkInput) (directory.SiteLink, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return directory.SiteLink{}, err
	}
	t, err := s.topology(ctx, d)
	if err != nil {
		return directory.SiteLink{}, err
	}
	before, ok := linkByID(t, id)
	if !ok {
		return directory.SiteLink{}, directory.ErrNotFound
	}
	l, fe := checkLink(in, t, id)
	if err := fe.err(); err != nil {
		return directory.SiteLink{}, err
	}
	if err := refuseUnlinked(t, withLink(t, id, &l)); err != nil {
		return directory.SiteLink{}, err
	}
	if err := d.UpdateSiteLink(ctx, l); err != nil {
		return directory.SiteLink{}, fmt.Errorf("update site link: %w", err)
	}
	return l, s.record(ctx, audit.Entry{Action: "site_link.update", TargetType: targetSiteLink, TargetID: id, TargetName: l.Name,
		Before: before, After: l})
}

// DeleteSiteLink removes a site link.
func (s *Service) DeleteSiteLink(ctx context.Context, id string) error {
	d, err := s.connect(ctx)
	if err != nil {
		return err
	}
	t, err := s.topology(ctx, d)
	if err != nil {
		return err
	}
	l, ok := linkByID(t, id)
	if !ok {
		return directory.ErrNotFound
	}
	if err := refuseUnlinked(t, withLink(t, id, nil)); err != nil {
		return err
	}
	if err := d.DeleteSiteLink(ctx, id); err != nil {
		return fmt.Errorf("delete site link: %w", err)
	}
	return s.record(ctx, audit.Entry{Action: "site_link.delete", TargetType: targetSiteLink, TargetID: id, TargetName: l.Name, Before: l})
}

// MoveController places a controller (by host name) in a site.
func (s *Service) MoveController(ctx context.Context, dnsHostName, siteID string) error {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dnsHostName), "."))
	d, err := s.connect(ctx)
	if err != nil {
		return err
	}
	t, err := s.topology(ctx, d)
	if err != nil {
		return err
	}
	to, ok := siteByID(t, siteID)
	if !ok {
		return FieldErrors{"site_id": "invalid"}
	}
	from, server := directory.Site{}, directory.SiteServer{}
	for _, site := range t.Sites {
		if i := slices.IndexFunc(site.Servers, func(sv directory.SiteServer) bool { return sv.DNSHostName == host }); i >= 0 {
			from, server = site, site.Servers[i]
		}
	}
	if from.ID == "" {
		return directory.ErrNotFound
	}
	if from.ID == to.ID {
		return nil
	}
	after := t
	after.Sites = slices.Clone(t.Sites)
	for i, site := range after.Sites {
		switch site.ID {
		case from.ID:
			after.Sites[i].Servers = slices.DeleteFunc(slices.Clone(site.Servers), func(sv directory.SiteServer) bool { return sv.DNSHostName == host })
		case to.ID:
			after.Sites[i].Servers = append(slices.Clone(site.Servers), server)
		}
	}
	if err := refuseUnlinked(t, after); err != nil {
		return err
	}
	if err := d.MoveServer(ctx, host, siteID); err != nil {
		return fmt.Errorf("move controller: %w", err)
	}
	return s.record(ctx, audit.Entry{Action: "site.move_controller", TargetType: targetSite, TargetID: to.ID, TargetName: to.Name,
		Before: map[string]string{"controller": host, "site": from.Name}, After: map[string]string{"controller": host, "site": to.Name}})
}
