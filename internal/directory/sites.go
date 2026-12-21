package directory

import (
	"context"
	"errors"
)

// Active Directory sites: where the controllers are, which networks each
// one serves (subnets) and how the sites replicate (site links).

var (
	// ErrSiteNotEmpty means the site still holds controllers or subnets.
	ErrSiteNotEmpty = errors.New("site not empty")
)

// Site is an Active Directory site.
type Site struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Servers     []SiteServer `json:"servers"`
}

// SiteServer is a domain controller placed in a site.
type SiteServer struct {
	Name        string `json:"name"`
	DNSHostName string `json:"dns_host_name"`
}

// Subnet maps a network to a site: computers in it use the site's
// controllers.
type Subnet struct {
	ID          string `json:"id"`
	Prefix      string `json:"prefix"` // canonical CIDR
	SiteID      string `json:"site_id"`
	Description string `json:"description"`
	Location    string `json:"location"`
}

// SiteLink joins sites that replicate together (IP transport).
type SiteLink struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	SiteIDs      []string `json:"site_ids"`
	Cost         int      `json:"cost"`
	ReplInterval int      `json:"repl_interval"` // minutes
	Description  string   `json:"description"`
}

// Topology is every site, subnet and site link of the forest.
type Topology struct {
	Sites   []Site     `json:"sites"`
	Subnets []Subnet   `json:"subnets"`
	Links   []SiteLink `json:"links"`
}

// SitesProvider reads and changes the sites (configuration partition).
// Names and values are checked by the caller.
type SitesProvider interface {
	Topology(ctx context.Context) (Topology, error)
	CreateSite(ctx context.Context, name, description string) (string, error)
	// UpdateSite renames the site (name != "") and sets its description.
	UpdateSite(ctx context.Context, id, name, description string) error
	// DeleteSite removes an empty site (ErrSiteNotEmpty otherwise) and
	// takes it out of the site links.
	DeleteSite(ctx context.Context, id string) error
	CreateSubnet(ctx context.Context, s Subnet) (string, error)
	UpdateSubnet(ctx context.Context, s Subnet) error
	DeleteSubnet(ctx context.Context, id string) error
	CreateSiteLink(ctx context.Context, l SiteLink) (string, error)
	UpdateSiteLink(ctx context.Context, l SiteLink) error
	DeleteSiteLink(ctx context.Context, id string) error
	// MoveServer places a controller (its server object, found by host
	// name) in a site.
	MoveServer(ctx context.Context, dnsHostName, siteID string) error
}
