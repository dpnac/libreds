package endpoints

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

// PowerDNS is a client of the PowerDNS Authoritative HTTP API.
type PowerDNS struct {
	BaseURL  string // e.g. https://dns.example.org:8081
	ServerID string // usually "localhost"
	APIKey   string
	Client   *http.Client
}

func (p *PowerDNS) do(ctx context.Context, method, path string, body, out any) error {
	base := strings.TrimRight(p.BaseURL, "/")
	if !strings.HasSuffix(base, "/api/v1") {
		base += "/api/v1"
	}
	server := p.ServerID
	if server == "" {
		server = "localhost"
	}
	return doJSON(ctx, p.Client, "PowerDNS", method, base+"/servers/"+url.PathEscape(server)+path, body, out,
		func(r *http.Request, _ []byte) { r.Header.Set("X-API-Key", p.APIKey) }, jsonMessage("error"))
}

// Zones implements Provider.
func (p *PowerDNS) Zones(ctx context.Context) ([]string, error) {
	var zs []struct {
		Name string `json:"name"`
	}
	if err := p.do(ctx, http.MethodGet, "/zones", nil, &zs); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(zs))
	for _, z := range zs {
		out = append(out, canonical(z.Name))
	}
	return out, nil
}

type pdnsRRset struct {
	Name       string       `json:"name"`
	Type       string       `json:"type"`
	TTL        int          `json:"ttl,omitempty"`
	ChangeType string       `json:"changetype"`
	Records    []pdnsRecord `json:"records"`
}

type pdnsRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

func (p *PowerDNS) patch(ctx context.Context, zone string, set pdnsRRset) error {
	return p.do(ctx, http.MethodPatch, "/zones/"+url.PathEscape(canonical(zone)), map[string]any{"rrsets": []pdnsRRset{set}}, nil)
}

// SetTXT implements Provider.
func (p *PowerDNS) SetTXT(ctx context.Context, zone, fqdn, value string) error {
	return p.patch(ctx, zone, pdnsRRset{
		Name: canonical(fqdn), Type: "TXT", TTL: 60, ChangeType: "REPLACE",
		Records: []pdnsRecord{{Content: `"` + value + `"`}},
	})
}

// DeleteTXT implements Provider.
func (p *PowerDNS) DeleteTXT(ctx context.Context, zone, fqdn string) error {
	return p.patch(ctx, zone, pdnsRRset{Name: canonical(fqdn), Type: "TXT", ChangeType: "DELETE", Records: []pdnsRecord{}})
}
