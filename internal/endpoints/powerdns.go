package endpoints

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ChallengeDNS publishes the TXT records of DNS-01 challenges.
type ChallengeDNS interface {
	// Zone returns the zone (FQDN with a trailing dot) holding fqdn.
	Zone(ctx context.Context, fqdn string) (string, error)
	// SetTXT replaces the TXT records of fqdn with value.
	SetTXT(ctx context.Context, fqdn, value string) error
	// DeleteTXT removes the TXT records of fqdn.
	DeleteTXT(ctx context.Context, fqdn string) error
}

// ErrNoZone means no zone of the DNS provider holds the name.
var ErrNoZone = errors.New("no zone of the DNS provider holds this name")

// PowerDNS is a client of the PowerDNS Authoritative HTTP API.
type PowerDNS struct {
	BaseURL  string // e.g. https://dns.example.org:8081
	ServerID string // usually "localhost"
	APIKey   string
	Client   *http.Client
}

// pdnsError is an error answered by PowerDNS.
type pdnsError struct {
	Status  int
	Message string
}

func (e *pdnsError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("PowerDNS: HTTP %d", e.Status)
	}
	return fmt.Sprintf("PowerDNS: HTTP %d: %s", e.Status, e.Message)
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
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("PowerDNS: encode request: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+"/servers/"+url.PathEscape(server)+path, rd)
	if err != nil {
		return fmt.Errorf("PowerDNS: %w", err)
	}
	req.Header.Set("X-API-Key", p.APIKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c := p.Client
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("PowerDNS: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body.
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		return &pdnsError{Status: resp.StatusCode, Message: e.Error}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("PowerDNS: decode response: %w", err)
		}
	}
	return nil
}

// Zones lists the names of the server's zones (with a trailing dot).
func (p *PowerDNS) Zones(ctx context.Context) ([]string, error) {
	var zs []struct {
		Name string `json:"name"`
	}
	if err := p.do(ctx, http.MethodGet, "/zones", nil, &zs); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(zs))
	for _, z := range zs {
		out = append(out, strings.ToLower(z.Name))
	}
	return out, nil
}

// Zone implements ChallengeDNS: the longest zone that is a suffix of fqdn.
func (p *PowerDNS) Zone(ctx context.Context, fqdn string) (string, error) {
	zs, err := p.Zones(ctx)
	if err != nil {
		return "", err
	}
	return longestZone(zs, fqdn)
}

func longestZone(zones []string, fqdn string) (string, error) {
	name := canonical(fqdn)
	best := ""
	for _, z := range zones {
		z = canonical(z)
		if (name == z || strings.HasSuffix(name, "."+z)) && len(z) > len(best) {
			best = z
		}
	}
	if best == "" {
		return "", fmt.Errorf("%s: %w", strings.TrimSuffix(name, "."), ErrNoZone)
	}
	return best, nil
}

// canonical lowercases name and adds the trailing dot.
func canonical(name string) string {
	return strings.TrimSuffix(strings.ToLower(name), ".") + "."
}

type rrset struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	TTL        int      `json:"ttl,omitempty"`
	ChangeType string   `json:"changetype"`
	Records    []record `json:"records"`
}

type record struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

func (p *PowerDNS) patch(ctx context.Context, fqdn string, set rrset) error {
	zone, err := p.Zone(ctx, fqdn)
	if err != nil {
		return err
	}
	return p.do(ctx, http.MethodPatch, "/zones/"+url.PathEscape(zone), map[string]any{"rrsets": []rrset{set}}, nil)
}

// SetTXT implements ChallengeDNS.
func (p *PowerDNS) SetTXT(ctx context.Context, fqdn, value string) error {
	return p.patch(ctx, fqdn, rrset{
		Name: canonical(fqdn), Type: "TXT", TTL: 60, ChangeType: "REPLACE",
		Records: []record{{Content: `"` + value + `"`}},
	})
}

// DeleteTXT implements ChallengeDNS.
func (p *PowerDNS) DeleteTXT(ctx context.Context, fqdn string) error {
	return p.patch(ctx, fqdn, rrset{Name: canonical(fqdn), Type: "TXT", ChangeType: "DELETE", Records: []record{}})
}
