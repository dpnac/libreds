package endpoints

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

const gandiAPI = "https://api.gandi.net/v5/livedns"

// Gandi uses the Gandi LiveDNS API with a personal access token allowed to
// manage the domains' technical configuration.
type Gandi struct {
	BaseURL string
	Token   string
	Client  *http.Client
}

func (p *Gandi) do(ctx context.Context, method, path string, body, out any) error {
	return doJSON(ctx, p.Client, "Gandi", method, strings.TrimRight(p.BaseURL, "/")+path, body, out,
		func(r *http.Request, _ []byte) { r.Header.Set("Authorization", "Bearer "+p.Token) }, jsonMessage("message"))
}

// Zones implements Provider.
func (p *Gandi) Zones(ctx context.Context) ([]string, error) {
	var ds []struct {
		FQDN string `json:"fqdn"`
	}
	if err := p.do(ctx, http.MethodGet, "/domains", nil, &ds); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		out = append(out, canonical(d.FQDN))
	}
	return out, nil
}

func (p *Gandi) path(zone, fqdn string) string {
	name := relative(fqdn, zone)
	if name == "" {
		name = "@"
	}
	return "/domains/" + url.PathEscape(strings.TrimSuffix(canonical(zone), ".")) + "/records/" + url.PathEscape(name) + "/TXT"
}

// SetTXT implements Provider (LiveDNS accepts TTLs of 300 s and more).
func (p *Gandi) SetTXT(ctx context.Context, zone, fqdn, value string) error {
	return p.do(ctx, http.MethodPut, p.path(zone, fqdn), map[string]any{
		"rrset_values": []string{`"` + value + `"`}, "rrset_ttl": 300,
	}, nil)
}

// DeleteTXT implements Provider.
func (p *Gandi) DeleteTXT(ctx context.Context, zone, fqdn string) error {
	err := p.do(ctx, http.MethodDelete, p.path(zone, fqdn), nil, nil)
	if ae, ok := err.(*apiError); ok && ae.Status == http.StatusNotFound { //nolint:errorlint // doJSON returns it unwrapped.
		return nil
	}
	return err
}
