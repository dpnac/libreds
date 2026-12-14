package endpoints

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

const cloudflareAPI = "https://api.cloudflare.com/client/v4"

// Cloudflare uses the Cloudflare API with a token allowed to edit the DNS
// of the zones (Zone.DNS:Edit).
type Cloudflare struct {
	BaseURL string
	Token   string
	Client  *http.Client

	mu  sync.Mutex
	ids map[string]string // zone (canonical) → id
}

type cfEnvelope struct {
	Success bool            `json:"success"`
	Errors  []cfMessage     `json:"errors"`
	Result  json.RawMessage `json:"result"`
	Info    struct {
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

type cfMessage struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func cfErrorMessage(b []byte) string {
	var e cfEnvelope
	if json.Unmarshal(b, &e) != nil || len(e.Errors) == 0 {
		return ""
	}
	msgs := make([]string, 0, len(e.Errors))
	for _, m := range e.Errors {
		msgs = append(msgs, fmt.Sprintf("%d %s", m.Code, m.Message))
	}
	return strings.Join(msgs, "; ")
}

func (p *Cloudflare) do(ctx context.Context, method, path string, body any, result any) (cfEnvelope, error) {
	var env cfEnvelope
	err := doJSON(ctx, p.Client, "Cloudflare", method, strings.TrimRight(p.BaseURL, "/")+path, body, &env,
		func(r *http.Request, _ []byte) { r.Header.Set("Authorization", "Bearer "+p.Token) }, cfErrorMessage)
	if err != nil {
		return env, err
	}
	if !env.Success {
		return env, &apiError{Provider: "Cloudflare", Status: http.StatusOK, Message: cfErrorMessage(mustJSON(env))}
	}
	if result != nil && len(env.Result) > 0 {
		if err := json.Unmarshal(env.Result, result); err != nil {
			return env, fmt.Errorf("Cloudflare: decode result: %w", err)
		}
	}
	return env, nil
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// Zones implements Provider.
func (p *Cloudflare) Zones(ctx context.Context) ([]string, error) {
	ids := map[string]string{}
	var out []string
	for page := 1; ; page++ {
		var zs []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		env, err := p.do(ctx, http.MethodGet, fmt.Sprintf("/zones?per_page=50&page=%d", page), nil, &zs)
		if err != nil {
			return nil, err
		}
		for _, z := range zs {
			ids[canonical(z.Name)] = z.ID
			out = append(out, canonical(z.Name))
		}
		if page >= env.Info.TotalPages || len(zs) == 0 {
			break
		}
	}
	p.mu.Lock()
	p.ids = ids
	p.mu.Unlock()
	return out, nil
}

func (p *Cloudflare) zoneID(ctx context.Context, zone string) (string, error) {
	p.mu.Lock()
	id := p.ids[canonical(zone)]
	p.mu.Unlock()
	if id != "" {
		return id, nil
	}
	var zs []struct {
		ID string `json:"id"`
	}
	if _, err := p.do(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(strings.TrimSuffix(canonical(zone), ".")), nil, &zs); err != nil {
		return "", err
	}
	if len(zs) == 0 {
		return "", fmt.Errorf("Cloudflare: zone %s: %w", zone, ErrNoZone)
	}
	return zs[0].ID, nil
}

func (p *Cloudflare) records(ctx context.Context, zoneID, fqdn string) ([]string, error) {
	var rs []struct {
		ID string `json:"id"`
	}
	q := "?type=TXT&per_page=100&name=" + url.QueryEscape(strings.TrimSuffix(canonical(fqdn), "."))
	if _, err := p.do(ctx, http.MethodGet, "/zones/"+zoneID+"/dns_records"+q, nil, &rs); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(rs))
	for _, r := range rs {
		ids = append(ids, r.ID)
	}
	return ids, nil
}

// SetTXT implements Provider.
func (p *Cloudflare) SetTXT(ctx context.Context, zone, fqdn, value string) error {
	if err := p.DeleteTXT(ctx, zone, fqdn); err != nil {
		return err
	}
	id, err := p.zoneID(ctx, zone)
	if err != nil {
		return err
	}
	_, err = p.do(ctx, http.MethodPost, "/zones/"+id+"/dns_records", map[string]any{
		"type": "TXT", "name": strings.TrimSuffix(canonical(fqdn), "."), "content": value, "ttl": 120,
	}, nil)
	return err
}

// DeleteTXT implements Provider.
func (p *Cloudflare) DeleteTXT(ctx context.Context, zone, fqdn string) error {
	id, err := p.zoneID(ctx, zone)
	if err != nil {
		return err
	}
	recs, err := p.records(ctx, id, fqdn)
	if err != nil {
		return err
	}
	for _, r := range recs {
		if _, err := p.do(ctx, http.MethodDelete, "/zones/"+id+"/dns_records/"+r, nil, nil); err != nil {
			return err
		}
	}
	return nil
}
