package endpoints

import (
	"context"
	"crypto/sha1" //nolint:gosec // G505: the OVH API signature is defined with SHA-1.
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ovhEndpoints = map[string]string{
	"ovh-eu": "https://eu.api.ovh.com/1.0",
	"ovh-ca": "https://ca.api.ovh.com/1.0",
	"ovh-us": "https://api.us.ovhcloud.com/1.0",
}

// OVH uses the OVHcloud API with an application key and secret and a
// consumer key granted GET, POST and DELETE on /domain/zone/*.
type OVH struct {
	BaseURL     string
	AppKey      string
	AppSecret   string
	ConsumerKey string
	Client      *http.Client

	once  sync.Once
	delta time.Duration // server time - local time
}

func (p *OVH) now(ctx context.Context) int64 {
	p.once.Do(func() {
		var ts int64
		err := doJSON(ctx, p.Client, "OVHcloud", http.MethodGet, strings.TrimRight(p.BaseURL, "/")+"/auth/time", nil, &ts,
			func(*http.Request, []byte) {}, jsonMessage("message"))
		if err == nil && ts > 0 {
			p.delta = time.Until(time.Unix(ts, 0))
		}
	})
	return time.Now().Add(p.delta).Unix()
}

func (p *OVH) do(ctx context.Context, method, path string, body, out any) error {
	full := strings.TrimRight(p.BaseURL, "/") + path
	ts := strconv.FormatInt(p.now(ctx), 10)
	return doJSON(ctx, p.Client, "OVHcloud", method, full, body, out, func(r *http.Request, payload []byte) {
		sum := sha1.Sum([]byte(strings.Join([]string{p.AppSecret, p.ConsumerKey, method, full, string(payload), ts}, "+"))) //nolint:gosec // see import.
		r.Header.Set("X-Ovh-Application", p.AppKey)
		r.Header.Set("X-Ovh-Consumer", p.ConsumerKey)
		r.Header.Set("X-Ovh-Timestamp", ts)
		r.Header.Set("X-Ovh-Signature", "$1$"+hex.EncodeToString(sum[:]))
	}, jsonMessage("message"))
}

// Zones implements Provider.
func (p *OVH) Zones(ctx context.Context) ([]string, error) {
	var zs []string
	if err := p.do(ctx, http.MethodGet, "/domain/zone", nil, &zs); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(zs))
	for _, z := range zs {
		out = append(out, canonical(z))
	}
	return out, nil
}

func ovhZone(zone string) string { return url.PathEscape(strings.TrimSuffix(canonical(zone), ".")) }

func (p *OVH) clear(ctx context.Context, zone, fqdn string) (bool, error) {
	var ids []int64
	q := "?fieldType=TXT&subDomain=" + url.QueryEscape(relative(fqdn, zone))
	if err := p.do(ctx, http.MethodGet, "/domain/zone/"+ovhZone(zone)+"/record"+q, nil, &ids); err != nil {
		return false, err
	}
	for _, id := range ids {
		if err := p.do(ctx, http.MethodDelete, fmt.Sprintf("/domain/zone/%s/record/%d", ovhZone(zone), id), nil, nil); err != nil {
			return false, err
		}
	}
	return len(ids) > 0, nil
}

func (p *OVH) refresh(ctx context.Context, zone string) error {
	return p.do(ctx, http.MethodPost, "/domain/zone/"+ovhZone(zone)+"/refresh", nil, nil)
}

// SetTXT implements Provider.
func (p *OVH) SetTXT(ctx context.Context, zone, fqdn, value string) error {
	if _, err := p.clear(ctx, zone, fqdn); err != nil {
		return err
	}
	if err := p.do(ctx, http.MethodPost, "/domain/zone/"+ovhZone(zone)+"/record", map[string]any{
		"fieldType": "TXT", "subDomain": relative(fqdn, zone), "target": value, "ttl": 60,
	}, nil); err != nil {
		return err
	}
	return p.refresh(ctx, zone)
}

// DeleteTXT implements Provider.
func (p *OVH) DeleteTXT(ctx context.Context, zone, fqdn string) error {
	removed, err := p.clear(ctx, zone, fqdn)
	if err != nil || !removed {
		return err
	}
	return p.refresh(ctx, zone)
}
