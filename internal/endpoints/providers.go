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
	"slices"
	"strings"
	"time"
)

// Provider publishes the TXT records of DNS-01 challenges in the zones of
// a DNS hosting service.
type Provider interface {
	// Zones lists the zones the credentials can change (FQDNs with a
	// trailing dot).
	Zones(ctx context.Context) ([]string, error)
	// SetTXT replaces the TXT records of fqdn, in zone, with value.
	SetTXT(ctx context.Context, zone, fqdn, value string) error
	// DeleteTXT removes the TXT records of fqdn in zone.
	DeleteTXT(ctx context.Context, zone, fqdn string) error
}

// ErrNoZone means no configured DNS provider holds the name's zone.
var ErrNoZone = errors.New("no zone of the DNS providers holds this name")

// Field is a setting of a provider kind. The console names and explains
// it (by kind and field name).
type Field struct {
	Name     string   `json:"name"`
	Secret   bool     `json:"secret,omitempty"`
	Optional bool     `json:"optional,omitempty"`
	Default  string   `json:"default,omitempty"`
	Options  []string `json:"options,omitempty"`
	// Destination: where the secrets are sent (an API's address). It
	// must use https, and changing it asks for the secrets again, so that
	// stored credentials never go to a new host.
	Destination bool `json:"destination,omitempty"`
}

// Kind is a type of DNS provider.
type Kind struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Fields []Field `json:"fields"`
	// ZonesRequired: the provider cannot list its zones; they are entered.
	ZonesRequired bool `json:"zones_required,omitempty"`

	build func(v map[string]string) (Provider, error)
}

// FieldErrors maps invalid fields to a code (required, invalid, taken).
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

var kinds = []Kind{
	{
		ID: "powerdns", Name: "PowerDNS",
		Fields: []Field{
			{Name: "api_url", Destination: true},
			{Name: "server_id", Optional: true, Default: "localhost"},
			{Name: "api_key", Secret: true},
		},
		build: func(v map[string]string) (Provider, error) {
			if err := checkURL(v, "api_url"); err != nil {
				return nil, err
			}
			if strings.ContainsAny(v["server_id"], "/?# ") {
				return nil, FieldErrors{"server_id": "invalid"}
			}
			return &PowerDNS{BaseURL: v["api_url"], ServerID: v["server_id"], APIKey: v["api_key"]}, nil
		},
	},
	{
		ID: "rfc2136", Name: "RFC 2136 (BIND, Knot…)", ZonesRequired: true,
		Fields: []Field{
			{Name: "server"},
			{Name: "tsig_key_name"},
			{Name: "tsig_algorithm", Optional: true, Default: "hmac-sha256", Options: []string{"hmac-sha256", "hmac-sha512", "hmac-sha1"}},
			{Name: "tsig_secret", Secret: true},
		},
		build: newRFC2136,
	},
	{
		ID: "ovh", Name: "OVHcloud",
		Fields: []Field{
			{Name: "endpoint", Optional: true, Default: "ovh-eu", Options: []string{"ovh-eu", "ovh-ca", "ovh-us"}},
			{Name: "application_key"},
			{Name: "application_secret", Secret: true},
			{Name: "consumer_key", Secret: true},
		},
		build: func(v map[string]string) (Provider, error) {
			return &OVH{BaseURL: ovhEndpoints[v["endpoint"]], AppKey: v["application_key"],
				AppSecret: v["application_secret"], ConsumerKey: v["consumer_key"]}, nil
		},
	},
	{
		ID: "cloudflare", Name: "Cloudflare",
		Fields: []Field{{Name: "api_token", Secret: true}},
		build: func(v map[string]string) (Provider, error) {
			return &Cloudflare{BaseURL: cloudflareAPI, Token: v["api_token"]}, nil
		},
	},
	{
		ID: "gandi", Name: "Gandi LiveDNS",
		Fields: []Field{{Name: "api_token", Secret: true}},
		build: func(v map[string]string) (Provider, error) {
			return &Gandi{BaseURL: gandiAPI, Token: v["api_token"]}, nil
		},
	},
}

// Kinds returns the supported provider kinds.
func Kinds() []Kind { return kinds }

func kindByID(id string) (Kind, bool) {
	i := slices.IndexFunc(kinds, func(k Kind) bool { return k.ID == id })
	if i < 0 {
		return Kind{}, false
	}
	return kinds[i], true
}

// Build checks the settings of a provider of kind and returns it. Missing
// optional fields take their default.
func Build(kind string, values map[string]string) (Provider, error) {
	k, ok := kindByID(kind)
	if !ok {
		return nil, FieldErrors{"kind": "invalid"}
	}
	v, fe := k.complete(values)
	p, err := k.build(v)
	var bfe FieldErrors
	if errors.As(err, &bfe) {
		for f, c := range bfe {
			if _, ok := fe[f]; !ok {
				fe[f] = c
			}
		}
	} else if err != nil {
		return nil, err
	}
	if len(fe) > 0 {
		return nil, fe
	}
	return p, nil
}

// complete applies the defaults and checks the required fields and options.
func (k Kind) complete(values map[string]string) (map[string]string, FieldErrors) {
	v := map[string]string{}
	fe := FieldErrors{}
	for _, f := range k.Fields {
		val := strings.TrimSpace(values[f.Name])
		if val == "" {
			val = f.Default
		}
		switch {
		case val == "" && !f.Optional:
			fe[f.Name] = "required"
		case len(f.Options) > 0 && !slices.Contains(f.Options, val):
			fe[f.Name] = "invalid"
		}
		v[f.Name] = val
	}
	return v, fe
}

func checkURL(v map[string]string, name string) error {
	u, err := url.Parse(v[name])
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return FieldErrors{name: "invalid"}
	}
	v[name] = strings.TrimRight(v[name], "/")
	return nil
}

// longestZone returns the longest of zones that holds fqdn, or "".
func longestZone(zones []string, fqdn string) string {
	name := canonical(fqdn)
	best := ""
	for _, z := range zones {
		z = canonical(z)
		if (name == z || strings.HasSuffix(name, "."+z)) && len(z) > len(best) {
			best = z
		}
	}
	return best
}

// canonical lowercases name and adds the trailing dot.
func canonical(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".") + "."
}

// relative returns fqdn relative to zone ("" for the apex), without dots.
func relative(fqdn, zone string) string {
	n, z := canonical(fqdn), canonical(zone)
	if n == z {
		return ""
	}
	return strings.TrimSuffix(n, "."+z)
}

// apiError is an error answered by a provider's API. Its message never
// carries the credentials.
type apiError struct {
	Provider string
	Status   int
	Message  string
}

func (e *apiError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("%s: HTTP %d", e.Provider, e.Status)
	}
	return fmt.Sprintf("%s: HTTP %d: %s", e.Provider, e.Status, e.Message)
}

var defaultClient = &http.Client{Timeout: 30 * time.Second}

// doJSON sends a JSON request and decodes a JSON answer. sign sets the
// authentication headers; message extracts an error message from a body.
func doJSON(ctx context.Context, c *http.Client, provider, method, rawURL string, body, out any,
	sign func(r *http.Request, body []byte), message func([]byte) string,
) error {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("%s: encode request: %w", provider, err)
		}
		payload = b
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("%s: %w", provider, err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	sign(req, payload)
	if c == nil {
		c = defaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", provider, err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body.
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		return &apiError{Provider: provider, Status: resp.StatusCode, Message: message(data)}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%s: decode response: %w", provider, err)
		}
	}
	return nil
}

// jsonMessage reads {"<key>": "..."} from an error body.
func jsonMessage(key string) func([]byte) string {
	return func(b []byte) string {
		var m map[string]any
		if json.Unmarshal(b, &m) != nil {
			return ""
		}
		s, _ := m[key].(string)
		return s
	}
}
