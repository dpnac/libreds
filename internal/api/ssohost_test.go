package api

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// get requests a path at the client's host, without the API prefix.
func (c *client) get(path string, hdr ...string) (int, string) {
	c.env.t.Helper()
	base := c.env.srv.URL
	if c.base != "" {
		base = c.base
	}
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		c.env.t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := c.hc.Do(req)
	if err != nil {
		c.env.t.Fatal(err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode, res.Header.Get("Location")
}

// TestSSOHost covers a name restricted to the single sign-on: only the
// sign-in pages, Mon espace and their API, the OpenID Connect endpoints
// and the API with a bearer token answer there.
func TestSSOHost(t *testing.T) {
	env := newTLSTestEnv(t)
	env.server.ssoHosts = &ssoHostCache{load: func(ctx context.Context) (map[string]bool, error) {
		names, err := env.ep.SSOHosts(ctx)
		hosts := map[string]bool{}
		for _, h := range names {
			hosts[h] = true
		}
		return hosts, err
	}}
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	ep := admin.must(201, "POST", "/endpoints", map[string]any{"hostname": "sso.example.test", "service": "console", "issuer": "self"})

	// A console name serves everything.
	br := env.browserClient()
	br.expectErr(401, "invalid_credentials", "POST", "/auth/login", map[string]string{"username": adminUser, "password": "faux"})
	if st, _ := br.get("/users"); st != http.StatusOK {
		t.Errorf("console page on a console name = %d", st)
	}

	admin.must(200, "PATCH", "/endpoints/"+ep["id"].(string), map[string]any{"service": "sso"})
	// Mon espace, the sign-in and health.
	br.must(200, "GET", "/health", nil)
	if b := br.must(200, "GET", "/sign-in", nil); b["enabled"] != false {
		t.Errorf("sign-in = %v", b)
	}
	br.expectErr(401, "unauthorized", "GET", "/account", nil)
	br.expectErr(401, "unauthorized", "GET", "/sign-in/session", nil)
	br.must(200, "GET", "/branding", nil)
	br.expectErr(404, "not_found", "PUT", "/branding", map[string]any{"display_name": "x"})
	// The SSH authority's public routes (libreds-cli), not its settings.
	br.expectErr(409, "ssh_disabled", "GET", "/ssh/ca", nil)
	br.expectErr(400, "expired_token", "POST", "/ssh/device/token", map[string]string{"device_code": "lds_ssh_x"})
	br.expectErr(404, "not_found", "GET", "/ssh/settings", nil)
	// Not the administration API, nor its sign-in or the setup.
	br.expectErr(404, "not_found", "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	br.expectErr(404, "not_found", "GET", "/setup", nil)
	br.expectErr(404, "not_found", "GET", "/users", nil)
	br.expectErr(404, "not_found", "POST", "/auth/check", map[string]string{"username": "x", "password": "y"})
	// A bearer token reaches the routes of signed-in administrators only.
	bot := env.browserClient()
	bot.hdr = []string{"Authorization", "Bearer inconnu"}
	bot.expectErr(401, "unauthorized", "GET", "/users", nil)
	bot.expectErr(404, "not_found", "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	bot.expectErr(404, "not_found", "POST", "/agent/sync", nil)
	bot.expectErr(404, "not_found", "POST", "/auth/check", map[string]string{"username": "x", "password": "y"})
	// Pages: sign-in, Mon espace and their assets; the root goes to Mon espace.
	for path, want := range map[string]int{
		"/connexion": 200, "/connexion/consentement": 200, "/compte": 200, "/compte/ssh": 200, "/favicon.svg": 200,
		"/users": 404, "/sso": 404, "/api/openapi.yaml": 404, "/setup": 404,
	} {
		if st, _ := br.get(path); st != want {
			t.Errorf("GET %s = %d, want %d", path, st, want)
		}
	}
	if st, loc := br.get("/"); st != http.StatusFound || loc != "/compte" {
		t.Errorf("GET / = %d %s", st, loc)
	}
	// Host matching ignores case, port and the trailing dot.
	for _, base := range []string{"https://SSO.example.test", "https://sso.example.test.", "https://sso.example.test:8443"} {
		c := env.browserClient()
		c.base = base
		c.expectErr(404, "not_found", "GET", "/setup", nil)
	}
	// Other names are unaffected.
	admin.must(200, "GET", "/endpoints", nil)

	// Back to a console name.
	admin.must(200, "PATCH", "/endpoints/"+ep["id"].(string), map[string]any{"service": "custom"})
	if st, _ := br.get("/users"); st != http.StatusOK {
		t.Errorf("console page after the change = %d", st)
	}
	if r := br.do("GET", "/setup", nil); r.status != 200 || strings.Contains(r.raw, "not_found") {
		t.Errorf("setup after the change = %d %s", r.status, r.raw)
	}
}
