package api

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
)

// rawGet reads a path of the API without decoding JSON (images).
func (c *client) rawGet(path string, hdr ...string) (*http.Response, []byte) {
	c.env.t.Helper()
	req, err := http.NewRequest(http.MethodGet, c.env.srv.URL+apiPrefix+path, nil)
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
	b, _ := io.ReadAll(res.Body)
	return res, b
}

func TestBrandingAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	// Public, defaults before any change.
	anon := env.client()
	if b := anon.must(200, "GET", "/branding", nil); b["display_name"] != "" || b["logo_url"] != nil || len(b["links"].([]any)) != 0 {
		t.Errorf("default branding = %v", b)
	}
	anon.expectErr(404, "not_found", "GET", "/branding/logo", nil)
	anon.expectErr(401, "unauthorized", "PUT", "/branding", map[string]any{"display_name": "x"})

	png, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
	svg := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#1f6feb"/></svg>`
	b := admin.must(200, "PUT", "/branding", map[string]any{
		"display_name": "Entreprise", "primary_color": "#1F6FEB", "background_color": "#f5f6f8",
		"welcome_text": "Bienvenue", "help_text": "Mot de passe perdu : support au 01 23 45 67 89.", "footer": "Entreprise — usage interne",
		"links":      []map[string]string{{"label": "Support", "url": "https://support.example.test"}},
		"logo":       "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg)),
		"background": "data:image/png;base64," + base64.StdEncoding.EncodeToString(png),
	})
	logoURL, _ := b["logo_url"].(string)
	if b["primary_color"] != "#1f6feb" || !strings.HasPrefix(logoURL, "/api/v1/branding/logo?v=") || b["background_url"] == nil || b["updated_by"] != adminUser {
		t.Fatalf("branding = %v", b)
	}
	if got := anon.must(200, "GET", "/branding", nil); got["display_name"] != "Entreprise" || got["logo_url"] != logoURL {
		t.Errorf("public branding = %v", got)
	}

	// Images: type, sandbox, cache.
	res, body := anon.rawGet("/branding/logo")
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/svg+xml" || string(body) != svg ||
		!strings.Contains(res.Header.Get("Content-Security-Policy"), "sandbox") || res.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("logo: %d %v %q", res.StatusCode, res.Header, body)
	}
	if res2, _ := anon.rawGet("/branding/logo", "If-None-Match", res.Header.Get("ETag")); res2.StatusCode != http.StatusNotModified {
		t.Errorf("logo with ETag = %d", res2.StatusCode)
	}
	if res, body := anon.rawGet("/branding/background"); res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/png" || !bytes.Equal(body, png) {
		t.Errorf("background: %d %v", res.StatusCode, res.Header)
	}

	// Validation.
	for field, in := range map[string]map[string]any{
		"primary_color": {"primary_color": "#ffee99"},
		"logo":          {"logo": "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`))},
		"links":         {"links": []map[string]string{{"label": "Aide", "url": "javascript:alert(1)"}}},
	} {
		if f := fields(t, admin.do("PUT", "/branding", in)); f[field] == nil {
			t.Errorf("%s accepted: %v", field, f)
		}
	}
	// A background close to the 2 MiB limit fits in one request.
	big := append(append([]byte{}, png...), make([]byte, 1900<<10)...)
	admin.must(200, "PUT", "/branding", map[string]any{"background": "data:image/png;base64," + base64.StdEncoding.EncodeToString(big)})
	if f := fields(t, admin.do("PUT", "/branding", map[string]any{"background": "data:image/png;base64," + base64.StdEncoding.EncodeToString(append(big, make([]byte, 200<<10)...))})); f["background"] != "too_large" {
		t.Errorf("too large background: %v", f)
	}

	// Removing the logo keeps the rest.
	if b := admin.must(200, "PUT", "/branding", map[string]any{"logo": ""}); b["logo_url"] != nil || b["display_name"] != "Entreprise" {
		t.Errorf("after removing the logo = %v", b)
	}
	anon.expectErr(404, "not_found", "GET", "/branding/logo", nil)

	// Read-only administrators see it but cannot change it.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.expectErr(403, "forbidden", "PUT", "/branding", map[string]any{"display_name": "x"})

	// Audit: one entry per change, images by size and digest only.
	ev := admin.must(200, "GET", "/audit?action=branding.update&limit=50", nil)["events"].([]any)
	if len(ev) != 3 {
		t.Errorf("audit entries = %d", len(ev))
	}
	raw := admin.do("GET", "/audit?action=branding.update&limit=50", nil).raw
	if strings.Contains(raw, base64.StdEncoding.EncodeToString(png)) || strings.Contains(raw, "<svg") || !strings.Contains(raw, "image/svg+xml") {
		t.Errorf("audit holds the images: %.300s", raw)
	}
}
