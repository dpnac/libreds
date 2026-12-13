package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakePowerDNS answers the zone list of a PowerDNS API.
func fakePowerDNS(t *testing.T, key string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != key {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"Unauthorized"}`)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones" {
			_, _ = io.WriteString(w, `[{"name":"entreprise.fr."}]`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestEndpointsAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	const key = "pdns-test-key"
	pdns := fakePowerDNS(t, key)

	b := admin.must(200, "GET", "/endpoints", nil)
	st := b["settings"].(map[string]any)
	if len(b["endpoints"].([]any)) != 0 || st["dns_api_key_set"] != false || len(b["controllers"].([]any)) != 2 {
		t.Fatalf("initial = %v", b)
	}
	admin.expectErr(409, "acme_not_configured", "POST", "/endpoints", map[string]any{"hostname": "portail.entreprise.fr", "service": "console"})
	admin.expectErr(409, "acme_not_configured", "POST", "/endpoints/settings/check", map[string]any{})

	settings := map[string]any{"email": "pki@entreprise.fr", "dns_api_url": pdns.URL, "dns_api_key": key}
	r := admin.do("PUT", "/endpoints/settings", map[string]any{"email": "x", "dns_api_url": pdns.URL})
	if f := r.body["error"].(map[string]any)["details"].(map[string]any)["fields"].(map[string]any); r.status != 422 || f["email"] != "invalid" {
		t.Fatalf("invalid e-mail = %d %v", r.status, r.body)
	}
	st = admin.must(200, "PUT", "/endpoints/settings", settings)
	if st["dns_api_key_set"] != true || st["dns_server_id"] != "localhost" || st["dns_api_key"] != nil {
		t.Fatalf("settings = %v", st)
	}
	if z := admin.must(200, "POST", "/endpoints/settings/check", map[string]any{"hostname": "portail.entreprise.fr"}); z["zone"] != "entreprise.fr." {
		t.Errorf("check = %v", z)
	}
	admin.expectErr(422, "no_zone", "POST", "/endpoints/settings/check", map[string]any{"hostname": "portail.autre.org"})
	// A wrong key: the provider's answer, never the key.
	admin.must(200, "PUT", "/endpoints/settings", map[string]any{"email": "pki@entreprise.fr", "dns_api_url": pdns.URL, "dns_api_key": "mauvaise-cle"})
	r = admin.do("POST", "/endpoints/settings/check", map[string]any{})
	if r.status != 502 || r.errCode() != "dns_provider_error" || strings.Contains(r.raw, "mauvaise-cle") {
		t.Fatalf("wrong key = %d %v", r.status, r.body)
	}
	admin.must(200, "PUT", "/endpoints/settings", settings)

	for host, code := range map[string]string{"dc1.entreprise.lan": "internal", "portail": "invalid"} {
		r := admin.do("POST", "/endpoints", map[string]any{"hostname": host, "service": "console"})
		if f := r.body["error"].(map[string]any)["details"].(map[string]any)["fields"].(map[string]any); r.status != 422 || f["hostname"] != code {
			t.Errorf("%s = %d %v", host, r.status, r.body)
		}
	}
	ep := admin.must(201, "POST", "/endpoints", map[string]any{"hostname": "Portail.entreprise.fr", "service": "console"})
	if ep["hostname"] != "portail.entreprise.fr" || ep["status"] != "pending" {
		t.Fatalf("created = %v", ep)
	}
	admin.expectErr(409, "endpoint_exists", "POST", "/endpoints", map[string]any{"hostname": "portail.entreprise.fr", "service": "api"})
	id := ep["id"].(string)
	admin.must(202, "POST", "/endpoints/"+id+"/renew", nil)
	admin.expectErr(404, "not_found", "POST", "/endpoints/nope/renew", nil)

	// RBAC: read-only administrators see the endpoints but cannot act.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/endpoints", nil)
	ro.expectErr(403, "forbidden", "PUT", "/endpoints/settings", settings)
	ro.expectErr(403, "forbidden", "POST", "/endpoints/settings/check", map[string]any{})
	ro.expectErr(403, "forbidden", "POST", "/endpoints", map[string]any{"hostname": "api.entreprise.fr", "service": "api"})
	ro.expectErr(403, "forbidden", "DELETE", "/endpoints/"+id, nil)

	admin.must(204, "DELETE", "/endpoints/"+id, nil)
	admin.expectErr(404, "not_found", "DELETE", "/endpoints/"+id, nil)

	for action, n := range map[string]int{"endpoints.settings": 3, "endpoint.create": 1, "endpoint.renew": 1, "endpoint.delete": 1} {
		if ev := admin.must(200, "GET", "/audit?action="+action, nil)["events"].([]any); len(ev) != n {
			t.Errorf("%s events = %d, want %d", action, len(ev), n)
		}
	}
	all := admin.do("GET", "/audit?action=endpoints.settings", nil)
	if strings.Contains(all.raw, key) || strings.Contains(all.raw, "mauvaise-cle") {
		t.Error("the DNS API key is in the audit log")
	}
}
