package api

import (
	"context"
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

func fields(t *testing.T, r resp) map[string]any {
	t.Helper()
	if r.status != 422 {
		t.Fatalf("status = %d %v, want 422", r.status, r.body)
	}
	return r.body["error"].(map[string]any)["details"].(map[string]any)["fields"].(map[string]any)
}

func TestEndpointsAPI(t *testing.T) {
	env := newTestEnv(t)
	env.ep.LookupCNAME = func(_ context.Context, name string) (string, error) { return name, nil }
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	const key = "pdns-test-key"
	pdns := fakePowerDNS(t, key)

	b := admin.must(200, "GET", "/endpoints", nil)
	if len(b["endpoints"].([]any)) != 0 || len(b["providers"].([]any)) != 0 || len(b["controllers"].([]any)) != 2 {
		t.Fatalf("initial = %v", b)
	}
	kinds := map[string]bool{}
	for _, k := range b["kinds"].([]any) {
		kinds[k.(map[string]any)["id"].(string)] = true
	}
	for _, k := range []string{"powerdns", "rfc2136", "ovh", "cloudflare", "gandi"} {
		if !kinds[k] {
			t.Errorf("kind %s missing from %v", k, b["kinds"])
		}
	}
	admin.expectErr(409, "acme_not_configured", "POST", "/endpoints", map[string]any{"hostname": "portail.entreprise.fr", "service": "console"})
	// Internal names: internal CA (none without automatic TLS) or self-signed,
	// without the ACME account.
	if b["internal_ca"] != false {
		t.Errorf("internal_ca = %v", b["internal_ca"])
	}
	admin.expectErr(409, "no_internal_ca", "POST", "/endpoints", map[string]any{"hostname": "intranet.entreprise.lan", "service": "console", "issuer": "internal"})
	if f := fields(t, admin.do("POST", "/endpoints", map[string]any{"hostname": "intranet.entreprise.lan", "service": "console", "issuer": "x"})); f["issuer"] != "invalid" {
		t.Errorf("issuer = %v", f)
	}
	self := admin.must(201, "POST", "/endpoints", map[string]any{"hostname": "bac-a-sable.entreprise.lan", "service": "custom", "issuer": "self"})
	if self["issuer"] != "self" {
		t.Fatalf("self-signed = %v", self)
	}
	admin.must(202, "POST", "/endpoints/"+self["id"].(string)+"/renew", nil)
	admin.must(204, "DELETE", "/endpoints/"+self["id"].(string), nil)
	admin.expectErr(409, "acme_not_configured", "POST", "/endpoints/check", map[string]any{"hostname": "portail.entreprise.fr"})

	if f := fields(t, admin.do("PUT", "/endpoints/settings", map[string]any{"email": "x"})); f["email"] != "invalid" {
		t.Errorf("invalid e-mail = %v", f)
	}
	admin.must(200, "PUT", "/endpoints/settings", map[string]any{"email": "pki@entreprise.fr"})

	// Providers: the fields are checked against the kind.
	f := fields(t, admin.do("POST", "/endpoints/dns-providers", map[string]any{
		"name": "PowerDNS", "kind": "powerdns", "config": map[string]string{"api_url": "ftp://x"},
	}))
	if f["api_url"] != "invalid" || f["api_key"] != "required" {
		t.Errorf("invalid provider = %v", f)
	}
	if f := fields(t, admin.do("POST", "/endpoints/dns-providers", map[string]any{"name": "X", "kind": "inconnu"})); f["kind"] == nil {
		t.Errorf("unknown kind = %v", f)
	}
	in := map[string]any{
		"name": "PowerDNS interne", "kind": "powerdns",
		"config": map[string]string{"api_url": pdns.URL}, "secrets": map[string]string{"api_key": "mauvaise-cle"},
	}
	p := admin.must(201, "POST", "/endpoints/dns-providers", in)
	pid := p["id"].(string)
	if p["config"].(map[string]any)["server_id"] != "localhost" || p["secrets"] != nil || len(p["secrets_set"].([]any)) != 1 {
		t.Fatalf("provider = %v", p)
	}
	if f := fields(t, admin.do("POST", "/endpoints/dns-providers", in)); f["name"] != "taken" {
		t.Errorf("duplicate = %v", f)
	}
	// A wrong key: the provider's answer, never the key.
	r := admin.do("POST", "/endpoints/dns-providers/"+pid+"/check", nil)
	if r.status != 502 || r.errCode() != "dns_provider_error" || strings.Contains(r.raw, "mauvaise-cle") {
		t.Fatalf("wrong key = %d %v", r.status, r.body)
	}
	r = admin.do("POST", "/endpoints/check", map[string]any{"hostname": "portail.entreprise.fr"})
	if r.status != 422 || r.errCode() != "no_zone" || strings.Contains(r.raw, "mauvaise-cle") {
		t.Fatalf("route with a wrong key = %d %v", r.status, r.body)
	}
	// An empty secret keeps the stored one; a new one replaces it.
	admin.must(200, "PUT", "/endpoints/dns-providers/"+pid, map[string]any{
		"name": "PowerDNS interne", "config": map[string]string{"api_url": pdns.URL}, "secrets": map[string]string{"api_key": ""},
	})
	admin.expectErr(502, "dns_provider_error", "POST", "/endpoints/dns-providers/"+pid+"/check", nil)
	admin.must(200, "PUT", "/endpoints/dns-providers/"+pid, map[string]any{
		"name": "PowerDNS interne", "config": map[string]string{"api_url": pdns.URL}, "secrets": map[string]string{"api_key": key},
	})
	if z := admin.must(200, "POST", "/endpoints/dns-providers/"+pid+"/check", nil)["zones"].([]any); len(z) != 1 || z[0] != "entreprise.fr." {
		t.Errorf("zones = %v", z)
	}
	rt := admin.must(200, "POST", "/endpoints/check", map[string]any{"hostname": "Portail.entreprise.fr"})
	if rt["zone"] != "entreprise.fr." || rt["provider"] != "PowerDNS interne" || rt["provider_id"] != pid ||
		rt["target"] != "_acme-challenge.portail.entreprise.fr." {
		t.Errorf("route = %v", rt)
	}
	admin.expectErr(422, "no_zone", "POST", "/endpoints/check", map[string]any{"hostname": "portail.autre.org"})
	if f := fields(t, admin.do("POST", "/endpoints/check", map[string]any{"hostname": "dc1.entreprise.lan"})); f["hostname"] != "internal" {
		t.Errorf("internal route = %v", f)
	}
	admin.expectErr(404, "not_found", "PUT", "/endpoints/dns-providers/nope", in)
	admin.expectErr(404, "not_found", "POST", "/endpoints/dns-providers/nope/check", nil)

	for host, code := range map[string]string{"dc1.entreprise.lan": "internal", "portail": "invalid"} {
		if f := fields(t, admin.do("POST", "/endpoints", map[string]any{"hostname": host, "service": "console"})); f["hostname"] != code {
			t.Errorf("%s = %v", host, f)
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
	if b := ro.must(200, "GET", "/endpoints", nil); len(b["providers"].([]any)) != 1 {
		t.Errorf("read-only view = %v", b)
	}
	ro.expectErr(403, "forbidden", "PUT", "/endpoints/settings", map[string]any{"email": "pki@entreprise.fr"})
	ro.expectErr(403, "forbidden", "POST", "/endpoints/check", map[string]any{"hostname": "portail.entreprise.fr"})
	ro.expectErr(403, "forbidden", "POST", "/endpoints/dns-providers", in)
	ro.expectErr(403, "forbidden", "PUT", "/endpoints/dns-providers/"+pid, in)
	ro.expectErr(403, "forbidden", "POST", "/endpoints/dns-providers/"+pid+"/check", nil)
	ro.expectErr(403, "forbidden", "DELETE", "/endpoints/dns-providers/"+pid, nil)
	ro.expectErr(403, "forbidden", "POST", "/endpoints", map[string]any{"hostname": "api.entreprise.fr", "service": "api"})
	ro.expectErr(403, "forbidden", "DELETE", "/endpoints/"+id, nil)
	ro.expectErr(403, "forbidden", "PATCH", "/endpoints/"+id, map[string]any{"service": "sso"})

	// The service of a name can change (sso restricts it to the single
	// sign-on); audited.
	if f := fields(t, admin.do("PATCH", "/endpoints/"+id, map[string]any{"service": "tout"})); f["service"] != "invalid" {
		t.Errorf("service = %v", f)
	}
	admin.expectErr(404, "not_found", "PATCH", "/endpoints/00000000-0000-0000-0000-000000000000", map[string]any{"service": "sso"})
	if up := admin.must(200, "PATCH", "/endpoints/"+id, map[string]any{"service": "sso"}); up["service"] != "sso" {
		t.Fatalf("updated = %v", up)
	}
	if ev := admin.must(200, "GET", "/audit?action=endpoint.update", nil)["events"].([]any); len(ev) != 1 {
		t.Errorf("endpoint.update audit = %v", ev)
	}

	admin.must(204, "DELETE", "/endpoints/"+id, nil)
	admin.expectErr(404, "not_found", "DELETE", "/endpoints/"+id, nil)
	admin.must(204, "DELETE", "/endpoints/dns-providers/"+pid, nil)
	admin.expectErr(404, "not_found", "DELETE", "/endpoints/dns-providers/"+pid, nil)

	for action, n := range map[string]int{
		"endpoints.settings": 1, "dns_provider.create": 1, "dns_provider.update": 2, "dns_provider.delete": 1,
		"endpoint.create": 2, "endpoint.renew": 2, "endpoint.delete": 2,
	} {
		if ev := admin.must(200, "GET", "/audit?action="+action, nil)["events"].([]any); len(ev) != n {
			t.Errorf("%s events = %d, want %d", action, len(ev), n)
		}
	}
	all := admin.do("GET", "/audit?limit=200", nil)
	if strings.Contains(all.raw, key) || strings.Contains(all.raw, "mauvaise-cle") {
		t.Error("a DNS API key is in the audit log")
	}
}
