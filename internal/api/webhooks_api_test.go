package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/dpnac/libreds/internal/webhooks"
)

func TestWebhooksAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	// An endpoint on this host (HTTP allowed for the loopback only).
	var mu sync.Mutex
	var got []*http.Request
	var bodies [][]byte
	rcv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got, bodies = append(got, r), append(bodies, b)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(rcv.Close)

	// Validation.
	if c := fieldErr(t, admin.do("POST", "/webhooks", map[string]any{"url": "http://hooks.example.test/x", "events": []string{"*"}}), "url"); c != "https_required" {
		t.Fatalf("http: %s", c)
	}
	if c := fieldErr(t, admin.do("POST", "/webhooks", map[string]any{"url": rcv.URL, "events": []string{"Users"}}), "events.0"); c != "invalid" {
		t.Fatalf("event: %s", c)
	}
	created := admin.must(201, "POST", "/webhooks", map[string]any{"name": "Automatisation", "url": rcv.URL + "/hook?token=abc", "events": []string{"admin.*"}})
	secret := created["secret"].(string)
	hook := created["webhook"].(map[string]any)
	id := hook["id"].(string)
	if !strings.HasPrefix(secret, "lds_whs_") || hook["secret_hint"] != secret[len(secret)-4:] || hook["enabled"] != true {
		t.Fatalf("created = %v", created)
	}
	r := admin.do("GET", "/webhooks/"+id, nil)
	if r.status != 200 || strings.Contains(string(mustJSON(t, r.body)), secret) {
		t.Fatalf("get: %d %s", r.status, r.body)
	}
	if list := admin.must(200, "GET", "/webhooks", nil)["webhooks"].([]any); len(list) != 1 {
		t.Fatalf("list = %v", list)
	}

	// Ping.
	if p := admin.must(200, "POST", "/webhooks/"+id+"/test", nil); p["ok"] != true || p["status"] != float64(202) {
		t.Fatalf("ping = %v", p)
	}

	// An audited change is queued, then sent and signed.
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	n, err := env.server.webhooks.DeliverDue(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("delivered %d, %v", n, err)
	}
	mu.Lock()
	req, body := got[len(got)-1], bodies[len(bodies)-1]
	mu.Unlock()
	ts, _ := strconv.ParseInt(req.Header.Get(webhooks.HeaderTimestamp), 10, 64)
	if req.Header.Get(webhooks.HeaderEvent) != "admin.create" || req.URL.RawQuery != "token=abc" ||
		req.Header.Get(webhooks.HeaderSignature) != "v1="+webhooks.Sign(secret, ts, body) {
		t.Fatalf("delivery: %v %s", req.Header, body)
	}
	var p webhooks.Payload
	if err := json.Unmarshal(body, &p); err != nil || p.Actor == nil || p.Actor.Name != adminUser {
		t.Fatalf("payload: %s", body)
	}
	ds := admin.must(200, "GET", "/webhooks/"+id+"/deliveries", nil)["deliveries"].([]any)
	if len(ds) != 1 || ds[0].(map[string]any)["state"] != "delivered" {
		t.Fatalf("deliveries = %v", ds)
	}
	did := strconv.Itoa(int(ds[0].(map[string]any)["id"].(float64)))
	admin.expectErr(422, "validation_failed", "GET", "/webhooks/"+id+"/deliveries?limit=0", nil)
	admin.must(204, "POST", "/webhooks/"+id+"/deliveries/"+did+"/retry", nil)
	admin.expectErr(409, "delivery_pending", "POST", "/webhooks/"+id+"/deliveries/"+did+"/retry", nil)
	admin.expectErr(404, "not_found", "POST", "/webhooks/"+id+"/deliveries/999999/retry", nil)

	// New secret, changes, deletion.
	rot := admin.must(200, "POST", "/webhooks/"+id+"/secret", nil)
	if rot["secret"] == secret || rot["webhook"].(map[string]any)["previous_secret_until"] == nil {
		t.Fatalf("rotate = %v", rot)
	}
	if u := admin.must(200, "PATCH", "/webhooks/"+id, map[string]any{"enabled": false}); u["enabled"] != false || u["name"] != "Automatisation" {
		t.Fatalf("update = %v", u)
	}

	// Only the global administrator manages them.
	ro := env.client()
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.expectErr(403, "forbidden", "GET", "/webhooks", nil)
	ro.expectErr(403, "forbidden", "POST", "/webhooks", map[string]any{"url": rcv.URL, "events": []string{"*"}})
	ro.expectErr(403, "forbidden", "POST", "/webhooks/"+id+"/test", nil)

	admin.must(204, "DELETE", "/webhooks/"+id, nil)
	admin.expectErr(404, "not_found", "GET", "/webhooks/"+id, nil)
	admin.expectErr(404, "not_found", "GET", "/webhooks/nope", nil)

	var actions []string
	for _, e := range admin.must(200, "GET", "/audit?limit=200", nil)["events"].([]any) {
		ev := e.(map[string]any)
		if a := ev["action"].(string); strings.HasPrefix(a, "webhook.") {
			actions = append(actions, a+":"+ev["outcome"].(string))
			if strings.Contains(string(mustJSON(t, ev)), "token=abc") || strings.Contains(string(mustJSON(t, ev)), "lds_whs_") {
				t.Fatalf("secret in the audit: %v", ev)
			}
		}
	}
	for _, want := range []string{"webhook.create:success", "webhook.test:success", "webhook.redeliver:success", "webhook.secret:success", "webhook.update:success", "webhook.delete:success"} {
		if !slices.Contains(actions, want) {
			t.Errorf("audit %s missing in %v", want, actions)
		}
	}

	// The description for the explorer, as JSON, with the version.
	res, err := http.Get(env.srv.URL + "/api/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var spec struct {
		Info  struct{ Version string }
		Paths map[string]map[string]any
	}
	if err := json.NewDecoder(res.Body).Decode(&spec); err != nil || res.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("openapi.json: %v %q %d", err, res.Header.Get("Content-Type"), res.StatusCode)
	}
	if spec.Info.Version != "test" || spec.Paths["/webhooks"]["post"] == nil || len(spec.Paths) < 100 {
		t.Fatalf("spec = %s, %d paths", spec.Info.Version, len(spec.Paths))
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
