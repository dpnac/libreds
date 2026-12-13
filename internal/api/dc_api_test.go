package api

import (
	"strconv"
	"testing"
)

func TestControllersAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	b := admin.must(200, "GET", "/controllers", nil)
	cs := b["controllers"].([]any)
	if len(cs) != 2 || b["admin_password_available"] != false {
		t.Fatalf("controllers = %v", b)
	}
	dc1 := cs[0].(map[string]any)
	dc2 := cs[1].(map[string]any)
	if dc1["hostname"] != "dc1" || dc1["status"] != "planned" || dc2["role"] != "replica" {
		t.Fatalf("controllers = %v", cs)
	}
	id1, id2 := dc1["id"].(string), dc2["id"].(string)

	// Install needs an enrolled companion.
	admin.expectErr(409, "invalid_state", "POST", "/controllers/"+id1+"/install", nil)
	admin.expectErr(404, "not_found", "POST", "/controllers/not-a-uuid/enrollment", nil)
	tok := admin.must(200, "POST", "/controllers/"+id1+"/enrollment", nil)["token"].(string)

	// Companion side.
	comp := env.client()
	comp.expectErr(401, "unauthorized", "POST", "/dc/poll", nil)
	comp.expectErr(403, "invalid_token", "POST", "/dc/enroll", map[string]any{"token": "nope", "hostname": "dc1"})
	comp.expectErr(409, "hostname_mismatch", "POST", "/dc/enroll", map[string]any{"token": tok, "hostname": "srv-autre"})
	e := comp.must(200, "POST", "/dc/enroll", map[string]any{
		"token": tok, "hostname": "dc1.entreprise.lan", "facts": map[string]any{"os": "Debian GNU/Linux 13 (trixie)", "samba_version": "4.22"},
	})
	secret := e["secret"].(string)
	if e["controller_id"] != id1 || e["role"] != "primary" {
		t.Fatalf("enroll = %v", e)
	}
	bearer := []string{"Authorization", "Bearer " + secret}
	if r := comp.do("POST", "/dc/poll", nil, bearer...); r.status != 204 {
		t.Fatalf("idle poll = %d %v", r.status, r.body)
	}

	// The replica waits for the primary.
	tok2 := admin.must(200, "POST", "/controllers/"+id2+"/enrollment", nil)["token"].(string)
	comp.must(200, "POST", "/dc/enroll", map[string]any{"token": tok2, "hostname": "dc2"})
	admin.expectErr(409, "primary_not_ready", "POST", "/controllers/"+id2+"/install", nil)

	if c := admin.must(202, "POST", "/controllers/"+id1+"/install", nil); c["status"] != "installing" {
		t.Fatalf("install = %v", c)
	}
	r := comp.do("POST", "/dc/poll", nil, bearer...)
	if r.status != 200 || r.body["kind"] != "provision" {
		t.Fatalf("poll = %d %v", r.status, r.body)
	}
	jobID := int(r.body["id"].(float64))
	p := r.body["payload"].(map[string]any)
	if p["realm"] != "ENTREPRISE.LAN" || p["hostname"] != "dc1" || p["admin_password"] == "" {
		t.Fatalf("payload = %v", p)
	}
	path := "/dc/jobs/" + strconv.Itoa(jobID) + "/result"
	if r := comp.do("POST", path, map[string]any{"ok": false, "error": "échec de samba-tool", "output": "journal"}, bearer...); r.status != 204 {
		t.Fatalf("result = %d %v", r.status, r.body)
	}
	if r := comp.do("POST", "/dc/heartbeat", map[string]any{"samba_running": false, "errors": []string{"samba arrêté"}}, bearer...); r.status != 204 {
		t.Fatalf("heartbeat = %d %v", r.status, r.body)
	}
	c := admin.must(200, "GET", "/controllers", nil)["controllers"].([]any)[0].(map[string]any)
	jobs := c["jobs"].([]any)
	if c["status"] != "failed" || c["error"] != "échec de samba-tool" || len(jobs) != 1 || jobs[0].(map[string]any)["output"] != "journal" {
		t.Fatalf("after failure = %v", c)
	}
	if c["health"].(map[string]any)["errors"].([]any)[0] != "samba arrêté" {
		t.Fatalf("health = %v", c["health"])
	}
	admin.expectErr(409, "directory_not_ready", "POST", "/directory/admin-password", nil)

	// Audit: enrollment (with the failed attempt), install, job.
	for action, n := range map[string]int{"dc.enroll": 3, "dc.enroll_token": 2, "dc.install": 1, "dc.job": 1} {
		if ev := admin.must(200, "GET", "/audit?action="+action, nil)["events"].([]any); len(ev) != n {
			t.Errorf("%s events = %d, want %d", action, len(ev), n)
		}
	}
	ev := admin.must(200, "GET", "/audit?action=dc.job", nil)["events"].([]any)[0].(map[string]any)
	if ev["actor_name"] != "libreds-dc@dc1" || ev["outcome"] != "failure" {
		t.Fatalf("dc.job event = %v", ev)
	}

	// RBAC: read-only administrators see controllers but cannot act.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/controllers", nil)
	ro.expectErr(403, "forbidden", "POST", "/controllers/"+id1+"/enrollment", nil)
	ro.expectErr(403, "forbidden", "POST", "/controllers/"+id1+"/install", nil)
	ro.expectErr(403, "forbidden", "POST", "/directory/admin-password", nil)
	// A console session is no companion credential.
	ro.expectErr(401, "unauthorized", "POST", "/dc/poll", nil)
}
