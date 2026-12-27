package api

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestComplianceAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	ctx := context.Background()

	o := admin.must(200, "GET", "/compliance", nil)
	chain := o["chain"].(map[string]any)
	if !strings.Contains(chain["public_key"].(string), "PUBLIC KEY") || !strings.HasPrefix(chain["fingerprint"].(string), "SHA256:") {
		t.Fatalf("chain = %v", chain)
	}
	ret := o["retention"].(map[string]any)
	if ret["audit_days"] != 365.0 || ret["network_days"] != 90.0 || ret["delivery_days"] != 30.0 {
		t.Fatalf("retention = %v", ret)
	}

	// Sealed, then verified in the background.
	if _, err := env.server.compliance.Seal(ctx); err != nil {
		t.Fatal(err)
	}
	admin.must(202, "POST", "/compliance/verify", nil)
	deadline := time.Now().Add(10 * time.Second)
	for env.server.compliance.Verifying() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	v := admin.must(200, "GET", "/compliance", nil)["chain"].(map[string]any)["verification"].(map[string]any)
	if v["ok"] != true || v["checked"].(float64) < 1 {
		t.Fatalf("verification = %v", v)
	}
	if _, err := env.server.compliance.Anchor(ctx); err != nil {
		t.Fatal(err)
	}
	as := admin.must(200, "GET", "/compliance/anchors", nil)["anchors"].([]any)
	if len(as) != 1 || as[0].(map[string]any)["kind"] != "daily" {
		t.Fatalf("anchors = %v", as)
	}

	r := admin.do("PUT", "/compliance/retention", map[string]any{"audit_days": 10, "network_days": 5000})
	if r.status != 422 || r.errCode() != "validation_failed" {
		t.Fatalf("retention: %d %v", r.status, r.body)
	}
	ret = admin.must(200, "PUT", "/compliance/retention", map[string]any{"audit_days": 730})
	if ret["audit_days"] != 730.0 || ret["network_days"] != 90.0 || ret["updated_by"] != adminUser {
		t.Fatalf("retention = %v", ret)
	}

	// A request by identifiers only.
	req := admin.must(201, "POST", "/privacy/requests", map[string]any{
		"kind": "export", "identifiers": []string{"lmartin", "lucie.martin@example.test"}, "notes": "Courrier du 2 décembre",
	})
	id := req["id"].(string)
	if req["subject"] != "lmartin" || req["status"] != "open" || req["created_by"] != adminUser {
		t.Fatalf("request = %v", req)
	}
	admin.expectErr(409, "not_exported", "POST", "/privacy/requests/"+id+"/complete", nil)
	admin.expectErr(409, "wrong_kind", "POST", "/privacy/requests/"+id+"/erase", map[string]any{"current_code": "000000"})
	admin.expectErr(422, "validation_failed", "POST", "/privacy/requests/"+id+"/extend", map[string]any{"reason": ""})
	req = admin.must(200, "POST", "/privacy/requests/"+id+"/extend", map[string]any{"reason": "Demande volumineuse"})
	if req["extended"] != true {
		t.Fatalf("extend = %v", req)
	}
	admin.expectErr(409, "already_extended", "POST", "/privacy/requests/"+id+"/extend", map[string]any{"reason": "encore"})
	req = admin.must(200, "PATCH", "/privacy/requests/"+id, map[string]any{"notes": "Courrier reçu le 2 décembre"})
	if req["notes"] != "Courrier reçu le 2 décembre" {
		t.Fatalf("update = %v", req)
	}
	admin.expectErr(422, "validation_failed", "PATCH", "/privacy/requests/"+id, map[string]any{"kind": "erase"})

	if _, err := env.pool.Exec(ctx, `INSERT INTO radius_events (at, username, result) VALUES (now(), 'lmartin', 'accept')`); err != nil {
		t.Fatal(err)
	}
	ex := admin.do("POST", "/privacy/requests/"+id+"/export", nil)
	if ex.status != 200 || !strings.HasPrefix(ex.header.Get("Content-Disposition"), `attachment; filename="libreds-export-`) {
		t.Fatalf("export: %d %v", ex.status, ex.header)
	}
	var data struct {
		Format string            `json:"format"`
		RADIUS []json.RawMessage `json:"radius"`
	}
	if err := json.Unmarshal([]byte(ex.raw), &data); err != nil || data.Format != "libreds-export-v1" || len(data.RADIUS) != 1 {
		t.Fatalf("export = %s, %v", ex.raw, err)
	}
	req = admin.must(200, "POST", "/privacy/requests/"+id+"/complete", nil)
	if req["status"] != "done" || req["exported_at"] == nil {
		t.Fatalf("complete = %v", req)
	}
	admin.expectErr(409, "request_closed", "POST", "/privacy/requests/"+id+"/reject", map[string]any{"reason": "x"})

	// Rejected.
	rej := admin.must(201, "POST", "/privacy/requests", map[string]any{"kind": "erase", "identifiers": []string{"inconnu"}})
	rej = admin.must(200, "POST", "/privacy/requests/"+rej["id"].(string)+"/reject", map[string]any{"reason": "Identité non vérifiée"})
	if rej["status"] != "rejected" || rej["reason"] != "Identité non vérifiée" {
		t.Fatalf("reject = %v", rej)
	}
	list := admin.must(200, "GET", "/privacy/requests?status=done", nil)["requests"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["id"] != id {
		t.Fatalf("list = %v", list)
	}
	admin.expectErr(422, "validation_failed", "GET", "/privacy/requests?status=maybe", nil)
	admin.expectErr(404, "not_found", "GET", "/privacy/requests/00000000-0000-4000-8000-000000000000", nil)
	admin.expectErr(404, "not_found", "GET", "/privacy/requests/nope", nil)

	var actions []string
	rows, err := env.pool.Query(ctx, `SELECT DISTINCT action FROM audit_events WHERE action LIKE 'privacy.%' OR action LIKE 'retention.%'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		actions = append(actions, a)
	}
	for _, a := range []string{"privacy.create", "privacy.extend", "privacy.update", "privacy.export", "privacy.complete", "privacy.reject", "retention.update"} {
		if !slices.Contains(actions, a) {
			t.Errorf("audit %s missing: %v", a, actions)
		}
	}

	// RBAC: read-only administrators see the chain, nothing else.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture20", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture20", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/compliance", nil)
	ro.expectErr(403, "forbidden", "PUT", "/compliance/retention", map[string]any{"audit_days": 400})
	ro.expectErr(403, "forbidden", "GET", "/privacy/requests", nil)
	ro.expectErr(403, "forbidden", "POST", "/privacy/requests", map[string]any{"kind": "export"})
}

// TestPrivacyEraseAPI erases what LibreDS keeps about a deleted account of
// the test directory.
func TestPrivacyEraseAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	_, codes := admin.enroll()
	ctx := context.Background()

	u := admin.must(201, "POST", "/users", map[string]any{"given_name": "Hugo", "family_name": "Effacé"})["user"].(map[string]any)
	uid, login := u["id"].(string), u["login"].(string)
	admin.expectErr(422, "validation_failed", "POST", "/privacy/requests", map[string]any{"kind": "erase", "subject_id": uid})
	exp := admin.must(201, "POST", "/privacy/requests", map[string]any{"kind": "export", "subject_id": uid})
	if exp["subject"] != "Hugo Effacé" || !slices.Contains(exp["identifiers"].([]any), any(login)) {
		t.Fatalf("export request = %v", exp)
	}
	admin.must(201, "POST", "/users/"+uid+"/ssh-keys", map[string]any{
		"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test"})
	admin.must(204, "DELETE", "/users/"+uid, nil)

	er := admin.must(201, "POST", "/privacy/requests", map[string]any{"kind": "erase", "subject_id": uid})
	eid := er["id"].(string)
	if er["subject"] != "Hugo Effacé" {
		t.Fatalf("erase request = %v", er)
	}
	admin.expectErr(422, "invalid_current_code", "POST", "/privacy/requests/"+eid+"/erase", map[string]any{"current_code": "000000"})
	er = admin.must(200, "POST", "/privacy/requests/"+eid+"/erase", map[string]any{"current_code": codes[0]})
	p := er["pseudonym"].(string)
	if er["status"] != "done" || !strings.HasPrefix(p, "anonyme-") || er["subject"] != p || len(er["identifiers"].([]any)) != 0 {
		t.Fatalf("erased = %v", er)
	}
	var left int
	if err := env.pool.QueryRow(ctx, `
SELECT (SELECT count(*) FROM audit_events WHERE before::text ILIKE '%Hugo%' OR after::text ILIKE '%Hugo%' OR actor_name ILIKE '%Effacé%' OR target_name ILIKE '%Effacé%' OR target_name = $1
    OR before::text ILIKE '%Effacé%' OR after::text ILIKE '%Effacé%' OR details::text ILIKE '%Effacé%')
  + (SELECT count(*) FROM user_ssh_keys WHERE user_id::text = $2)
  + (SELECT count(*) FROM recycle_bin WHERE object_guid = $2 AND snapshot IS NOT NULL)`, login, uid).Scan(&left); err != nil || left != 0 {
		t.Fatalf("left = %d, %v", left, err)
	}
	if _, err := env.server.compliance.Seal(ctx); err != nil {
		t.Fatal(err)
	}
	if v, err := env.server.compliance.Verify(ctx); err != nil || !v.OK || v.Pseudonymized == 0 {
		t.Fatalf("verify = %+v, %v", v, err)
	}
	// The open export request of the same person was not touched by the
	// erasure; it can be rejected.
	admin.must(200, "POST", "/privacy/requests/"+exp["id"].(string)+"/reject", map[string]any{"reason": "Compte effacé"})
}
