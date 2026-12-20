package api

import (
	"context"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/sso"
)

func TestElevationAPI(t *testing.T) {
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	env.useSSO()
	admin.must(200, "PUT", "/sso/settings", map[string]any{"enabled": true, "issuer": ssoIssuer, "require_mfa": false})
	ctx := context.Background()

	delegate := func(name, role string) *client {
		c := env.client()
		pass := admin.must(201, "POST", "/admins", map[string]any{"username": name, "roles": []string{role}})["initial_password"].(string)
		c.must(200, "POST", "/auth/login", map[string]string{"username": name, "password": pass})
		c.enroll()
		c.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Delegue-passw0rd-1"})
		return c
	}
	ro, parc := delegate("lecture6", "read_only"), delegate("parc6", "device_admin")

	g := admin.must(201, "POST", "/groups", map[string]any{"name": "Test API Exploitation"})
	t.Cleanup(func() { admin.do("DELETE", "/groups/"+g["id"].(string), nil) })
	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Elsa", "family_name": "Moreau"})
	user := cu["user"].(map[string]any)
	uid, login, temp := user["id"].(string), user["login"].(string), cu["password"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })
	admin.must(200, "POST", "/groups/"+g["id"].(string)+"/members", map[string]any{"add": []string{user["dn"].(string)}})

	// Rules: read with devices.read, changed with policies.write.
	in := map[string]any{"name": "Serveurs de test", "groups": []string{"test api exploitation"}, "all_hosts": true, "max_hours": 2}
	ro.expectErr(403, "forbidden", "POST", "/policies/elevation", in)
	if c := fieldErr(t, parc.do("POST", "/policies/elevation", map[string]any{"name": "x", "groups": []string{"Inconnu"}, "all_hosts": true}), "groups"); c != "not_found" {
		t.Fatalf("unknown group: %q", c)
	}
	rule := parc.must(201, "POST", "/policies/elevation", in)
	rid := rule["id"].(string)
	if rule["groups"].([]any)[0] != "Test API Exploitation" || rule["max_hours"] != float64(2) {
		t.Fatalf("rule = %v", rule)
	}
	parc.expectErr(409, "name_taken", "POST", "/policies/elevation", in)
	if rs := ro.must(200, "GET", "/policies/elevation", nil)["rules"].([]any); len(rs) != 1 {
		t.Fatalf("rules = %v", rs)
	}

	// The user asks from Mon espace.
	me := env.browserClient()
	me.expectErr(401, "unauthorized", "GET", "/account/elevations", nil)
	me.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": temp})
	if b := me.must(200, "POST", "/sign-in/password", map[string]string{"current_password": temp, "new_password": "Nouveau-passw0rd-Elev"}); b["stage"] != sso.StageFull {
		t.Fatalf("stage = %v", b)
	}
	mine := me.must(200, "GET", "/account/elevations", nil)
	if rs := mine["rules"].([]any); len(rs) != 1 || rs[0].(map[string]any)["id"] != rid || mine["supported"] != true {
		t.Fatalf("eligible = %v", mine)
	}
	if c := fieldErr(t, me.do("POST", "/account/elevations", map[string]any{"rule_id": rid, "hours": 3, "reason": "maintenance"}), "hours"); c != "too_long" {
		t.Fatalf("too long: %q", c)
	}
	me.expectErr(403, "not_eligible", "POST", "/account/elevations", map[string]any{"rule_id": "00000000-0000-0000-0000-000000000000", "hours": 1, "reason": "x"})
	req := me.must(201, "POST", "/account/elevations", map[string]any{"rule_id": rid, "hours": 2, "reason": "Mise à jour du noyau"})
	id := req["id"].(string)
	if req["status"] != "pending" || req["user_login"] != strings.ToLower(login) {
		t.Fatalf("request = %v", req)
	}
	me.expectErr(409, "elevation_open", "POST", "/account/elevations", map[string]any{"rule_id": rid, "hours": 1, "reason": "encore"})

	// The approvers: read_only sees, cannot decide; the device administrator
	// decides, unless the request is theirs.
	list := ro.must(200, "GET", "/elevations?status=open", nil)
	if list["pending"] != float64(1) || list["can_approve"] != false || len(list["requests"].([]any)) != 1 {
		t.Fatalf("list = %v", list)
	}
	ro.expectErr(403, "forbidden", "POST", "/elevations/"+id+"/approve", nil)
	ro.expectErr(422, "validation_failed", "GET", "/elevations?status=nimporte", nil)
	same := delegate(strings.ToLower(login), "device_admin")
	same.expectErr(403, "self_approval", "POST", "/elevations/"+id+"/approve", nil)
	if l := parc.must(200, "GET", "/elevations", nil); l["can_approve"] != true {
		t.Fatalf("can_approve = %v", l)
	}
	ok := parc.must(200, "POST", "/elevations/"+id+"/approve", map[string]any{"note": "ok ce soir"})
	if ok["status"] != "active" || ok["decided_by"] != "parc6" || ok["expires_at"] == nil {
		t.Fatalf("approved = %v", ok)
	}
	parc.expectErr(409, "elevation_state", "POST", "/elevations/"+id+"/deny", nil)
	gs, err := env.server.elevation.ActiveGrants(ctx)
	if err != nil || len(gs) != 1 || gs[0].User != strings.ToLower(login) || !gs[0].AllHosts {
		t.Fatalf("grants = %+v %v", gs, err)
	}

	// The requester ends it early, then asks again; an administrator
	// refuses.
	if c := me.must(200, "POST", "/account/elevations/"+id+"/cancel", nil); c["status"] != "cancelled" {
		t.Fatalf("cancel = %v", c)
	}
	me.expectErr(409, "elevation_state", "POST", "/account/elevations/"+id+"/cancel", nil)
	r2 := me.must(201, "POST", "/account/elevations", map[string]any{"rule_id": rid, "hours": 1, "reason": "diagnostic"})
	if d := parc.must(200, "POST", "/elevations/"+r2["id"].(string)+"/deny", map[string]any{"note": "pas maintenant"}); d["status"] != "denied" {
		t.Fatalf("deny = %v", d)
	}
	r3 := me.must(201, "POST", "/account/elevations", map[string]any{"rule_id": rid, "hours": 1, "reason": "diagnostic"})
	parc.must(200, "POST", "/elevations/"+r3["id"].(string)+"/approve", nil)

	// Disabled account: the elevation ends at once.
	admin.must(200, "PATCH", "/users/"+uid, map[string]any{"enabled": false})
	if gs, _ := env.server.elevation.ActiveGrants(ctx); len(gs) != 0 {
		t.Fatalf("disabled account keeps its elevation: %+v", gs)
	}
	if l := ro.must(200, "GET", "/elevations?status=revoked", nil)["requests"].([]any); len(l) != 1 {
		t.Fatalf("revoked = %v", l)
	}
	parc.must(204, "DELETE", "/policies/elevation/"+rid, nil)
	parc.expectErr(404, "not_found", "DELETE", "/policies/elevation/"+rid, nil)

	var actions []string
	rows, err := env.pool.Query(ctx, `SELECT action FROM audit_events WHERE action LIKE 'elevation%' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		actions = append(actions, a)
	}
	rows.Close()
	want := "elevation_rule.create elevation.request elevation.approve elevation.cancel elevation.request elevation.deny " +
		"elevation.request elevation.approve elevation.end elevation_rule.delete"
	if got := strings.Join(actions, " "); got != want {
		t.Fatalf("audit = %s\nwant    %s", got, want)
	}
}
