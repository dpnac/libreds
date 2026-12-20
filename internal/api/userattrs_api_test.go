package api

import (
	"strings"
	"testing"
)

func TestUserAttributesAPI(t *testing.T) {
	env := newTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	u := admin.must(201, "POST", "/users", map[string]any{"given_name": "Inès", "family_name": "Garnier", "title": "Comptable"})["user"].(map[string]any)
	id := u["id"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+id, nil) })

	got := admin.must(200, "GET", "/users/"+id+"/attributes", nil)
	attrs := map[string]map[string]any{}
	var names []string
	for _, a := range got["attributes"].([]any) {
		m := a.(map[string]any)
		name := m["name"].(string)
		attrs[strings.ToLower(name)] = m
		names = append(names, strings.ToLower(name))
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] > names[i] {
			t.Fatalf("not sorted: %s before %s", names[i-1], names[i])
		}
	}
	first := func(name, field string) string {
		t.Helper()
		a, ok := attrs[name]
		if !ok {
			t.Fatalf("attribute %s missing in %v", name, names)
		}
		v, _ := a[field].([]any)
		if len(v) == 0 {
			t.Fatalf("%s.%s empty: %v", name, field, a)
		}
		return v[0].(string)
	}
	if v := first("samaccountname", "values"); v != u["login"] {
		t.Fatalf("sAMAccountName = %q, want %v", v, u["login"])
	}
	if v := first("givenname", "values"); v != "Inès" {
		t.Fatalf("givenName = %q", v)
	}
	if v := first("title", "values"); v != "Comptable" {
		t.Fatalf("title = %q", v)
	}
	if k := attrs["objectguid"]["kind"]; k != "guid" || first("objectguid", "decoded") != id {
		t.Fatalf("objectGUID = %v, want %s", attrs["objectguid"], id)
	}
	if k := attrs["objectsid"]["kind"]; k != "sid" || !strings.HasPrefix(first("objectsid", "decoded"), "S-1-5-21-") {
		t.Fatalf("objectSid = %v", attrs["objectsid"])
	}
	if k := attrs["useraccountcontrol"]["kind"]; k != "flags" || !strings.Contains(first("useraccountcontrol", "decoded"), "NORMAL_ACCOUNT") {
		t.Fatalf("userAccountControl = %v", attrs["useraccountcontrol"])
	}
	if k := attrs["whencreated"]["kind"]; k != "time" || !strings.HasSuffix(first("whencreated", "decoded"), "Z") {
		t.Fatalf("whenCreated = %v", attrs["whencreated"])
	}
	if k := attrs["pwdlastset"]["kind"]; k != "time" {
		t.Fatalf("pwdLastSet = %v", attrs["pwdlastset"])
	}
	for _, secret := range []string{"unicodepwd", "supplementalcredentials", "ntpwdhistory", "dbcspwd"} {
		if _, ok := attrs[secret]; ok {
			t.Fatalf("secret attribute %s returned", secret)
		}
	}

	admin.expectErr(404, "not_found", "GET", "/users/00000000-0000-0000-0000-000000000000/attributes", nil)
	env.client().expectErr(401, "unauthorized", "GET", "/users/"+id+"/attributes", nil)
}
