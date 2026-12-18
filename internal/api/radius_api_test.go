package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/radius"
	"github.com/dpnac/libreds/internal/selftls"
)

// radiusDir is a fixed directory for the RADIUS rules.
type radiusDir struct{}

const (
	dnWifi   = "CN=Wifi Personnel,OU=Groupes,DC=entreprise,DC=lan"
	dnCompta = "CN=Comptabilite,OU=Groupes,DC=entreprise,DC=lan"
	dnUsers  = "CN=Domain Users,CN=Users,DC=entreprise,DC=lan"
)

func (radiusDir) Users(context.Context) ([]directory.User, error) {
	u := func(login string, enabled bool) directory.User {
		return directory.User{Login: login, DN: "CN=" + login + ",OU=Personnes,DC=entreprise,DC=lan", Enabled: enabled}
	}
	admin := u("Administrator", true)
	admin.Builtin = true
	return []directory.User{u("Claire.Bernard", true), u("louis.petit", true), u("emma.moreau", false), u("hugo.roux", true), admin}, nil
}

func (radiusDir) Groups(context.Context) ([]directory.Group, error) {
	p := func(l string) string { return "CN=" + l + ",OU=Personnes,DC=entreprise,DC=lan" }
	return []directory.Group{
		// Nested group, a disabled account and a loop.
		{Name: "Wifi Personnel", DN: dnWifi, Members: []string{p("Claire.Bernard"), p("emma.moreau"), dnCompta}},
		{Name: "Comptabilite", DN: dnCompta, Members: []string{p("louis.petit"), dnWifi}},
		{Name: "Domain Users", DN: dnUsers, Builtin: true},
	}, nil
}

func TestRadiusAPI(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	ctx := context.Background()

	// Settings: off by default, no controller reported yet.
	st := admin.must(200, "GET", "/radius/settings", nil)
	if st["enabled"] != false || len(st["controllers"].([]any)) != 0 || st["server_name"] != "radius.entreprise.lan" || st["ca_sha256"] != nil {
		t.Fatalf("settings = %v", st)
	}
	admin.expectErr(422, "validation_failed", "PUT", "/radius/settings", map[string]any{})
	admin.expectErr(404, "not_found", "GET", "/radius/ca", nil)

	// Clients: the secret is shown once, never listed.
	c1 := admin.must(201, "POST", "/radius/clients", map[string]any{"name": "Borne accueil", "address": "192.0.2.10", "description": "Rez-de-chaussée"})
	secret1 := c1["secret"].(string)
	cl1 := c1["client"].(map[string]any)
	id1 := cl1["id"].(string)
	if len(secret1) != 24 || cl1["require_message_authenticator"] != true || cl1["secret_hint"] == "" || strings.Contains(secret1, cl1["secret_hint"].(string)) == false {
		t.Fatalf("client = %v (secret %d chars)", c1, len(secret1))
	}
	c2 := admin.must(201, "POST", "/radius/clients", map[string]any{"name": "Commutateurs", "address": "198.51.100.7/24", "secret": "Secret-Partage-Fictif-01",
		"require_message_authenticator": false})
	id2 := c2["client"].(map[string]any)["id"].(string)
	if c2["secret"] != "Secret-Partage-Fictif-01" || c2["client"].(map[string]any)["address"] != "198.51.100.0/24" ||
		c2["client"].(map[string]any)["require_message_authenticator"] != false {
		t.Fatalf("client 2 = %v", c2)
	}
	for _, tc := range []struct {
		body  map[string]any
		field string
	}{
		{map[string]any{"name": "", "address": "192.0.2.20"}, "name"},
		{map[string]any{"name": "Borne 2", "address": "pas-une-adresse"}, "address"},
		{map[string]any{"name": "Borne 2", "address": "0.0.0.0/0"}, "address"},
		{map[string]any{"name": "Borne 2", "address": "192.0.2.20", "secret": "court"}, "secret"},
		{map[string]any{"name": "Borne 2", "address": "192.0.2.20", "secret": `avec"guillemet`}, "secret"},
	} {
		r := admin.do("POST", "/radius/clients", tc.body)
		if r.status != 422 || !strings.Contains(r.raw, `"`+tc.field+`"`) {
			t.Errorf("create %v = %d %s", tc.body, r.status, r.raw)
		}
	}
	admin.expectErr(409, "radius_client_exists", "POST", "/radius/clients", map[string]any{"name": "borne accueil", "address": "192.0.2.11"})
	admin.expectErr(409, "radius_client_exists", "POST", "/radius/clients", map[string]any{"name": "Borne étage", "address": "192.0.2.10"})
	list := admin.do("GET", "/radius/clients", nil)
	if list.status != 200 || strings.Contains(list.raw, secret1) || strings.Contains(list.raw, "Secret-Partage-Fictif-01") || len(list.body["clients"].([]any)) != 2 {
		t.Fatalf("list = %d %s", list.status, list.raw)
	}
	if u := admin.must(200, "PATCH", "/radius/clients/"+id1, map[string]any{"description": "Accueil", "enabled": false}); u["enabled"] != false || u["description"] != "Accueil" {
		t.Fatalf("update = %v", u)
	}
	admin.expectErr(404, "not_found", "PATCH", "/radius/clients/not-a-uuid", map[string]any{"enabled": true})
	rot := admin.must(200, "POST", "/radius/clients/"+id1+"/secret", nil)
	if rot["secret"] == secret1 || len(rot["secret"].(string)) != 24 {
		t.Fatalf("rotate = %v", rot)
	}
	secret1 = rot["secret"].(string)
	admin.must(200, "PATCH", "/radius/clients/"+id1, map[string]any{"enabled": true})
	if u := admin.must(200, "PATCH", "/radius/clients/"+id2, map[string]any{"require_message_authenticator": true}); u["require_message_authenticator"] != true {
		t.Fatalf("update = %v", u)
	}
	admin.must(200, "PATCH", "/radius/clients/"+id2, map[string]any{"require_message_authenticator": false})

	// Rules: groups come from the directory.
	admin.expectErr(409, "directory_not_ready", "POST", "/radius/rules", map[string]any{"name": "Personnel", "groups": []string{"Wifi Personnel"}})
	env.server.radius.Dir = func(context.Context) (radius.Directory, error) { return radiusDir{}, nil }
	r1 := admin.must(201, "POST", "/radius/rules", map[string]any{"name": "Personnel", "groups": []string{"wifi personnel"}, "vlan": "20", "clients": []string{id1}})
	if r1["position"] != float64(1) || !slices.Equal(anyStrings(r1["groups"]), []string{"Wifi Personnel"}) || r1["vlan"] != "20" {
		t.Fatalf("rule = %v", r1)
	}
	r2 := admin.must(201, "POST", "/radius/rules", map[string]any{"name": "Tout le monde", "groups": []string{"Domain Users"}, "vlan": "invites"})
	if r2["position"] != float64(2) || len(r2["clients"].([]any)) != 0 {
		t.Fatalf("rule 2 = %v", r2)
	}
	for _, tc := range []struct {
		body  map[string]any
		field string
	}{
		{map[string]any{"name": "X", "groups": []string{"Inconnu"}}, "groups"},
		{map[string]any{"name": "X", "groups": []string{}}, "groups"},
		{map[string]any{"name": "X"}, "groups"},
		{map[string]any{"name": "X", "groups": []string{"Comptabilite"}, "vlan": "4095"}, "vlan"},
		{map[string]any{"name": "X", "groups": []string{"Comptabilite"}, "vlan": "a b"}, "vlan"},
		{map[string]any{"name": "X", "groups": []string{"Comptabilite"}, "clients": []string{"00000000-0000-0000-0000-000000000000"}}, "clients"},
	} {
		r := admin.do("POST", "/radius/rules", tc.body)
		if r.status != 422 || !strings.Contains(r.raw, `"`+tc.field+`"`) {
			t.Errorf("create rule %v = %d %s", tc.body, r.status, r.raw)
		}
	}
	admin.expectErr(409, "radius_client_in_use", "DELETE", "/radius/clients/"+id1, nil)
	admin.expectErr(422, "validation_failed", "PUT", "/radius/rules/order", map[string]any{"ids": []string{r1["id"].(string)}})
	ord := admin.must(200, "PUT", "/radius/rules/order", map[string]any{"ids": []string{r2["id"].(string), r1["id"].(string)}})["rules"].([]any)
	if ord[0].(map[string]any)["name"] != "Tout le monde" || ord[1].(map[string]any)["position"] != float64(2) {
		t.Fatalf("order = %v", ord)
	}
	admin.must(200, "PUT", "/radius/rules/order", map[string]any{"ids": []string{r1["id"].(string), r2["id"].(string)}})
	if u := admin.must(200, "PATCH", "/radius/rules/"+r2["id"].(string), map[string]any{"vlan": ""}); u["vlan"] != "" || u["name"] != "Tout le monde" {
		t.Fatalf("rule update = %v", u)
	}

	// The companions: nothing until RADIUS is on and announced.
	comp, bearer, ctlID := radiusCompanion(t, env, admin)
	policy := func(body any) map[string]any {
		t.Helper()
		r := comp.do("POST", "/dc/policy", body, bearer...)
		if r.status != 200 {
			t.Fatalf("policy = %d %v", r.status, r.body)
		}
		return r.body
	}
	feat := []string{"radius"}
	if p := policy(map[string]any{"features": feat}); p["radius"] != nil {
		t.Fatalf("radius while off: %v", p)
	}
	if s := admin.must(200, "PUT", "/radius/settings", map[string]any{"enabled": true}); s["enabled"] != true {
		t.Fatalf("enable = %v", s)
	}
	if p := policy(map[string]any{"features": []string{"laps"}}); p["radius"] != nil {
		t.Fatalf("radius without the feature: %v", p)
	}
	rad := policy(map[string]any{"features": feat})["radius"].(map[string]any)
	if rad["domain"] != "entreprise.lan" || rad["revision"] == "" || rad["certificate"] != nil || rad["ca"] != nil {
		t.Fatalf("radius = %v", rad)
	}
	clients := rad["clients"].([]any)
	if len(clients) != 2 {
		t.Fatalf("clients = %v", clients)
	}
	secrets := map[string]string{}
	requireMA := map[string]any{}
	for _, c := range clients {
		c := c.(map[string]any)
		secrets[c["id"].(string)] = c["secret"].(string)
		requireMA[c["id"].(string)] = c["require_message_authenticator"]
	}
	if requireMA[id1] != true || requireMA[id2] != nil {
		t.Fatalf("require_message_authenticator = %v", requireMA)
	}
	if secrets[id1] != secret1 || secrets[id2] != "Secret-Partage-Fictif-01" {
		t.Fatalf("secrets not opened: %v", clients)
	}
	rules := rad["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("rules = %v", rules)
	}
	ru1, ru2 := rules[0].(map[string]any), rules[1].(map[string]any)
	if ru1["name"] != "Personnel" || !slices.Equal(anyStrings(ru1["members"]), []string{"claire.bernard", "louis.petit"}) ||
		!slices.Equal(anyStrings(ru1["clients"]), []string{id1}) || ru1["vlan"] != "20" {
		t.Fatalf("rule 1 = %v", ru1)
	}
	if !slices.Equal(anyStrings(ru2["members"]), []string{"claire.bernard", "hugo.roux", "louis.petit"}) {
		t.Fatalf("rule 2 = %v", ru2)
	}
	// Same input, same revision; a change gives another.
	if again := policy(map[string]any{"features": feat})["radius"].(map[string]any); again["revision"] != rad["revision"] {
		t.Fatalf("revision changed: %v / %v", again["revision"], rad["revision"])
	}
	// A rule naming only disabled clients applies to none.
	admin.must(200, "PATCH", "/radius/clients/"+id1, map[string]any{"enabled": false})
	rad2 := policy(map[string]any{"features": feat})["radius"].(map[string]any)
	if rad2["revision"] == rad["revision"] || len(rad2["clients"].([]any)) != 1 || len(rad2["rules"].([]any)) != 1 {
		t.Fatalf("radius = %v", rad2)
	}
	admin.must(200, "PATCH", "/radius/clients/"+id1, map[string]any{"enabled": true})

	// EAP-TLS: the smart card authority and the active cards' current
	// certificates, once both are on.
	if st := admin.must(200, "PUT", "/radius/settings", map[string]any{"eap_tls": true}); st["eap_tls"] != true || st["enabled"] != true || st["smartcards"] != false {
		t.Fatalf("eap_tls = %v", st)
	}
	if rad := policy(map[string]any{"features": feat})["radius"].(map[string]any); rad["client_ca"] != nil || rad["certificates"] != nil {
		t.Fatalf("EAP-TLS without smart cards: %v", rad)
	}
	admin.must(200, "PUT", "/smartcards/settings", map[string]any{"enabled": true})
	if _, err := env.pool.Exec(ctx, `INSERT INTO smartcards (user_id, login, upn, status, cert_serial) VALUES
		('u1', 'Claire.Bernard', 'claire.bernard@entreprise.lan', 'active', '0A1B'),
		('u2', 'louis.petit', 'louis.petit@entreprise.lan', 'suspended', '0C2D')`); err != nil {
		t.Fatal(err)
	}
	tlsRad := policy(map[string]any{"features": feat})["radius"].(map[string]any)
	certs, _ := tlsRad["certificates"].([]any)
	if !strings.HasPrefix(fmt.Sprint(tlsRad["client_ca"]), "-----BEGIN CERTIFICATE-----") || len(certs) != 1 ||
		certs[0].(map[string]any)["serial"] != "a1b" || certs[0].(map[string]any)["login"] != "claire.bernard" || tlsRad["revision"] == rad["revision"] {
		t.Fatalf("EAP-TLS = %v", tlsRad)
	}
	if st := admin.must(200, "GET", "/radius/settings", nil); st["smartcards"] != true {
		t.Fatalf("settings = %v", st)
	}
	admin.must(200, "PUT", "/radius/settings", map[string]any{"eap_tls": false})
	if again := policy(map[string]any{"features": feat})["radius"].(map[string]any); again["revision"] != rad["revision"] {
		t.Fatalf("EAP-TLS off: %v", again)
	}

	// Report: state and events.
	now := time.Now().UTC().Truncate(time.Second)
	rep := map[string]any{
		"installed": true, "running": true, "version": "3.2.5", "revision": rad["revision"], "cert_sha256": strings.Repeat("ab", 32),
		"events": []map[string]any{
			{"at": now.Add(-2 * time.Minute), "client": id1, "user": "claire.bernard", "mac": "02-00-00-00-00-01", "method": "peap", "result": "accept", "rule": "Personnel", "vlan": "20"},
			{"at": now.Add(-time.Minute), "client": id2, "user": "louis.petit", "mac": "02-00-00-00-00-02", "method": "pap", "result": "reject", "reason": "bad_password"},
			{"at": now, "client": "inconnu", "user": "hugo.roux", "method": "pap", "result": "peut-etre"},
		},
	}
	policy(map[string]any{"features": feat, "radius": rep})
	ev := admin.must(200, "GET", "/radius/events", nil)["events"].([]any)
	if len(ev) != 2 {
		t.Fatalf("events = %v", ev)
	}
	e0 := ev[0].(map[string]any)
	if e0["username"] != "louis.petit" || e0["client"] != "Commutateurs" || e0["controller"] != "dc1" || e0["reason"] != "bad_password" {
		t.Fatalf("event = %v", e0)
	}
	if ev := admin.must(200, "GET", "/radius/events?result=accept", nil)["events"].([]any); len(ev) != 1 || ev[0].(map[string]any)["vlan"] != "20" {
		t.Fatalf("accepted = %v", ev)
	}
	if ev := admin.must(200, "GET", "/radius/events?q=CLAIRE", nil)["events"].([]any); len(ev) != 1 {
		t.Fatalf("search = %v", ev)
	}
	if ev := admin.must(200, "GET", "/radius/events?client="+id2, nil)["events"].([]any); len(ev) != 1 {
		t.Fatalf("by client = %v", ev)
	}
	before := int(e0["id"].(float64))
	if ev := admin.must(200, "GET", "/radius/events?limit=1&before="+strconv.Itoa(before), nil)["events"].([]any); len(ev) != 1 || ev[0].(map[string]any)["username"] != "claire.bernard" {
		t.Fatalf("page = %v", ev)
	}
	admin.expectErr(422, "validation_failed", "GET", "/radius/events?result=autre", nil)
	admin.expectErr(422, "validation_failed", "GET", "/radius/events?limit=500", nil)
	for _, c := range admin.must(200, "GET", "/radius/clients", nil)["clients"].([]any) {
		if c := c.(map[string]any); c["last_seen_at"] == nil {
			t.Fatalf("last seen not set: %v", c)
		}
	}
	st = admin.must(200, "GET", "/radius/settings", nil)
	ctls := st["controllers"].([]any)
	if len(ctls) != 1 {
		t.Fatalf("controllers = %v", st)
	}
	if c := ctls[0].(map[string]any); c["controller_id"] != ctlID || c["hostname"] != "dc1" || c["running"] != true || c["version"] != "3.2.5" || c["self_signed"] != true {
		t.Fatalf("controller = %v", c)
	}

	// With the internal CA: the controller's key is signed.
	tlsDir := filepath.Join(t.TempDir(), "tls")
	if _, err := selftls.Ensure(tlsDir, []string{"console.entreprise.lan"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	env.server.radius.CA = func() (string, string, error) { return selftls.CA(tlsDir) }
	env.server.radius.Sign = func(names []string, pub any) (selftls.Signed, error) {
		return selftls.Sign(tlsDir, names, pub, time.Now())
	}
	caPEM, caSHA, _ := selftls.CA(tlsDir)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pub := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	rad = policy(map[string]any{"features": feat, "radius": map[string]any{"installed": true, "running": true, "public_key": pub}})["radius"].(map[string]any)
	if rad["ca"] != caPEM || rad["certificate"] == nil {
		t.Fatalf("radius = %v", rad)
	}
	blk, _ := pem.Decode([]byte(rad["certificate"].(string)))
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(leaf.DNSNames, []string{"radius.entreprise.lan", "dc1.entreprise.lan"}) || !leaf.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) {
		t.Fatalf("certificate names %v", leaf.DNSNames)
	}
	// Installed: not signed again until it nears its end.
	sum := sha256.Sum256(blk.Bytes)
	notAfter := leaf.NotAfter
	rad = policy(map[string]any{"features": feat, "radius": map[string]any{"installed": true, "running": true, "public_key": pub,
		"cert_ca": caSHA, "cert_not_after": notAfter, "cert_sha256": hex.EncodeToString(sum[:])}})["radius"].(map[string]any)
	if rad["certificate"] != nil || rad["ca"] != caPEM {
		t.Fatalf("signed again: %v", rad)
	}
	soon := time.Now().Add(10 * 24 * time.Hour)
	rad = policy(map[string]any{"features": feat, "radius": map[string]any{"public_key": pub, "cert_ca": caSHA, "cert_not_after": soon}})["radius"].(map[string]any)
	if rad["certificate"] == nil {
		t.Fatal("not renewed")
	}
	if st := admin.must(200, "GET", "/radius/settings", nil); st["ca_sha256"] != caSHA || st["controllers"].([]any)[0].(map[string]any)["self_signed"] != false {
		t.Fatalf("settings = %v", st)
	}
	res, body := admin.rawGet("/radius/ca")
	if res.StatusCode != http.StatusOK || string(body) != caPEM {
		t.Fatalf("ca = %d", res.StatusCode)
	}

	// Removal.
	admin.must(204, "DELETE", "/radius/rules/"+r1["id"].(string), nil)
	admin.must(204, "DELETE", "/radius/clients/"+id1, nil)
	admin.expectErr(404, "not_found", "DELETE", "/radius/clients/"+id1, nil)
	admin.expectErr(404, "not_found", "DELETE", "/radius/rules/"+r1["id"].(string), nil)

	// RBAC: a read-only operator reads, does not change.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/radius/clients", nil)
	ro.must(200, "GET", "/radius/events", nil)
	ro.expectErr(403, "forbidden", "POST", "/radius/clients", map[string]any{"name": "Borne", "address": "192.0.2.30"})
	ro.expectErr(403, "forbidden", "PUT", "/radius/settings", map[string]any{"enabled": false})

	// Audit: every change, never a secret.
	var n, leaks int
	if err := env.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action LIKE 'radius.%'),
		count(*) FILTER (WHERE concat(before::text, after::text, details::text) LIKE '%' || $1 || '%' OR concat(before::text, after::text, details::text) LIKE '%Secret-Partage-Fictif-01%')
		FROM audit_events`, secret1).Scan(&n, &leaks); err != nil {
		t.Fatal(err)
	}
	var actions []string
	rows, _ := env.pool.Query(ctx, `SELECT DISTINCT action FROM audit_events WHERE action LIKE 'radius.%' ORDER BY action`)
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		actions = append(actions, a)
	}
	rows.Close()
	slices.Sort(actions) // the database collation may ignore punctuation
	want := []string{"radius.client_create", "radius.client_delete", "radius.client_secret", "radius.client_update", "radius.rule_create",
		"radius.rule_delete", "radius.rule_update", "radius.rules_order", "radius.server_cert", "radius.settings_update"}
	if leaks != 0 || !slices.Equal(actions, want) {
		t.Fatalf("audit: %d entries, %d leaks, actions %v", n, leaks, actions)
	}
}

// radiusCompanion enrolls the primary's companion (dc1).
func radiusCompanion(t *testing.T, env *testEnv, admin *client) (*client, []string, string) {
	t.Helper()
	cs := admin.must(200, "GET", "/controllers", nil)["controllers"].([]any)
	id := cs[0].(map[string]any)["id"].(string)
	tok := admin.must(200, "POST", "/controllers/"+id+"/enrollment", nil)["token"].(string)
	comp := env.client()
	e := comp.must(200, "POST", "/dc/enroll", map[string]any{"token": tok, "hostname": "dc1.entreprise.lan"})
	return comp, []string{"Authorization", "Bearer " + e["secret"].(string)}, id
}

func anyStrings(v any) []string {
	out := []string{}
	for _, s := range v.([]any) {
		out = append(out, s.(string))
	}
	return out
}
