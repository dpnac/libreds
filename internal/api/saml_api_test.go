package api

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"html"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"

	"github.com/dpnac/libreds/internal/sso"
)

// testSP is a SAML application: its key, its certificate and the
// library's service provider around them.
func testSP(t *testing.T, idp *saml.EntityDescriptor) (*saml.ServiceProvider, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "app.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	mustURL := func(s string) url.URL { u, _ := url.Parse(s); return *u }
	sp := &saml.ServiceProvider{
		EntityID: "https://app.example.test/saml", Key: key, Certificate: cert,
		MetadataURL: mustURL("https://app.example.test/saml"), AcsURL: mustURL("https://app.example.test/saml/acs"),
		SloURL: mustURL("https://app.example.test/saml/slo"), IDPMetadata: idp,
		SignatureMethod: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", AllowIDPInitiated: true,
	}
	return sp, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

var samlField = regexp.MustCompile(`name="(SAMLResponse|RelayState)" value="([^"]*)"`)

// postedResponse reads the page that posts a response to the application.
func postedResponse(t *testing.T, br *client, path string) (action string, fields url.Values) {
	t.Helper()
	res, err := br.hc.Get(ssoIssuer + path)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Security-Policy"), "form-action") {
		t.Fatalf("GET %s = %d %s", path, res.StatusCode, body)
	}
	m := regexp.MustCompile(`action="([^"]*)"`).FindSubmatch(body)
	if m == nil {
		t.Fatalf("no form: %s", body)
	}
	fields = url.Values{}
	for _, f := range samlField.FindAllSubmatch(body, -1) {
		fields.Set(string(f[1]), html.UnescapeString(string(f[2])))
	}
	if fields.Get("SAMLResponse") == "" {
		t.Fatalf("no SAMLResponse: %s", body)
	}
	return html.UnescapeString(string(m[1])), fields
}

// assertionOf checks a posted response as the application does.
func assertionOf(t *testing.T, sp *saml.ServiceProvider, fields url.Values, ids []string) *saml.Assertion {
	t.Helper()
	req, _ := http.NewRequest("POST", sp.AcsURL.String(), strings.NewReader(fields.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		t.Fatal(err)
	}
	a, err := sp.ParseResponse(req, ids)
	if err != nil {
		var ie *saml.InvalidResponseError
		if errors.As(err, &ie) {
			t.Fatalf("response refused: %v", ie.PrivateErr)
		}
		t.Fatalf("response refused: %v", err)
	}
	return a
}

func attrValues(a *saml.Assertion, name string) []string {
	var out []string
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			if at.Name == name {
				for _, v := range at.Values {
					out = append(out, v.Value)
				}
			}
		}
	}
	return out
}

func redirectOf(t *testing.T, br *client, u string) *url.URL {
	t.Helper()
	res, err := br.hc.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusFound && res.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET %s = %d %s", u, res.StatusCode, body)
	}
	loc, err := res.Request.URL.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func TestSAMLAPI(t *testing.T) {
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	env.useSSO()
	admin.must(200, "PUT", "/sso/settings", map[string]any{"enabled": true, "issuer": ssoIssuer, "require_mfa": false})

	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Léa", "family_name": "Martin"})
	user := cu["user"].(map[string]any)
	uid, login, temp := user["id"].(string), user["login"].(string), cu["password"].(string)
	mail, _ := user["mail"].(string)
	if mail == "" {
		t.Fatalf("user without e-mail: %v", user)
	}
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })
	dn := admin.must(200, "GET", "/users/"+uid, nil)["dn"].(string)
	var gids []string
	for _, name := range []string{"Test SAML Équipe", "Test SAML Autre"} {
		gid := admin.must(201, "POST", "/groups", map[string]any{"name": name})["id"].(string)
		t.Cleanup(func() { admin.do("DELETE", "/groups/"+gid, nil) })
		gids = append(gids, gid)
	}
	admin.must(200, "POST", "/groups/"+gids[0]+"/members", map[string]any{"add": []string{dn}})

	// The identity provider: addresses, certificate, metadata.
	info := admin.must(200, "GET", "/sso/saml", nil)
	if info["entity_id"] != ssoIssuer+sso.SAMLMetadataPath || info["sso_url"] != ssoIssuer+sso.SAMLSSOPath ||
		!strings.Contains(info["certificate"].(string), "BEGIN CERTIFICATE") || len(info["sha256"].(string)) != 95 {
		t.Fatalf("info = %v", info)
	}
	br := env.browserClient()
	res, err := br.hc.Get(ssoIssuer + sso.SAMLMetadataPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	var idpMD saml.EntityDescriptor
	if err := xml.Unmarshal(raw, &idpMD); err != nil || idpMD.EntityID != info["entity_id"] {
		t.Fatalf("metadata = %v %s", err, raw)
	}
	sp, spCert := testSP(t, &idpMD)

	// SAML applications: validation, then creation (audited).
	f := fields(t, admin.do("POST", "/sso/clients", map[string]any{"name": "App SAML", "kind": "saml", "redirect_uris": []string{"https://app.example.test/saml/acs"},
		"saml": map[string]any{"entity_id": "", "slo_url": "https://app.example.test/saml/slo", "name_id": "x"}}))
	if f["entity_id"] != "required" || f["certificate"] != "required_for_slo" || f["name_id"] != "invalid" {
		t.Errorf("fields = %v", f)
	}
	if f := fields(t, admin.do("POST", "/sso/clients", map[string]any{"name": "OIDC", "kind": "web", "redirect_uris": []string{"https://a.example.test/cb"}, "saml": map[string]any{}})); f["saml"] != "not_allowed" {
		t.Errorf("saml on an OIDC client: %v", f)
	}
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture2", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture2", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/sso/saml", nil)
	ro.expectErr(403, "forbidden", "POST", "/sso/clients", map[string]any{"name": "x", "kind": "saml"})

	created := admin.must(201, "POST", "/sso/clients", map[string]any{
		"name": "App SAML", "kind": "saml", "redirect_uris": []string{"https://app.example.test/saml/acs"}, "groups_claim": "always",
		"saml": map[string]any{
			"entity_id": sp.EntityID, "slo_url": "https://app.example.test/saml/slo", "certificate": spCert,
			"name_id": "email", "attributes": "oid", "signed_requests": true,
		},
	})
	client := created["client"].(map[string]any)
	cid := client["id"].(string)
	if created["secret"] != "" || client["saml"].(map[string]any)["certificate_subject"] != "CN=app.example.test" {
		t.Fatalf("created = %v", created)
	}
	if f := fields(t, admin.do("POST", "/sso/clients", map[string]any{"name": "App 2", "kind": "saml", "redirect_uris": []string{"https://b.example.test/acs"},
		"saml": map[string]any{"entity_id": sp.EntityID}})); f["entity_id"] != "taken" {
		t.Errorf("same entity: %v", f)
	}
	if b := admin.must(200, "GET", "/audit?action=sso.client.create", nil); len(b["events"].([]any)) == 0 {
		t.Error("creation not audited")
	}

	// An unsigned request is refused: this application signs them.
	spKey, spMethod := sp.Key, sp.SignatureMethod
	sp.Key, sp.SignatureMethod = nil, ""
	unsigned, err := sp.MakeRedirectAuthenticationRequest("rs-1")
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := br.hc.Get(unsigned.String()); res.StatusCode != 400 {
		t.Errorf("unsigned request = %d", res.StatusCode)
	}
	sp.Key, sp.SignatureMethod = spKey, spMethod

	// SP-initiated: not signed in, the browser goes to the sign-in page.
	authn, err := sp.MakeRedirectAuthenticationRequest("rs-1")
	if err != nil {
		t.Fatal(err)
	}
	reqID := requestIDOf(t, authn)
	cont := redirectOf(t, br, authn.String())
	if !strings.HasPrefix(cont.Path, sso.SAMLContinuePath) {
		t.Fatalf("after the request: %s", cont)
	}
	rid := strings.TrimPrefix(cont.Path, sso.SAMLContinuePath)
	if to := redirectOf(t, br, cont.String()); to.Path != "/connexion" || to.Query().Get("saml") != rid {
		t.Fatalf("not signed in: %s", to)
	}
	if b := br.must(200, "GET", "/sign-in/saml?request="+rid, nil); b["app"].(map[string]any)["name"] != "App SAML" {
		t.Fatalf("request info = %v", b)
	}
	br.expectErr(410, "sign_in_expired", "GET", "/sign-in/saml?request=inconnu", nil)
	br.expectErr(401, "unauthorized", "POST", "/sign-in/saml", map[string]string{"request": rid})

	// Sign-in, then the response for the application.
	br.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": temp})
	const pw = "Nouveau-passw0rd-SAML"
	if b := br.must(200, "POST", "/sign-in/password", map[string]string{"current_password": temp, "new_password": pw}); b["stage"] != sso.StageFull {
		t.Fatalf("stage = %v", b)
	}
	to := br.must(200, "POST", "/sign-in/saml", map[string]string{"request": rid})["redirect_to"]
	if to != sso.SAMLContinuePath+rid {
		t.Fatalf("redirect_to = %v", to)
	}
	action, form := postedResponse(t, br, to.(string))
	if action != "https://app.example.test/saml/acs" || form.Get("RelayState") != "rs-1" {
		t.Fatalf("form = %s %v", action, form)
	}
	a := assertionOf(t, sp, form, []string{reqID})
	if a.Subject.NameID.Value != mail || a.Subject.NameID.Format != string(saml.EmailAddressNameIDFormat) {
		t.Errorf("NameID = %+v", a.Subject.NameID)
	}
	if v := attrValues(a, "urn:oid:0.9.2342.19200300.100.1.1"); len(v) != 1 || v[0] != login {
		t.Errorf("uid = %v", v)
	}
	if v := attrValues(a, "urn:oid:1.3.6.1.4.1.5923.1.5.1.1"); !contains(v, "Test SAML Équipe") || contains(v, "Test SAML Autre") {
		t.Errorf("groups = %v", v)
	}
	sessionIndex := a.AuthnStatements[0].SessionIndex
	// The response is fetched once.
	if res, _ := br.hc.Get(ssoIssuer + to.(string)); res.StatusCode != 410 {
		t.Errorf("second fetch = %d", res.StatusCode)
	}
	if b := admin.must(200, "GET", "/sign-ins?user="+uid, nil); !strings.Contains(jsonString(b), "App SAML") {
		t.Errorf("sign-in log = %v", b)
	}

	// Signed in: a second request is answered at once.
	authn, _ = sp.MakeRedirectAuthenticationRequest("rs-2")
	reqID = requestIDOf(t, authn)
	cont = redirectOf(t, br, authn.String())
	_, form = postedResponse(t, br, cont.RequestURI())
	if a := assertionOf(t, sp, form, []string{reqID}); a.AuthnStatements[0].SessionIndex != sessionIndex {
		t.Errorf("session index %s, then %s", sessionIndex, a.AuthnStatements[0].SessionIndex)
	}

	// Mon espace lists the application: IdP-initiated sign-in.
	apps := br.must(200, "GET", "/account/apps", nil)["apps"].([]any)
	if len(apps) != 1 || apps[0].(map[string]any)["url"] != sso.SAMLLaunchPath+cid {
		t.Fatalf("apps = %v", apps)
	}
	cont = redirectOf(t, br, ssoIssuer+sso.SAMLLaunchPath+cid)
	_, form = postedResponse(t, br, cont.RequestURI())
	if form.Get("RelayState") != "" {
		t.Errorf("relay state = %q", form.Get("RelayState"))
	}
	assertionOf(t, sp, form, nil)

	// A group restriction refuses the account.
	admin.must(200, "PATCH", "/sso/clients/"+cid, map[string]any{"allowed_groups": []string{gids[1]}})
	authn, _ = sp.MakeRedirectAuthenticationRequest("rs-3")
	cont = redirectOf(t, br, authn.String())
	if to := redirectOf(t, br, cont.String()); to.Path != "/connexion" {
		t.Fatalf("refused: %s", to)
	}
	rid = strings.TrimPrefix(cont.Path, sso.SAMLContinuePath)
	br.expectErr(403, "app_not_allowed", "POST", "/sign-in/saml", map[string]string{"request": rid})
	admin.must(200, "PATCH", "/sso/clients/"+cid, map[string]any{"allowed_groups": []string{}})

	// SP-initiated logout: the session ends, the application gets its
	// answer.
	logout, err := sp.MakeRedirectLogoutRequest(mail, "lo-1")
	if err != nil {
		t.Fatal(err)
	}
	logoutID := requestIDOf(t, logout)
	back := redirectOf(t, br, logout.String())
	if back.Host != "app.example.test" || back.Query().Get("SAMLResponse") == "" || back.Query().Get("RelayState") != "lo-1" {
		t.Fatalf("logout response: %s", back)
	}
	lr, err := http.NewRequest("GET", back.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := lr.ParseForm(); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.ParseLogoutResponse(lr, []string{logoutID}); err != nil {
		t.Errorf("logout response: %v", err)
	}
	br.expectErr(401, "unauthorized", "GET", "/sign-in/session", nil)

	// IdP-initiated logout from Mon espace: the browser goes through the
	// application, then back to the sign-in page.
	br.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": pw})
	cont = redirectOf(t, br, ssoIssuer+sso.SAMLLaunchPath+cid)
	postedResponse(t, br, cont.RequestURI())
	out := br.must(200, "POST", "/sign-in/sign-out", nil)["redirect_to"].(string)
	if !strings.HasPrefix(out, sso.SAMLLogoutPath+"?t=") {
		t.Fatalf("sign-out = %v", out)
	}
	toApp := redirectOf(t, br, ssoIssuer+out)
	if toApp.Host != "app.example.test" || toApp.Query().Get("SAMLRequest") == "" {
		t.Fatalf("logout request: %s", toApp)
	}
	r, _ := http.NewRequest("GET", toApp.String(), nil)
	sloReq, err := sp.ValidateLogoutRequest(r)
	if err != nil {
		t.Fatalf("logout request: %v", err)
	}
	if sloReq.NameID == nil || sloReq.NameID.Value != mail {
		t.Errorf("logout NameID = %+v", sloReq.NameID)
	}
	answer, err := sp.MakeRedirectLogoutResponse(sloReq.ID, toApp.Query().Get("RelayState"))
	if err != nil {
		t.Fatal(err)
	}
	if done := redirectOf(t, br, answer.String()); done.Path != "/connexion" {
		t.Fatalf("after the logout: %s", done)
	}
	// The token works once.
	if again := redirectOf(t, br, ssoIssuer+out); again.Path != "/connexion" || again.Host != "sso.example.test" {
		t.Errorf("token reused: %s", again)
	}
	br.expectErr(401, "unauthorized", "GET", "/sign-in/session", nil)
	// A session without SAML application ends at once.
	br.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": pw})
	br.must(204, "POST", "/sign-in/sign-out", nil)

	// Deleting the application forgets its SAML settings.
	admin.must(204, "DELETE", "/sso/clients/"+cid, nil)
	if res, _ := br.hc.Get(authn.String()); res.StatusCode != 400 {
		t.Errorf("deleted application: %d", res.StatusCode)
	}
}

func requestIDOf(t *testing.T, u *url.URL) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`ID="([^"]+)"`).FindSubmatch(inflate(t, raw))
	if m == nil {
		t.Fatal("no request ID")
	}
	return string(m[1])
}

func inflate(t *testing.T, b []byte) []byte {
	t.Helper()
	out, err := io.ReadAll(flate.NewReader(bytes.NewReader(b)))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func contains(vs []string, v string) bool {
	for _, x := range vs {
		if x == v {
			return true
		}
	}
	return false
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
