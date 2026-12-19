package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/replica"
	"github.com/dpnac/libreds/internal/smartcard"
	"github.com/dpnac/libreds/internal/sso"
)

// cardKey is a card's key and its PKCS#10 request.
func cardKey(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "PIV"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// certBrowser is a browser holding a client certificate (nil: none),
// sharing its cookies across the ports of the test host.
func certBrowser(jar http.CookieJar, cert *tls.Certificate) *http.Client {
	cfg := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test server certificate.
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{
		Jar:           jar,
		Transport:     &http.Transport{TLSClientConfig: cfg},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       20 * time.Second,
	}
}

func TestSmartcardSignIn(t *testing.T) {
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	env.useSSO()
	admin.must(200, "PUT", "/sso/settings", map[string]any{"enabled": true, "issuer": ssoIssuer, "require_mfa": true})
	sc := env.server.smartcard
	env.server.sso.SetCertificateVerifier(func(ctx context.Context, cert *x509.Certificate) (string, bool, error) {
		c, err := sc.VerifyLogin(ctx, cert)
		switch {
		case errors.Is(err, smartcard.ErrDisabled):
			return "", false, sso.ErrCertificateDisabled
		case errors.Is(err, smartcard.ErrLoginRefused):
			return "", false, fmt.Errorf("%w: %w", sso.ErrCertificateFailed, err)
		}
		return c.UserID, c.Kind == smartcard.KindFile, err
	})
	env.server.certPort = 8444
	anon := env.client()
	ctx := context.Background()

	// The certificate listener: a second port of the same host.
	certSrv := httptest.NewUnstartedServer(env.server.CertificateHandler())
	certSrv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	certSrv.StartTLS()
	t.Cleanup(certSrv.Close)
	main, _ := url.Parse(env.srv.URL)
	origin := "https://" + main.Host
	signIn := func(hc *http.Client, origin, next string) (*http.Response, url.Values) {
		t.Helper()
		resp, err := hc.Get(certSrv.URL + "/api/v1/sign-in/certificate?origin=" + url.QueryEscape(origin) + "&next=" + url.QueryEscape(next))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther {
			return resp, nil
		}
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil || loc.Scheme+"://"+loc.Host != origin {
			t.Fatalf("location = %q", resp.Header.Get("Location"))
		}
		return resp, loc.Query()
	}

	// Smart cards off: not offered.
	if st := anon.must(200, "GET", "/sign-in", nil); st["certificate_port"] != nil {
		t.Fatalf("status = %v", st)
	}
	jar, _ := cookiejar.New(nil)
	if _, q := signIn(certBrowser(jar, nil), origin, "/connexion"); q.Get("cert_error") != "certificate_missing" {
		t.Fatalf("query = %v", q)
	}
	admin.must(200, "PUT", "/smartcards/settings", map[string]any{"enabled": true})
	if st := anon.must(200, "GET", "/sign-in", nil); st["certificate_port"] != float64(8444) {
		t.Fatalf("status = %v", st)
	}

	// A user's card.
	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Lucie", "family_name": "Garnier"})
	user := cu["user"].(map[string]any)
	uid, login, temp := user["id"].(string), user["login"].(string), cu["password"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })
	e := admin.must(201, "POST", "/users/"+uid+"/smartcards/enrollments", nil)
	b := anon.must(200, "POST", "/smartcards/enroll/begin", map[string]any{"code": e["code"], "serial": "40112233"})
	key, csr := cardKey(t)
	is := anon.must(200, "POST", "/smartcards/enroll/issue", map[string]any{"secret": b["secret"], "csr": csr})
	blk, _ := pem.Decode([]byte(is["certificate"].(string)))
	cardCert := &tls.Certificate{Certificate: [][]byte{blk.Bytes}, PrivateKey: key}
	cardID := is["card"].(map[string]any)["id"].(string)

	// Returns elsewhere are refused.
	jar, _ = cookiejar.New(nil)
	hc := certBrowser(jar, cardCert)
	for _, r := range [][2]string{
		{"https://autre.example.test", "/connexion"},
		{"http://" + main.Host, "/connexion"},
		{origin + "/x", "/connexion"},
		{origin, "//autre.example.test/connexion"},
		{origin, "/\\autre.example.test"},
		{origin, "https://autre.example.test/connexion"},
		{origin, "/console"},
		{origin, "/compte/../console"},
	} {
		if resp, _ := signIn(hc, r[0], r[1]); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("origin %q next %q: %d", r[0], r[1], resp.StatusCode)
		}
	}

	// The password must be changed first: the card does not skip it.
	if _, q := signIn(hc, origin, "/connexion"); q.Get("cert_error") != "certificate_password" {
		t.Fatalf("query = %v", q)
	}
	u := env.client()
	u.must(200, "POST", "/sign-in", map[string]string{"username": login, "password": temp})
	u.must(200, "POST", "/sign-in/password", map[string]string{"current_password": temp, "new_password": "Nouveau-passw0rd-PIV"})

	// The card signs in at once, second factor included (require_mfa
	// on, no authenticator app), back to the page with its challenge.
	resp, q := signIn(hc, origin, "/connexion?login_challenge=abc")
	if q.Get("cert_error") != "" || q.Get("login_challenge") != "abc" || !strings.HasSuffix(strings.Split(resp.Header.Get("Location"), "?")[0], "/connexion") {
		t.Fatalf("location = %q", resp.Header.Get("Location"))
	}
	sessReq, _ := http.NewRequest("GET", env.srv.URL+"/api/v1/sign-in/session", nil)
	sr, err := hc.Do(sessReq)
	if err != nil {
		t.Fatal(err)
	}
	sr.Body.Close()
	if sr.StatusCode != 200 {
		t.Fatalf("session: %d", sr.StatusCode)
	}
	var methods []string
	if err := env.pool.QueryRow(ctx, `SELECT methods FROM user_sessions WHERE user_id = $1 AND stage = 'full' AND $2 = ANY(methods)`, uid, sso.MethodCertificate).Scan(&methods); err != nil {
		t.Fatalf("session methods: %v", err)
	}
	var n int
	if err := env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'sso.sign_in' AND target_id = $1 AND outcome = 'success'`, uid).Scan(&n); err != nil || n == 0 {
		t.Fatalf("no audit of the sign-in: %v", err)
	}

	// A suspended card, a certificate of another authority: refused.
	admin.must(200, "POST", "/smartcards/"+cardID+"/suspend", nil)
	jar, _ = cookiejar.New(nil)
	if _, q := signIn(certBrowser(jar, cardCert), origin, "/compte"); q.Get("cert_error") != "certificate_failed" {
		t.Fatalf("query = %v", q)
	}
	admin.must(200, "POST", "/smartcards/"+cardID+"/resume", nil)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: login}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	selfDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, q := signIn(certBrowser(jar, &tls.Certificate{Certificate: [][]byte{selfDER}, PrivateKey: key}), origin, "/compte"); q.Get("cert_error") != "certificate_failed" {
		t.Fatalf("query = %v", q)
	}

	// The relayed certificate is read from a replica only.
	relayed := func() url.Values {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		req, _ := http.NewRequest("GET", env.srv.URL+"/api/v1/sign-in/certificate?origin="+url.QueryEscape(origin)+"&next=/compte", nil)
		req.Header.Set(replica.ClientCertificateHeader, base64.StdEncoding.EncodeToString(blk.Bytes))
		resp, err := certBrowser(jar, nil).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		loc, _ := url.Parse(resp.Header.Get("Location"))
		return loc.Query()
	}
	if q := relayed(); q.Get("cert_error") != "certificate_missing" {
		t.Fatalf("header from a browser: %v", q)
	}
	env.server.relays.Store(&relaySet{addrs: map[netip.Addr]bool{netip.MustParseAddr("127.0.0.1"): true}, loaded: time.Now()})
	if q := relayed(); q.Get("cert_error") != "" {
		t.Fatalf("header from a replica: %v", q)
	}

	// The certificate listener serves nothing else.
	r404, err := hc.Get(certSrv.URL + "/api/v1/sign-in")
	if err != nil {
		t.Fatal(err)
	}
	r404.Body.Close()
	if r404.StatusCode != http.StatusNotFound {
		t.Fatalf("other path: %d", r404.StatusCode)
	}
}
