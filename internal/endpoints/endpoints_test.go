package endpoints

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/pubcert"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/tasks"
	"github.com/dpnac/libreds/internal/testdb"
)

// Fictitious values only (project rule: no personal data).
const (
	testKey  = "pdns-test-key"
	testZone = "entreprise.fr."
)

// fakePDNS is a PowerDNS API stand-in. When challtestsrv is set, the TXT
// records are mirrored to pebble-challtestsrv's DNS server.
type fakePDNS struct {
	t            *testing.T
	mu           sync.Mutex
	txt          map[string]string // name → content
	patches      []string          // "REPLACE name" / "DELETE name"
	challtestsrv string
}

func newFakePDNS(t *testing.T) (*fakePDNS, *httptest.Server) {
	f := &fakePDNS{t: t, txt: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/servers/localhost/zones", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != testKey {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"Unauthorized"}`)
			return
		}
		_, _ = io.WriteString(w, `[{"name":"fr."},{"name":"`+testZone+`"},{"name":"autre.org."}]`)
	})
	mux.HandleFunc("PATCH /api/v1/servers/localhost/zones/{zone}", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != testKey || r.PathValue("zone") != testZone {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"error":"Could not find domain"}`)
			return
		}
		var body struct {
			RRsets []rrset `json:"rrsets"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.RRsets) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		set := body.RRsets[0]
		f.mu.Lock()
		f.patches = append(f.patches, set.ChangeType+" "+set.Name)
		switch set.ChangeType {
		case "REPLACE":
			f.txt[set.Name] = set.Records[0].Content
			f.mirror("/set-txt", map[string]string{"host": set.Name, "value": strings.Trim(set.Records[0].Content, `"`)})
		case "DELETE":
			delete(f.txt, set.Name)
			f.mirror("/clear-txt", map[string]string{"host": set.Name})
		}
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakePDNS) mirror(path string, body map[string]string) {
	if f.challtestsrv == "" {
		return
	}
	b, _ := json.Marshal(body)
	resp, err := http.Post(f.challtestsrv+path, "application/json", bytes.NewReader(b)) //nolint:noctx // test helper.
	if err != nil {
		f.t.Errorf("challtestsrv: %v", err)
		return
	}
	_ = resp.Body.Close()
}

func TestPowerDNS(t *testing.T) {
	f, srv := newFakePDNS(t)
	ctx := context.Background()
	p := &PowerDNS{BaseURL: srv.URL + "/", APIKey: testKey}
	if z, err := p.Zone(ctx, "_acme-challenge.portail.Entreprise.fr"); err != nil || z != testZone {
		t.Fatalf("Zone = %q, %v; want the longest suffix", z, err)
	}
	if _, err := p.Zone(ctx, "portail.exemple.net"); !errors.Is(err, ErrNoZone) {
		t.Errorf("Zone(other) = %v, want ErrNoZone", err)
	}
	if err := p.SetTXT(ctx, "_acme-challenge.portail.entreprise.fr", "abc"); err != nil {
		t.Fatal(err)
	}
	if got := f.txt["_acme-challenge.portail.entreprise.fr."]; got != `"abc"` {
		t.Errorf("TXT = %q", got)
	}
	if err := p.DeleteTXT(ctx, "_acme-challenge.portail.entreprise.fr."); err != nil {
		t.Fatal(err)
	}
	if len(f.txt) != 0 || len(f.patches) != 2 {
		t.Errorf("after delete: %v %v", f.txt, f.patches)
	}
	bad := &PowerDNS{BaseURL: srv.URL + "/api/v1", APIKey: "wrong"}
	_, err := bad.Zones(ctx)
	var pe *pdnsError
	if !errors.As(err, &pe) || pe.Status != 401 || !strings.Contains(err.Error(), "Unauthorized") {
		t.Errorf("wrong key: %v", err)
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Errorf("the API key leaks in the error: %v", err)
	}
}

func TestCheckHostname(t *testing.T) {
	tests := []struct {
		in, want string
		err      error
	}{
		{"Portail.Entreprise.fr.", "portail.entreprise.fr", nil},
		{"libreds.entreprise.cloud", "libreds.entreprise.cloud", nil},
		{"portail", "", ErrInvalidHostname},
		{"-x.entreprise.fr", "", ErrInvalidHostname},
		{"a b.entreprise.fr", "", ErrInvalidHostname},
		{"*.entreprise.fr", "", ErrInvalidHostname},
		{"dc1.entreprise.lan", "", ErrInternalName},
		{"entreprise.lan", "", ErrInternalName},
		{"srv.bureau.local", "", ErrInternalName},
		{"ad.entreprise.com", "", ErrInternalName}, // the AD domain
	}
	for _, tt := range tests {
		got, err := CheckHostname(tt.in, "ad.entreprise.com")
		if !errors.Is(err, tt.err) || (err == nil && got != tt.want) {
			t.Errorf("CheckHostname(%q) = %q, %v; want %q, %v", tt.in, got, err, tt.want, tt.err)
		}
	}
}

type env struct {
	svc  *Service
	pool *pgxpool.Pool
	pdns *fakePDNS
	url  string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := testdb.New(t)
	ctx := context.Background()
	o := org.Organization{Name: "Entreprise", ADDomain: "entreprise.lan", MailDomain: "entreprise.fr", LoginFormat: "p.nom"}
	o.Normalize()
	if err := org.Create(ctx, pool, o, []org.DomainController{{Role: org.RolePrimary, Hostname: "dc1", Address: "10.0.0.10"}}); err != nil {
		t.Fatal(err)
	}
	box, err := secretbox.New(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(pool, box, tasks.New(pool, log), log)
	s.WaitTXT = func(context.Context, string, string, string) error { return nil }
	s.LocalDir = filepath.Join(t.TempDir(), "public")
	f, srv := newFakePDNS(t)
	return &env{svc: s, pool: pool, pdns: f, url: srv.URL}
}

func (e *env) configure(t *testing.T) {
	t.Helper()
	key := testKey
	if _, err := e.svc.UpdateSettings(context.Background(), SettingsUpdate{
		Email: "pki@entreprise.fr", DNSAPIURL: e.url, DNSAPIKey: &key,
	}); err != nil {
		t.Fatal(err)
	}
}

func (e *env) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSettingsAndEndpoints(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	s := e.svc

	if _, err := s.Create(ctx, "portail.entreprise.fr", "console"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Create before settings = %v", err)
	}
	key := testKey
	for _, tt := range []struct {
		u   SettingsUpdate
		err error
	}{
		{SettingsUpdate{Email: "pas-un-email", DNSAPIURL: e.url, DNSAPIKey: &key}, ErrInvalidEmail},
		{SettingsUpdate{Email: "pki@entreprise.fr", DNSAPIURL: "ftp://dns", DNSAPIKey: &key}, ErrInvalidURL},
		{SettingsUpdate{Email: "pki@entreprise.fr", DNSAPIURL: e.url, DNSServerID: "a/b", DNSAPIKey: &key}, ErrInvalidServerID},
	} {
		if _, err := s.UpdateSettings(ctx, tt.u); !errors.Is(err, tt.err) {
			t.Errorf("UpdateSettings(%+v) = %v, want %v", tt.u, err, tt.err)
		}
	}
	e.configure(t)
	st, err := s.GetSettings(ctx)
	if err != nil || !st.Configured() || st.DNSServerID != "localhost" || st.DirectoryURL != LetsEncrypt {
		t.Fatalf("settings = %+v, %v", st, err)
	}
	if n := e.count(t, `SELECT count(*) FROM acme_settings WHERE position($1::bytea in dns_api_key) > 0`, []byte(testKey)); n != 0 {
		t.Error("the DNS API key is stored in clear")
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'endpoints.settings' AND (after::text LIKE '%'||$1||'%' OR details::text LIKE '%'||$1||'%')`, testKey); n != 0 {
		t.Error("the DNS API key is in the audit log")
	}
	// Keeping the key: nil.
	st, err = s.UpdateSettings(ctx, SettingsUpdate{Email: "pki@entreprise.fr", Staging: true, DNSAPIURL: e.url})
	if err != nil || !st.DNSAPIKeySet || st.DirectoryURL != LetsEncryptStaging {
		t.Fatalf("settings without key = %+v, %v", st, err)
	}
	if z, err := s.CheckDNS(ctx, "portail.entreprise.fr"); err != nil || z != testZone {
		t.Errorf("CheckDNS = %q, %v", z, err)
	}

	if _, err := s.Create(ctx, "intranet.entreprise.lan", "console"); !errors.Is(err, ErrInternalName) {
		t.Errorf("internal name: %v", err)
	}
	if _, err := s.Create(ctx, "portail.entreprise.fr", "ldaps"); !errors.Is(err, ErrInvalidService) {
		t.Errorf("service: %v", err)
	}
	ep, err := s.Create(ctx, "Portail.Entreprise.fr", "console")
	if err != nil || ep.Hostname != "portail.entreprise.fr" || ep.Status != StatusPending {
		t.Fatalf("Create = %+v, %v", ep, err)
	}
	if _, err := s.Create(ctx, "portail.entreprise.fr", "api"); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM tasks WHERE kind = $1 AND status = 'pending'`, TaskIssue); n != 1 {
		t.Errorf("issue tasks = %d", n)
	}
	// Renewing while queued does not queue twice.
	if _, err := s.Renew(ctx, ep.ID); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM tasks WHERE kind = $1 AND status = 'pending'`, TaskIssue); n != 1 {
		t.Errorf("issue tasks after renew = %d", n)
	}
	if _, err := s.Renew(ctx, "not-a-uuid"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Renew(bad id) = %v", err)
	}
	if err := s.Delete(ctx, ep.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, ep.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second Delete = %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action IN ('endpoint.create', 'endpoint.renew', 'endpoint.delete')`); n != 3 {
		t.Errorf("audit entries = %d", n)
	}
}

func TestIssueFailure(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	acmeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer acmeSrv.Close()
	e.svc.DirectoryURL = acmeSrv.URL + "/directory"
	e.configure(t)
	ep, err := e.svc.Create(ctx, "portail.entreprise.fr", "console")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Issue(ctx, ep.ID); err == nil {
		t.Fatal("Issue succeeded against a broken authority")
	}
	got, err := e.svc.Get(ctx, ep.ID)
	if err != nil || got.Status != StatusFailed || got.LastError == "" {
		t.Fatalf("after failure: %+v, %v", got, err)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'endpoint.issue' AND outcome = 'failure'`); n != 1 {
		t.Errorf("failure audit entries = %d", n)
	}
	// A recent failure is not retried by the renewal check.
	if _, err := e.pool.Exec(ctx, `DELETE FROM tasks`); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RenewDue(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM tasks WHERE kind = $1`, TaskIssue); n != 0 {
		t.Errorf("recent failure queued again")
	}
	if _, err := e.pool.Exec(ctx, `UPDATE endpoints SET updated_at = now() - interval '7 hours'`); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RenewDue(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM tasks WHERE kind = $1`, TaskIssue); n != 1 {
		t.Errorf("old failure not queued again")
	}
}

// TestIssuePebble runs a real ACME order against Pebble, the Let's Encrypt
// test authority, with pebble-challtestsrv as its DNS server:
//
//	LIBREDS_TEST_PEBBLE=https://localhost:14000/dir
//	LIBREDS_TEST_PEBBLE_CA=test/certs/pebble.minica.pem (Pebble's sources)
//	LIBREDS_TEST_CHALLTESTSRV=http://127.0.0.1:8055
func TestIssuePebble(t *testing.T) {
	dir := os.Getenv("LIBREDS_TEST_PEBBLE")
	if dir == "" {
		t.Skip("LIBREDS_TEST_PEBBLE not set")
	}
	e := newEnv(t)
	ctx := context.Background()
	caPEM, err := os.ReadFile(os.Getenv("LIBREDS_TEST_PEBBLE_CA"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	e.svc.DirectoryURL = dir
	e.svc.HTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	e.pdns.challtestsrv = os.Getenv("LIBREDS_TEST_CHALLTESTSRV")
	e.configure(t)
	ep, err := e.svc.Create(ctx, "portail.entreprise.fr", "console")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Issue(ctx, ep.ID); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	got, err := e.svc.Get(ctx, ep.ID)
	if err != nil || got.Status != StatusValid || got.NotAfter == nil || time.Until(*got.NotAfter) < 24*time.Hour {
		t.Fatalf("after issuance: %+v, %v", got, err)
	}
	if len(e.pdns.txt) != 0 || len(e.pdns.patches) != 2 {
		t.Errorf("challenge records: %v %v", e.pdns.txt, e.pdns.patches)
	}
	b, err := Bundle(ctx, e.pool, e.svc.box)
	if err != nil || b.Generation != 1 || len(b.Certs) != 1 {
		t.Fatalf("Bundle = %+v, %v", b, err)
	}
	certs, err := pubcert.Load(e.svc.LocalDir)
	if err != nil || certs["portail.entreprise.fr"] == nil {
		t.Fatalf("local certificates = %v, %v", certs, err)
	}
	if err := certs["portail.entreprise.fr"].Leaf.VerifyHostname("portail.entreprise.fr"); err != nil {
		t.Error(err)
	}
	// Not due: the renewal check leaves it.
	if _, err := e.pool.Exec(ctx, `DELETE FROM tasks`); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RenewDue(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM tasks`); n != 0 {
		t.Errorf("valid certificate queued for renewal")
	}
	// Two thirds of its life gone (short-lived certificates included): due.
	if _, err := e.pool.Exec(ctx, `UPDATE endpoints SET issued_at = now() - interval '5 days', not_after = now() + interval '2 days'`); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RenewDue(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM tasks`); n != 1 {
		t.Errorf("certificate at the end of its life not queued: %d", n)
	}
	// The same account issues again (renewal).
	if err := e.svc.Issue(ctx, ep.ID); err != nil {
		t.Fatalf("renewal: %v", err)
	}
	if b, _ := Bundle(ctx, e.pool, e.svc.box); b.Generation != 2 {
		t.Errorf("generation after renewal = %d", b.Generation)
	}
	if err := e.svc.Delete(ctx, ep.ID); err != nil {
		t.Fatal(err)
	}
	if certs, _ := pubcert.Load(e.svc.LocalDir); len(certs) != 0 {
		t.Errorf("certificates left after delete: %v", pubcert.Names(certs))
	}
}
