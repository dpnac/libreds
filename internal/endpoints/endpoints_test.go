package endpoints

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/dpnac/libreds/internal/selftls"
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
			RRsets []pdnsRRset `json:"rrsets"`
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
	s.LookupCNAME = func(_ context.Context, name string) (string, error) { return name, nil }
	s.LocalDir = filepath.Join(t.TempDir(), "public")
	f, srv := newFakePDNS(t)
	return &env{svc: s, pool: pool, pdns: f, url: srv.URL}
}

func (e *env) configure(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if _, err := e.svc.UpdateSettings(ctx, "pki@entreprise.fr", false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateProvider(ctx, ProviderInput{
		Name: "PowerDNS interne", Kind: "powerdns",
		Config: map[string]string{"api_url": e.url}, Secrets: map[string]string{"api_key": testKey},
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

	if _, err := s.Create(ctx, "portail.entreprise.fr", "console", ""); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Create before settings = %v", err)
	}
	if _, err := s.UpdateSettings(ctx, "pas-un-email", false); !errors.Is(err, ErrInvalidEmail) {
		t.Errorf("invalid e-mail: %v", err)
	}
	st, err := s.UpdateSettings(ctx, "pki@entreprise.fr", true)
	if err != nil || st.DirectoryURL != LetsEncryptStaging {
		t.Fatalf("settings = %+v, %v", st, err)
	}
	if _, err := s.Create(ctx, "portail.entreprise.fr", "console", ""); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Create without a DNS provider = %v", err)
	}

	// Providers: validation, secrets sealed, never shown nor audited.
	var fe FieldErrors
	if _, err := s.CreateProvider(ctx, ProviderInput{Name: "x", Kind: "powerdns", Config: map[string]string{"api_url": "ftp://x"}}); !errors.As(err, &fe) ||
		fe["api_url"] != "invalid" || fe["api_key"] != "required" {
		t.Errorf("invalid provider: %v", err)
	}
	if _, err := s.CreateProvider(ctx, ProviderInput{Name: "x", Kind: "rfc2136",
		Config: map[string]string{"server": "ns1.entreprise.fr", "tsig_key_name": "acme"}, Secrets: map[string]string{"tsig_secret": "c2VjcmV0"}}); !errors.As(err, &fe) || fe["zones"] != "required" {
		t.Errorf("RFC 2136 without zones: %v", err)
	}
	e.configure(t)
	if _, err := s.CreateProvider(ctx, ProviderInput{Name: "PowerDNS interne", Kind: "cloudflare", Secrets: map[string]string{"api_token": "t"}}); !errors.As(err, &fe) || fe["name"] != "taken" {
		t.Errorf("duplicate name: %v", err)
	}
	ps, err := s.ListProviders(ctx)
	if err != nil || len(ps) != 1 || fmt.Sprint(ps[0].SecretsSet) != "[api_key]" || ps[0].Config["api_url"] != e.url {
		t.Fatalf("providers = %+v, %v", ps, err)
	}
	if n := e.count(t, `SELECT count(*) FROM dns_providers WHERE position($1::bytea in secrets) > 0`, []byte(testKey)); n != 0 {
		t.Error("the DNS API key is stored in clear")
	}
	// Updating without the key keeps it; the kind cannot change.
	p, err := s.UpdateProvider(ctx, ps[0].ID, ProviderInput{Name: "PowerDNS", Kind: "gandi",
		Config: map[string]string{"api_url": e.url, "server_id": "localhost"}, Zones: []string{"Entreprise.fr."}})
	if err != nil || p.Kind != "powerdns" || fmt.Sprint(p.SecretsSet) != "[api_key]" || fmt.Sprint(p.Zones) != "[entreprise.fr.]" {
		t.Fatalf("update = %+v, %v", p, err)
	}
	if zs, err := s.CheckProvider(ctx, p.ID); err != nil || fmt.Sprint(zs) != "[entreprise.fr.]" {
		t.Errorf("CheckProvider = %v, %v", zs, err)
	}
	// The API's address: https only (http on the loopback), and a new one
	// asks for the key again, never sent to a host it was not given for.
	if _, err := s.CreateProvider(ctx, ProviderInput{Name: "Clair", Kind: "powerdns", Config: map[string]string{"api_url": "http://dns.example.test"},
		Secrets: map[string]string{"api_key": "k"}}); !errors.As(err, &fe) || fe["api_url"] != "https_required" {
		t.Errorf("http API address: %v", err)
	}
	if _, err := s.UpdateProvider(ctx, p.ID, ProviderInput{Name: "PowerDNS", Config: map[string]string{"api_url": "https://dns.example.test"}}); !errors.As(err, &fe) ||
		fe["api_key"] != "required_again" {
		t.Errorf("new API address without the key: %v", err)
	}
	if _, err := s.UpdateProvider(ctx, p.ID, ProviderInput{Name: "PowerDNS", Config: map[string]string{"api_url": e.url + "/"}, Zones: []string{"entreprise.fr"}}); err != nil {
		t.Errorf("same API address: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action LIKE 'dns_provider.%' AND (after::text LIKE '%'||$1||'%' OR details::text LIKE '%'||$1||'%')`, testKey); n != 0 {
		t.Error("the DNS API key is in the audit log")
	}

	if _, err := s.Create(ctx, "intranet.entreprise.lan", "console", ""); !errors.Is(err, ErrInternalName) {
		t.Errorf("internal name: %v", err)
	}
	if _, err := s.Create(ctx, "portail.entreprise.fr", "ldaps", ""); !errors.Is(err, ErrInvalidService) {
		t.Errorf("service: %v", err)
	}
	ep, err := s.Create(ctx, "Portail.Entreprise.fr", "console", "")
	if err != nil || ep.Hostname != "portail.entreprise.fr" || ep.Status != StatusPending {
		t.Fatalf("Create = %+v, %v", ep, err)
	}
	if _, err := s.Create(ctx, "portail.entreprise.fr", "api", ""); !errors.Is(err, ErrExists) {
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
	if err := s.DeleteProvider(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action IN ('endpoint.create', 'endpoint.renew', 'endpoint.delete',
  'dns_provider.create', 'dns_provider.update', 'dns_provider.delete', 'endpoints.settings')`); n != 9 {
		t.Errorf("audit entries = %d", n)
	}
}

// stubProvider serves fixed zones and records its changes.
type stubProvider struct {
	zones []string
	err   error
	sets  []string
}

func (p *stubProvider) Zones(context.Context) ([]string, error) { return p.zones, p.err }

func (p *stubProvider) SetTXT(_ context.Context, zone, fqdn, value string) error {
	p.sets = append(p.sets, zone+" "+fqdn+" "+value)
	return nil
}

func (p *stubProvider) DeleteTXT(context.Context, string, string) error { return nil }

func TestRoute(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	stubs := map[string]*stubProvider{
		"tld":    {zones: []string{"fr."}},
		"maison": {zones: []string{"entreprise.fr.", "autre.org."}},
		"panne":  {err: errors.New("API injoignable")},
	}
	e.svc.Build = func(kind string, v map[string]string) (Provider, error) {
		if kind != "gandi" {
			return Build(kind, v)
		}
		return stubs[v["api_token"]], nil
	}
	for name := range stubs {
		if _, err := e.svc.CreateProvider(ctx, ProviderInput{Name: name, Kind: "gandi", Secrets: map[string]string{"api_token": name}}); err != nil {
			t.Fatal(err)
		}
	}
	// The longest zone wins, whatever the order of the providers.
	r, err := e.svc.Route(ctx, "portail.entreprise.fr")
	if err != nil || r.ProviderName != "maison" || r.Zone != "entreprise.fr." || r.Target != "_acme-challenge.portail.entreprise.fr." {
		t.Fatalf("Route = %+v, %v", r, err)
	}
	if r, err := e.svc.Route(ctx, "www.exemple.fr"); err != nil || r.ProviderName != "tld" {
		t.Errorf("Route(www.exemple.fr) = %+v, %v", r, err)
	}
	// A CNAME delegates the challenge to a zone with an API.
	e.svc.LookupCNAME = func(_ context.Context, name string) (string, error) {
		if name == "_acme-challenge.portail.sans-api.net." {
			return "portail.acme.autre.org.", nil
		}
		return name, nil
	}
	r, err = e.svc.Route(ctx, "portail.sans-api.net")
	if err != nil || r.Target != "portail.acme.autre.org." || r.Zone != "autre.org." || r.ProviderName != "maison" {
		t.Fatalf("Route through a CNAME = %+v, %v", r, err)
	}
	// No zone: the failing provider is reported too.
	_, err = e.svc.Route(ctx, "portail.exemple.net")
	if !errors.Is(err, ErrNoZone) || !strings.Contains(err.Error(), "API injoignable") {
		t.Errorf("Route(no zone) = %v", err)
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
	ep, err := e.svc.Create(ctx, "portail.entreprise.fr", "console", "")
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
	ep, err := e.svc.Create(ctx, "portail.entreprise.fr", "console", "")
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

func TestInternalAndSelfSigned(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	s := e.svc
	s.LocalDir = t.TempDir()

	// Without automatic TLS there is no internal CA; self-signed needs
	// nothing, not even the ACME account.
	if _, err := s.Create(ctx, "intranet.entreprise.lan", "console", IssuerInternal); !errors.Is(err, ErrNoInternalCA) {
		t.Fatalf("internal without CA = %v", err)
	}
	if _, err := s.Create(ctx, "intranet.entreprise.lan", "console", "letsencrypt"); !errors.Is(err, ErrInvalidIssuer) {
		t.Fatalf("unknown issuer = %v", err)
	}
	ca := filepath.Join(t.TempDir(), "tls")
	f, err := selftls.Ensure(ca, []string{"dc1.entreprise.lan"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s.InternalCA = func(h string) (string, string, time.Time, error) {
		c, err := selftls.Issue(ca, []string{h}, time.Now())
		return c.CertPEM, c.KeyPEM, c.NotAfter, err
	}
	in, err := s.Create(ctx, "Intranet.Entreprise.LAN", "console", IssuerInternal)
	if err != nil || in.Issuer != IssuerInternal || in.Hostname != "intranet.entreprise.lan" {
		t.Fatalf("Create internal = %+v, %v", in, err)
	}
	self, err := s.Create(ctx, "bac-a-sable.entreprise.lan", "custom", IssuerSelf)
	if err != nil || self.Issuer != IssuerSelf {
		t.Fatalf("Create self = %+v, %v", self, err)
	}
	for _, id := range []string{in.ID, self.ID} {
		if err := s.Issue(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	in, _ = s.Get(ctx, in.ID)
	self, _ = s.Get(ctx, self.ID)
	if in.Status != StatusValid || self.Status != StatusValid || in.Staging || in.NotAfter == nil {
		t.Fatalf("after issue: %+v / %+v", in, self)
	}
	// The internal certificate chains to the CA the computers trust.
	m, err := pubcert.Load(s.LocalDir)
	if err != nil || len(m) != 2 {
		t.Fatalf("local certificates = %v, %v", m, err)
	}
	caPEM, _ := os.ReadFile(f.CACert)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	inter := x509.NewCertPool()
	for _, der := range m["intranet.entreprise.lan"].Certificate[1:] {
		c, _ := x509.ParseCertificate(der)
		inter.AddCert(c)
	}
	if _, err := m["intranet.entreprise.lan"].Leaf.Verify(x509.VerifyOptions{DNSName: "intranet.entreprise.lan", Roots: roots, Intermediates: inter}); err != nil {
		t.Errorf("internal certificate: %v", err)
	}
	sl := m["bac-a-sable.entreprise.lan"].Leaf
	if sl.Issuer.String() != sl.Subject.String() || time.Until(sl.NotAfter) < 360*24*time.Hour {
		t.Errorf("self-signed certificate: issuer %s, not after %s", sl.Issuer, sl.NotAfter)
	}
	// A name restricted to the single sign-on: the bundle and the local
	// copy tell it, with a new generation for the other consoles.
	b, err := Bundle(ctx, e.pool, s.box)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetService(ctx, self.ID, "tout"); !errors.Is(err, ErrInvalidService) {
		t.Fatalf("invalid service = %v", err)
	}
	if _, err := s.SetService(ctx, self.ID, ServiceSSO); err != nil {
		t.Fatal(err)
	}
	b2, err := Bundle(ctx, e.pool, s.box)
	if err != nil || b2.Generation != b.Generation+1 {
		t.Fatalf("generation %d -> %d, %v", b.Generation, b2.Generation, err)
	}
	for _, c := range b2.Certs {
		if want := map[bool]string{true: ServiceSSO}[c.Hostname == "bac-a-sable.entreprise.lan"]; c.Service != want {
			t.Errorf("%s service = %q", c.Hostname, c.Service)
		}
	}
	if h, err := s.SSOHosts(ctx); err != nil || len(h) != 1 || h[0] != "bac-a-sable.entreprise.lan" {
		t.Errorf("SSOHosts = %v, %v", h, err)
	}
	if h := pubcert.SSOHosts(s.LocalDir); len(h) != 1 || !h["bac-a-sable.entreprise.lan"] {
		t.Errorf("local markers = %v", h)
	}
	// Renewal without an ACME account still covers them.
	if _, err := e.pool.Exec(ctx, `UPDATE endpoints SET not_after = now() + interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	if err := s.RenewDue(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM tasks WHERE kind = $1 AND status = 'pending'`, TaskIssue); n != 2 {
		t.Errorf("renewals queued = %d", n)
	}
	// Audit tells the issuer, never the key.
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'endpoint.issue' AND details->>'issuer' IN ('internal', 'self')`); n != 2 {
		t.Errorf("issue audit entries = %d", n)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE details::text LIKE '%PRIVATE KEY%' OR after::text LIKE '%PRIVATE KEY%'`); n != 0 {
		t.Error("a key is in the audit log")
	}
}
