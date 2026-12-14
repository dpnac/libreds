package endpoints

import (
	"context"
	"crypto/sha1" //nolint:gosec // the OVH signature under test.
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Fictitious credentials and zones only (project rule: no personal data).

func TestBuildValidation(t *testing.T) {
	tests := []struct {
		kind   string
		values map[string]string
		want   FieldErrors
	}{
		{"nope", nil, FieldErrors{"kind": "invalid"}},
		{"powerdns", map[string]string{}, FieldErrors{"api_url": "required", "api_key": "required"}},
		{"powerdns", map[string]string{"api_url": "ftp://dns", "api_key": "k"}, FieldErrors{"api_url": "invalid"}},
		{"powerdns", map[string]string{"api_url": "https://dns.entreprise.fr", "api_key": "k", "server_id": "a/b"}, FieldErrors{"server_id": "invalid"}},
		{"rfc2136", map[string]string{"server": "ns1.entreprise.fr", "tsig_key_name": "acme", "tsig_secret": "%%%"}, FieldErrors{"tsig_secret": "invalid"}},
		{"rfc2136", map[string]string{"server": "ns1", "tsig_key_name": "acme", "tsig_secret": "c2VjcmV0", "tsig_algorithm": "md5"}, FieldErrors{"tsig_algorithm": "invalid"}},
		{"ovh", map[string]string{"application_key": "ak", "application_secret": "as"}, FieldErrors{"consumer_key": "required"}},
		{"ovh", map[string]string{"endpoint": "ovh-mars", "application_key": "ak", "application_secret": "as", "consumer_key": "ck"}, FieldErrors{"endpoint": "invalid"}},
		{"cloudflare", map[string]string{}, FieldErrors{"api_token": "required"}},
		{"gandi", map[string]string{"api_token": "t"}, nil},
		{"rfc2136", map[string]string{"server": "192.0.2.53:5353", "tsig_key_name": "acme.", "tsig_secret": "c2VjcmV0"}, nil},
	}
	for _, tt := range tests {
		_, err := Build(tt.kind, tt.values)
		var fe FieldErrors
		switch {
		case tt.want == nil && err != nil:
			t.Errorf("Build(%s, %v) = %v", tt.kind, tt.values, err)
		case tt.want != nil && (!errors.As(err, &fe) || fmt.Sprint(fe) != fmt.Sprint(tt.want)):
			t.Errorf("Build(%s, %v) = %v, want %v", tt.kind, tt.values, err, tt.want)
		}
	}
	p, _ := Build("rfc2136", map[string]string{"server": "ns1.entreprise.fr", "tsig_key_name": "acme", "tsig_secret": "c2VjcmV0"})
	if r := p.(*RFC2136); r.Server != "ns1.entreprise.fr:53" || r.KeyName != "acme." || r.Algorithm != dns.HmacSHA256 {
		t.Errorf("RFC 2136 defaults = %+v", r)
	}
}

func TestRelative(t *testing.T) {
	for _, tt := range [][3]string{
		{"_acme-challenge.portail.entreprise.fr.", "entreprise.fr.", "_acme-challenge.portail"},
		{"_acme-challenge.entreprise.fr", "entreprise.fr", "_acme-challenge"},
		{"entreprise.fr.", "entreprise.fr.", ""},
	} {
		if got := relative(tt[0], tt[1]); got != tt[2] {
			t.Errorf("relative(%q, %q) = %q", tt[0], tt[1], got)
		}
	}
	if got := longestZone([]string{"fr.", "entreprise.fr.", "autre.fr."}, "_acme-challenge.portail.entreprise.fr"); got != "entreprise.fr." {
		t.Errorf("longestZone = %q", got)
	}
}

// providerCase runs SetTXT then DeleteTXT and checks the fake's TXT set.
func providerCase(t *testing.T, p Provider, txt func() map[string]string) {
	t.Helper()
	ctx := context.Background()
	zs, err := p.Zones(ctx)
	if err != nil || longestZone(zs, "_acme-challenge.portail.entreprise.fr") != "entreprise.fr." {
		t.Fatalf("Zones = %v, %v", zs, err)
	}
	if err := p.SetTXT(ctx, "entreprise.fr.", "_acme-challenge.portail.entreprise.fr.", "jeton-1"); err != nil {
		t.Fatal(err)
	}
	// Setting again replaces the value.
	if err := p.SetTXT(ctx, "entreprise.fr.", "_acme-challenge.portail.entreprise.fr.", "jeton-2"); err != nil {
		t.Fatal(err)
	}
	if got := txt(); len(got) != 1 || got["_acme-challenge.portail"] != "jeton-2" {
		t.Fatalf("TXT = %v", got)
	}
	if err := p.DeleteTXT(ctx, "entreprise.fr.", "_acme-challenge.portail.entreprise.fr."); err != nil {
		t.Fatal(err)
	}
	if got := txt(); len(got) != 0 {
		t.Fatalf("TXT after delete = %v", got)
	}
}

type txtStore struct {
	mu sync.Mutex
	m  map[string]string // relative name → value
}

func (s *txtStore) snapshot() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	for k, v := range s.m {
		out[k] = v
	}
	return out
}

func TestPowerDNSProvider(t *testing.T) {
	f, srv := newFakePDNS(t)
	p, err := Build("powerdns", map[string]string{"api_url": srv.URL + "/", "api_key": testKey})
	if err != nil {
		t.Fatal(err)
	}
	providerCase(t, p, func() map[string]string {
		out := map[string]string{}
		for k, v := range f.txt {
			out[relative(k, testZone)] = strings.Trim(v, `"`)
		}
		return out
	})
	bad := &PowerDNS{BaseURL: srv.URL, APIKey: "mauvaise-cle"}
	_, err = bad.Zones(context.Background())
	var ae *apiError
	if !errors.As(err, &ae) || ae.Status != 401 || strings.Contains(err.Error(), "mauvaise-cle") {
		t.Errorf("wrong key: %v", err)
	}
}

func TestCloudflareProvider(t *testing.T) {
	st := &txtStore{m: map[string]string{}}
	ids := map[string]string{} // record id → relative name
	n := 0
	env := func(w http.ResponseWriter, result any, pages int) {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": result,
			"result_info": map[string]int{"total_pages": pages}})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /zones", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cf-token" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}]}`)
			return
		}
		switch r.URL.Query().Get("page") {
		case "1":
			env(w, []map[string]string{{"id": "z1", "name": "autre.org"}}, 2)
		case "2":
			env(w, []map[string]string{{"id": "z2", "name": "entreprise.fr"}}, 2)
		default:
			env(w, []map[string]string{{"id": "z2", "name": r.URL.Query().Get("name")}}, 1)
		}
	})
	mux.HandleFunc("GET /zones/z2/dns_records", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()
		var out []map[string]string
		for id, name := range ids {
			if name+".entreprise.fr" == r.URL.Query().Get("name") && r.URL.Query().Get("type") == "TXT" {
				out = append(out, map[string]string{"id": id})
			}
		}
		env(w, out, 1)
	})
	mux.HandleFunc("POST /zones/z2/dns_records", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Type, Name, Content string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		st.mu.Lock()
		n++
		id := fmt.Sprintf("r%d", n)
		name := strings.TrimSuffix(b.Name, ".entreprise.fr")
		ids[id], st.m[name] = name, b.Content
		st.mu.Unlock()
		env(w, map[string]string{"id": id}, 1)
	})
	mux.HandleFunc("DELETE /zones/z2/dns_records/{id}", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		delete(st.m, ids[r.PathValue("id")])
		delete(ids, r.PathValue("id"))
		st.mu.Unlock()
		env(w, map[string]string{"id": r.PathValue("id")}, 1)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	providerCase(t, &Cloudflare{BaseURL: srv.URL, Token: "cf-token"}, st.snapshot)
	// A fresh client finds the zone id by name.
	if err := (&Cloudflare{BaseURL: srv.URL, Token: "cf-token"}).DeleteTXT(context.Background(), "entreprise.fr.", "_acme-challenge.portail.entreprise.fr."); err != nil {
		t.Error(err)
	}
	_, err := (&Cloudflare{BaseURL: srv.URL, Token: "x"}).Zones(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Invalid access token") {
		t.Errorf("wrong token: %v", err)
	}
}

func TestGandiProvider(t *testing.T) {
	st := &txtStore{m: map[string]string{}}
	mux := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer gandi-pat" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"code":401,"message":"The server could not verify that you are authorized"}`)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /domains", auth(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `[{"fqdn":"entreprise.fr"},{"fqdn":"autre.org"}]`)
	}))
	mux.HandleFunc("PUT /domains/entreprise.fr/records/{name}/TXT", auth(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Values []string `json:"rrset_values"`
			TTL    int      `json:"rrset_ttl"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b.TTL < 300 || len(b.Values) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		st.mu.Lock()
		st.m[r.PathValue("name")] = strings.Trim(b.Values[0], `"`)
		st.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"message":"DNS Record Created"}`)
	}))
	mux.HandleFunc("DELETE /domains/entreprise.fr/records/{name}/TXT", auth(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()
		if _, ok := st.m[r.PathValue("name")]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		delete(st.m, r.PathValue("name"))
		w.WriteHeader(http.StatusNoContent)
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := &Gandi{BaseURL: srv.URL, Token: "gandi-pat"}
	providerCase(t, p, st.snapshot)
	if err := p.DeleteTXT(context.Background(), "entreprise.fr.", "_acme-challenge.portail.entreprise.fr."); err != nil {
		t.Errorf("deleting a missing record: %v", err)
	}
}

func TestOVHProvider(t *testing.T) {
	st := &txtStore{m: map[string]string{}}
	ids := map[int]string{}
	n, refreshes := 0, 0
	var srv *httptest.Server
	check := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			ts := r.Header.Get("X-Ovh-Timestamp")
			sum := sha1.Sum([]byte("ovh-as+ovh-ck+" + r.Method + "+" + srv.URL + r.URL.RequestURI() + "+" + string(body) + "+" + ts)) //nolint:gosec // see import.
			if r.Header.Get("X-Ovh-Application") != "ovh-ak" || r.Header.Get("X-Ovh-Consumer") != "ovh-ck" ||
				r.Header.Get("X-Ovh-Signature") != "$1$"+hex.EncodeToString(sum[:]) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"message":"Invalid signature"}`)
				return
			}
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			h(w, r)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /1.0/auth/time", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, time.Now().Add(-90*time.Second).Unix()) // the server clock lags
	})
	mux.HandleFunc("GET /1.0/domain/zone", check(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `["entreprise.fr","autre.org"]`)
	}))
	mux.HandleFunc("GET /1.0/domain/zone/entreprise.fr/record", check(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()
		out := []int{}
		for id, name := range ids {
			if name == r.URL.Query().Get("subDomain") && r.URL.Query().Get("fieldType") == "TXT" {
				out = append(out, id)
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	mux.HandleFunc("POST /1.0/domain/zone/entreprise.fr/record", check(func(w http.ResponseWriter, r *http.Request) {
		var b struct{ FieldType, SubDomain, Target string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		st.mu.Lock()
		n++
		ids[n], st.m[b.SubDomain] = b.SubDomain, b.Target
		st.mu.Unlock()
		_, _ = fmt.Fprintf(w, `{"id":%d}`, n)
	}))
	mux.HandleFunc("DELETE /1.0/domain/zone/entreprise.fr/record/{id}", check(func(w http.ResponseWriter, r *http.Request) {
		var id int
		_, _ = fmt.Sscan(r.PathValue("id"), &id)
		st.mu.Lock()
		delete(st.m, ids[id])
		delete(ids, id)
		st.mu.Unlock()
		_, _ = io.WriteString(w, "null")
	}))
	mux.HandleFunc("POST /1.0/domain/zone/entreprise.fr/refresh", check(func(w http.ResponseWriter, _ *http.Request) {
		refreshes++
		_, _ = io.WriteString(w, "null")
	}))
	srv = httptest.NewServer(mux)
	defer srv.Close()
	p := &OVH{BaseURL: srv.URL + "/1.0", AppKey: "ovh-ak", AppSecret: "ovh-as", ConsumerKey: "ovh-ck"}
	providerCase(t, p, st.snapshot)
	if refreshes != 3 {
		t.Errorf("zone refreshes = %d, want 3", refreshes)
	}
	if p.delta > -60*time.Second {
		t.Errorf("server clock offset not applied: %v", p.delta)
	}
	_, err := (&OVH{BaseURL: srv.URL + "/1.0", AppKey: "ovh-ak", AppSecret: "faux", ConsumerKey: "ovh-ck"}).Zones(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Invalid signature") || strings.Contains(err.Error(), "faux") {
		t.Errorf("wrong secret: %v", err)
	}
}

func TestRFC2136Provider(t *testing.T) {
	const keyName, secret = "acme-libreds.", "c2VjcmV0LWRlLXRlc3QtcG91ci1saWJyZWRz"
	st := &txtStore{m: map[string]string{}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: ln, TsigSecret: map[string]string{keyName: secret},
		MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
			r := new(dns.Msg)
			r.SetReply(m)
			switch {
			case m.IsTsig() == nil || w.TsigStatus() != nil:
				r.Rcode = dns.RcodeNotAuth
			case m.Opcode != dns.OpcodeUpdate || m.Question[0].Name != "entreprise.fr.":
				r.Rcode = dns.RcodeNotZone
			default:
				st.mu.Lock()
				for _, rr := range m.Ns {
					name := relative(rr.Header().Name, "entreprise.fr.")
					if rr.Header().Class == dns.ClassANY { // RemoveRRset
						delete(st.m, name)
					} else if txt, ok := rr.(*dns.TXT); ok {
						st.m[name] = strings.Join(txt.Txt, "")
					}
				}
				st.mu.Unlock()
			}
			if m.IsTsig() != nil {
				r.SetTsig(keyName, dns.HmacSHA256, 300, time.Now().Unix())
			}
			_ = w.WriteMsg(r)
		})}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown() //nolint:errcheck // test server.
	p, err := Build("rfc2136", map[string]string{"server": ln.Addr().String(), "tsig_key_name": "acme-libreds", "tsig_secret": secret})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := p.SetTXT(ctx, "entreprise.fr.", "_acme-challenge.portail.entreprise.fr.", "jeton-1"); err != nil {
		t.Fatal(err)
	}
	if err := p.SetTXT(ctx, "entreprise.fr.", "_acme-challenge.portail.entreprise.fr.", "jeton-2"); err != nil {
		t.Fatal(err)
	}
	if got := st.snapshot(); got["_acme-challenge.portail"] != "jeton-2" || len(got) != 1 {
		t.Fatalf("TXT = %v", got)
	}
	if err := p.DeleteTXT(ctx, "entreprise.fr.", "_acme-challenge.portail.entreprise.fr."); err != nil {
		t.Fatal(err)
	}
	if got := st.snapshot(); len(got) != 0 {
		t.Fatalf("TXT after delete = %v", got)
	}
	wrong, _ := Build("rfc2136", map[string]string{"server": ln.Addr().String(), "tsig_key_name": "acme-libreds", "tsig_secret": "YXV0cmUtc2VjcmV0"})
	if err := wrong.SetTXT(ctx, "entreprise.fr.", "_acme-challenge.portail.entreprise.fr.", "x"); err == nil {
		t.Error("update with a wrong TSIG secret accepted")
	}
	if err := p.SetTXT(ctx, "autre.org.", "_acme-challenge.portail.autre.org.", "x"); err == nil || !strings.Contains(err.Error(), "NOTZONE") {
		t.Errorf("zone refused: %v", err)
	}
}
