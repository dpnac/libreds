package webhooks

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/selftls"
	"github.com/dpnac/libreds/internal/testdb"
)

func TestSign(t *testing.T) {
	// Computed independently (Python hmac).
	want := "a1ec13210c5ebc0d008f34db0492da6e4c8f3be9b9a26e84cfa26cb655c1c341"
	if got := Sign("lds_whs_test", 1700000000, []byte(`{"type":"ping"}`)); got != want {
		t.Fatalf("Sign = %s", got)
	}
}

func TestCheckURL(t *testing.T) {
	for raw, want := range map[string]string{
		"https://hooks.example.test/libreds":        "",
		"https://hooks.example.test:8443/x?token=a": "",
		"http://127.0.0.1:5678/webhook":             "",
		"http://localhost/webhook":                  "",
		"http://[::1]:80/":                          "",
		"http://hooks.example.test/webhook":         "https_required",
		"http://192.0.2.10/webhook":                 "https_required",
		"https://user:pass@hooks.example.test/":     "credentials",
		"ftp://hooks.example.test/":                 "invalid",
		"https:///nohost":                           "invalid",
		"https://hooks.example.test/#frag":          "invalid",
		"":                                          "required",
	} {
		if got := checkURL(raw); got != want {
			t.Errorf("checkURL(%q) = %q, want %q", raw, got, want)
		}
	}
	if got := checkURL("https://hooks.example.test/" + strings.Repeat("a", maxURL)); got != "too_long" {
		t.Errorf("checkURL(long) = %q", got)
	}
	if got := RedactURL("https://u:p@hooks.example.test/a?token=secret#x"); got != "https://hooks.example.test/a?…" {
		t.Errorf("RedactURL = %q", got)
	}
}

func TestCleanEvents(t *testing.T) {
	fe := FieldErrors{}
	got := cleanEvents([]string{" user.* ", "group.create", "user.*", "auto_group.sync"}, fe)
	if len(fe) != 0 || !slices.Equal(got, []string{"auto_group.sync", "group.create", "user.*"}) {
		t.Fatalf("events = %v, %v", got, fe)
	}
	if got := cleanEvents([]string{"user.create", "*"}, fe); !slices.Equal(got, []string{"*"}) {
		t.Fatalf("star = %v", got)
	}
	fe = FieldErrors{}
	cleanEvents([]string{"user.create", "User.Create", "user.*.x", "user."}, fe)
	if fe["events.1"] != "invalid" || fe["events.2"] != "invalid" || fe["events.3"] != "invalid" || fe["events.0"] != "" {
		t.Fatalf("errors = %v", fe)
	}
	fe = FieldErrors{}
	cleanEvents(nil, fe)
	if fe["events"] != "required" {
		t.Fatalf("empty = %v", fe)
	}
}

// receiver is a test endpoint.
type receiver struct {
	mu     sync.Mutex
	status int
	reqs   []*http.Request
	bodies [][]byte
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	r.bodies = append(r.bodies, b)
	st := r.status
	r.mu.Unlock()
	if st == http.StatusFound {
		w.Header().Set("Location", "https://elsewhere.example.test/")
	}
	w.WriteHeader(st)
}

func (r *receiver) set(st int) {
	r.mu.Lock()
	r.status = st
	r.mu.Unlock()
}

// last returns the latest request to path.
func (r *receiver) last(t *testing.T, path string) (*http.Request, []byte) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.reqs) - 1; i >= 0; i-- {
		if r.reqs[i].URL.Path == path {
			return r.reqs[i], r.bodies[i]
		}
	}
	t.Fatalf("nothing received on %s", path)
	return nil, nil
}

// tlsReceiver starts an HTTPS endpoint with a certificate of a CA made in
// dir.
func tlsReceiver(t *testing.T, dir string) (*receiver, *httptest.Server, selftls.Files) {
	t.Helper()
	files, err := selftls.Ensure(dir, []string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(files.CertFile, files.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	rc := &receiver{status: http.StatusNoContent}
	srv := httptest.NewUnstartedServer(rc)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return rc, srv, files
}

func newService(t *testing.T) *Service {
	t.Helper()
	box, err := secretbox.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s := New(testdb.New(t), box)
	s.Version = "test"
	s.Timeout = 3 * time.Second
	return s
}

func record(t *testing.T, s *Service, e audit.Entry) {
	t.Helper()
	ctx := audit.WithActor(context.Background(), audit.Actor{Name: "admin", IP: "192.0.2.4"})
	if err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error { return audit.Record(ctx, tx, e) }); err != nil {
		t.Fatal(err)
	}
}

func deliveries(t *testing.T, s *Service, id string) []Delivery {
	t.Helper()
	ds, err := s.Deliveries(context.Background(), id, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

func ptr[T any](v T) *T { return &v }

func checkSignature(t *testing.T, req *http.Request, body []byte, secrets ...string) {
	t.Helper()
	ts, err := strconv.ParseInt(req.Header.Get(HeaderTimestamp), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, sec := range secrets {
		want = append(want, "v1="+Sign(sec, ts, body))
	}
	if got := req.Header.Get(HeaderSignature); got != strings.Join(want, ",") {
		t.Fatalf("signature %q, want %q", got, want)
	}
}

func TestService(t *testing.T) {
	s := newService(t)
	ctx := audit.WithActor(context.Background(), audit.Actor{Name: "admin"})
	rc, srv, files := tlsReceiver(t, t.TempDir())

	// Validation and creation.
	if _, err := s.Create(ctx, Input{URL: ptr("http://hooks.example.test/x")}); err == nil {
		t.Fatal("http accepted")
	} else if fe := (FieldErrors{}); !errors.As(err, &fe) || fe["url"] != "https_required" || fe["events"] != "required" {
		t.Fatalf("err = %v", err)
	}
	users, err := s.Create(ctx, Input{Name: ptr(" Automatisation "), URL: ptr(srv.URL + "/hook?token=abc"), Events: &[]string{"user.*"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(users.Secret, secretPrefix) || len(users.Secret) != len(secretPrefix)+43 ||
		users.Webhook.SecretHint != users.Secret[len(users.Secret)-4:] || users.Webhook.Name != "Automatisation" || !users.Webhook.Enabled {
		t.Fatalf("created = %+v", users)
	}
	all, err := s.Create(ctx, Input{URL: ptr(srv.URL + "/all"), Events: &[]string{"*"}, IncludeFailures: ptr(true)})
	if err != nil {
		t.Fatal(err)
	}
	off, err := s.Create(ctx, Input{URL: ptr(srv.URL + "/off"), Events: &[]string{"*"}, Enabled: ptr(false)})
	if err != nil {
		t.Fatal(err)
	}

	// The trigger queues the events each webhook subscribes to.
	record(t, s, audit.Entry{Action: "user.create", TargetType: "user", TargetID: "u1", TargetName: "a.dupont",
		After: map[string]any{"login": "a.dupont"}})
	record(t, s, audit.Entry{Action: "group.create", TargetType: "group", TargetID: "g1"})
	record(t, s, audit.Entry{Action: "user.update", Outcome: audit.Failure})
	record(t, s, audit.Entry{Action: "webhook.test"})
	types := func(id string) []string {
		var out []string
		for _, d := range deliveries(t, s, id) {
			out = append(out, d.EventType)
		}
		slices.Sort(out)
		return out
	}
	if got := types(users.Webhook.ID); !slices.Equal(got, []string{"user.create"}) {
		t.Fatalf("user.* got %v", got)
	}
	// webhook.create of the two webhooks after it, then the events.
	if got := types(all.Webhook.ID); !slices.Equal(got, []string{"group.create", "user.create", "user.update", "webhook.create", "webhook.create"}) {
		t.Fatalf("* got %v", got)
	}
	if got := types(off.Webhook.ID); len(got) != 0 {
		t.Fatalf("disabled got %v", got)
	}

	// Unknown CA: refused, retried later.
	if _, err := s.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	w, _ := s.Get(ctx, users.Webhook.ID)
	if w.LastError != "tls_certificate" || w.Failures != 1 || w.Pending != 1 {
		t.Fatalf("webhook = %+v", w)
	}
	d := deliveries(t, s, users.Webhook.ID)[0]
	if d.State != "pending" || d.Attempts != 1 || d.NextAttemptAt == nil || time.Until(*d.NextAttemptAt) < 30*time.Second {
		t.Fatalf("delivery = %+v", d)
	}
	// The others of the same endpoint wait without an attempt.
	for _, d := range deliveries(t, s, all.Webhook.ID) {
		if d.Attempts > 1 || time.Until(*d.NextAttemptAt) < 30*time.Second {
			t.Fatalf("all: %+v", d)
		}
	}

	// The console's CA trusted: delivered, signed.
	s.CAFile = files.CACert
	due(t, s)
	if n, err := s.DeliverDue(ctx); err != nil || n != 6 {
		t.Fatalf("delivered %d, %v", n, err)
	}
	w, _ = s.Get(ctx, users.Webhook.ID)
	if w.LastError != "" || w.Failures != 0 || w.Pending != 0 || w.LastStatus == nil || *w.LastStatus != 204 || w.LastSuccessAt == nil {
		t.Fatalf("webhook = %+v", w)
	}
	got, body := rc.last(t, "/hook")
	if got.URL.RawQuery != "token=abc" || got.Header.Get(HeaderEvent) != "user.create" ||
		got.Header.Get("Content-Type") != "application/json" || got.Header.Get("User-Agent") != "LibreDS-Webhooks/test" {
		t.Fatalf("request = %+v", got)
	}
	checkSignature(t, got, body, users.Secret)
	var p Payload
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatal(err)
	}
	if p.Type != "user.create" || p.Outcome != "success" || p.Actor == nil || p.Actor.Name != "admin" || p.Actor.IP != "192.0.2.4" ||
		p.Target == nil || p.Target.Name != "a.dupont" || string(p.After) != `{"login":"a.dupont"}` || p.EventID == 0 {
		t.Fatalf("payload = %s", body)
	}
	if d := deliveries(t, s, users.Webhook.ID)[0]; d.State != "delivered" || d.Attempts != 2 || d.FinishedAt == nil {
		t.Fatalf("delivery = %+v", d)
	}

	// A rotated secret: both sign for a day.
	rot, err := s.RotateSecret(ctx, users.Webhook.ID)
	if err != nil || rot.Secret == users.Secret || rot.Webhook.PreviousUntil == nil {
		t.Fatalf("rotate = %+v, %v", rot, err)
	}
	record(t, s, audit.Entry{Action: "user.delete", TargetType: "user", TargetID: "u1"})
	if _, err := s.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	req, body := rc.last(t, "/hook")
	checkSignature(t, req, body, rot.Secret, users.Secret)

	// Errors of the endpoint, then given up.
	rc.set(http.StatusFound)
	record(t, s, audit.Entry{Action: "user.disable"})
	if _, err := s.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	d = deliveries(t, s, users.Webhook.ID)[0]
	if d.LastError != "redirect" || d.LastStatus == nil || *d.LastStatus != 302 {
		t.Fatalf("redirect: %+v", d)
	}
	rc.set(http.StatusInternalServerError)
	if _, err := s.pool.Exec(ctx, `UPDATE webhook_deliveries SET attempts = $2, next_attempt_at = now() WHERE id = $1`, d.ID, maxAttempts-1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	d = deliveries(t, s, users.Webhook.ID)[0]
	if d.State != "failed" || d.LastError != "http_status" || d.Attempts != maxAttempts || d.FinishedAt == nil {
		t.Fatalf("failed: %+v", d)
	}

	// Sent again on demand.
	rc.set(http.StatusOK)
	if err := s.Retry(ctx, users.Webhook.ID, d.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Retry(ctx, users.Webhook.ID, d.ID); !errors.Is(err, ErrPending) {
		t.Fatalf("retry pending: %v", err)
	}
	if err := s.Retry(ctx, all.Webhook.ID, d.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("retry other webhook: %v", err)
	}
	if _, err := s.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	if d = deliveries(t, s, users.Webhook.ID)[0]; d.State != "delivered" || d.Attempts != 1 {
		t.Fatalf("retried: %+v", d)
	}

	// Ping, with the webhook's own CA certificate.
	s.CAFile = ""
	ca, err := os.ReadFile(files.CACert)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := s.Test(ctx, off.Webhook.ID); err != nil || a.Error != "tls_certificate" {
		t.Fatalf("ping without CA: %+v, %v", a, err)
	}
	if _, err := s.Update(ctx, off.Webhook.ID, Input{CACertificate: ptr(string(ca))}); err != nil {
		t.Fatal(err)
	}
	if a, err := s.Test(ctx, off.Webhook.ID); err != nil || !a.OK() || a.Status != 200 {
		t.Fatalf("ping: %+v, %v", a, err)
	}
	req, body = rc.last(t, "/off")
	if req.Header.Get(HeaderEvent) != "ping" || !strings.Contains(string(body), `"webhook_id":"`+off.Webhook.ID+`"`) {
		t.Fatalf("ping = %s", body)
	}
	if _, err := s.Update(ctx, off.Webhook.ID, Input{CACertificate: ptr("nope")}); err == nil {
		t.Fatal("bad CA accepted")
	}

	// Limits, deletion, pruning, audit.
	for i := 3; i < MaxWebhooks; i++ {
		if _, err := s.Create(ctx, Input{URL: ptr("https://hooks.example.test/" + strconv.Itoa(i)), Events: &[]string{"user.*"}, Enabled: ptr(false)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Create(ctx, Input{URL: ptr("https://hooks.example.test/x"), Events: &[]string{"*"}}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("too many: %v", err)
	}
	if err := s.Delete(ctx, all.Webhook.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, all.Webhook.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted: %v", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE webhook_deliveries SET finished_at = now() - interval '31 days'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	if ds := deliveries(t, s, users.Webhook.ID); len(ds) != 0 {
		t.Fatalf("pruned: %v", ds)
	}
	var audits []string
	rows, _ := s.pool.Query(ctx, `SELECT action || ':' || outcome || ':' || target_name FROM audit_events WHERE action LIKE 'webhook.%' ORDER BY id`)
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		audits = append(audits, a)
	}
	rows.Close()
	redacted := strings.TrimPrefix(srv.URL, "https://")
	for _, want := range []string{
		"webhook.create:success:Automatisation", "webhook.secret:success:Automatisation",
		"webhook.redeliver:success:Automatisation", "webhook.test:failure:https://" + redacted + "/off",
		"webhook.test:success:https://" + redacted + "/off", "webhook.update:success:https://" + redacted + "/off",
		"webhook.delete:success:https://" + redacted + "/all",
	} {
		if !slices.Contains(audits, want) {
			t.Errorf("audit %q missing in %v", want, audits)
		}
	}
	var leaked int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE after::text LIKE '%token=abc%' OR after::text LIKE '%lds_whs_%'`).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("secrets in the audit: %d, %v", leaked, err)
	}
}

// due makes every pending delivery due now.
func due(t *testing.T, s *Service) {
	t.Helper()
	if _, err := s.pool.Exec(context.Background(), `UPDATE webhook_deliveries SET next_attempt_at = now() WHERE state = 'pending'`); err != nil {
		t.Fatal(err)
	}
}

func TestRunStops(t *testing.T) {
	s := newService(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.Run(ctx, 10*time.Millisecond, func(string, ...any) {})
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}
