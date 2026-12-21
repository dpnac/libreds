package gelf

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/selftls"
	"github.com/dpnac/libreds/internal/testdb"
)

func TestEncode(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 890_000_000, time.UTC)
	b, err := Encode(Message{
		Short: "auth.login failure:\nemma.moreau", Time: at, Level: LevelWarning,
		Fields: map[string]any{
			"id": 12, "username": "emma.moreau", "empty": "", "raw": json.RawMessage(`{"a":1}`),
			"null": json.RawMessage(`null`), "list": []string{"a", "b"}, "ok": true, "bad name": "x",
			"long": strings.Repeat("é", maxField),
		},
	}, "console.entreprise.lan", StreamAttempts)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{
		"version": "1.1", "host": "console.entreprise.lan", "short_message": "auth.login failure: emma.moreau",
		"timestamp": 1772600767.89, "level": float64(4), "_stream": "attempts", "_application": "libreds",
		"_event_id": float64(12), "_username": "emma.moreau", "_raw": `{"a":1}`, "_list": "a,b", "_ok": "true",
	} {
		if doc[k] != want {
			t.Errorf("%s = %#v, want %#v", k, doc[k], want)
		}
	}
	for _, k := range []string{"_id", "_empty", "_null", "_bad name"} {
		if _, ok := doc[k]; ok {
			t.Errorf("%s kept", k)
		}
	}
	long := doc["_long"].(string)
	if len(long) > maxField || !strings.HasSuffix(long, "…[truncated]") || !json.Valid([]byte(`"`+long+`"`)) {
		t.Errorf("long field: %d bytes", len(long))
	}
}

func TestChunks(t *testing.T) {
	small, err := chunks([]byte(`{"version":"1.1"}`))
	if err != nil || len(small) != 1 || small[0][0] != 0x1f {
		t.Fatalf("small: %d datagrams, err %v", len(small), err)
	}
	// Random data does not compress: several chunks.
	doc := []byte(`{"x":"` + randomText(t, 20_000) + `"}`)
	ds, err := chunks(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) < 2 {
		t.Fatalf("%d chunks", len(ds))
	}
	var joined []byte
	for i, d := range ds {
		if len(d) > chunkSize || d[0] != 0x1e || d[1] != 0x0f || int(d[10]) != i || int(d[11]) != len(ds) ||
			!bytes.Equal(d[2:10], ds[0][2:10]) {
			t.Fatalf("chunk %d header % x", i, d[:12])
		}
		joined = append(joined, d[12:]...)
	}
	z, err := gzip.NewReader(bytes.NewReader(joined))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(z)
	if err != nil || !bytes.Equal(got, doc) {
		t.Fatalf("reassembled: %v", err)
	}
	if _, err := chunks([]byte(randomText(t, 400_000))); !errors.Is(err, errTooLarge) || Classify(err) != "too_large" {
		t.Fatalf("huge: %v", err)
	}
}

func randomText(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestApply(t *testing.T) {
	str := func(s string) *string { return &s }
	yes := true
	for name, c := range map[string]struct {
		in   Input
		want FieldErrors
	}{
		"valid":          {Input{Enabled: &yes, Host: str("graylog.entreprise.lan")}, nil},
		"ip":             {Input{Enabled: &yes, Host: str("2001:db8::5")}, nil},
		"host required":  {Input{Enabled: &yes}, FieldErrors{"host": "required"}},
		"host with port": {Input{Host: str("graylog.entreprise.lan:12201")}, FieldErrors{"host": "invalid"}},
		"url":            {Input{Host: str("tcp://graylog")}, FieldErrors{"host": "invalid"}},
		"port":           {Input{Port: new(int)}, FieldErrors{"port": "invalid"}},
		"transport":      {Input{Transport: str("http")}, FieldErrors{"transport": "invalid"}},
		"ca":             {Input{CACertificate: str("nope")}, FieldErrors{"ca_certificate": "invalid"}},
		"source":         {Input{Source: str("a b")}, FieldErrors{"source": "invalid"}},
		"stream":         {Input{Streams: &[]string{"audit", "mail"}}, FieldErrors{"streams": "invalid"}},
		"no stream":      {Input{Enabled: &yes, Host: str("192.0.2.5"), Streams: &[]string{}}, FieldErrors{"streams": "required"}},
	} {
		s := Settings{Port: 12201, Transport: TransportTCP, Streams: Streams()}
		err := apply(&s, c.in)
		var fe FieldErrors
		errors.As(err, &fe)
		if len(fe) != len(c.want) {
			t.Errorf("%s: %v, want %v", name, fe, c.want)
			continue
		}
		for k, v := range c.want {
			if fe[k] != v {
				t.Errorf("%s: %v, want %v", name, fe, c.want)
			}
		}
	}
}

func TestAllow(t *testing.T) {
	s := New(nil)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	for i := range rateLimit {
		if _, ok := s.allow("attempts|192.0.2.1"); !ok {
			t.Fatalf("event %d refused", i)
		}
	}
	for range 5 {
		if _, ok := s.allow("attempts|192.0.2.1"); ok {
			t.Fatal("over the limit")
		}
	}
	if _, ok := s.allow("attempts|192.0.2.2"); !ok {
		t.Fatal("other address refused")
	}
	now = now.Add(rateWindow)
	if n, ok := s.allow("attempts|192.0.2.1"); !ok || n != 5 {
		t.Fatalf("next window: %d %v", n, ok)
	}
	if n, ok := s.allow("attempts|192.0.2.1"); !ok || n != 0 {
		t.Fatalf("reported twice: %d %v", n, ok)
	}
}

// collector is a GELF TCP (or TLS) input.
type collector struct {
	ln   net.Listener
	mu   sync.Mutex
	docs []map[string]any
}

func newCollector(t *testing.T, cfg *tls.Config) *collector {
	t.Helper()
	var ln net.Listener
	var err error
	if cfg != nil {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", cfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	c := &collector{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				for {
					b, err := r.ReadBytes(0)
					if err != nil {
						return
					}
					var d map[string]any
					if json.Unmarshal(b[:len(b)-1], &d) == nil {
						c.mu.Lock()
						c.docs = append(c.docs, d)
						c.mu.Unlock()
					}
				}
			}()
		}
	}()
	return c
}

func (c *collector) port() int { return c.ln.Addr().(*net.TCPAddr).Port }

func (c *collector) wait(t *testing.T, n int) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.mu.Lock()
		docs := append([]map[string]any(nil), c.docs...)
		c.mu.Unlock()
		if len(docs) >= n {
			return docs
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d messages received, want %d", len(docs), n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSendTCP(t *testing.T) {
	ctx := audit.WithActor(context.Background(), audit.Actor{Name: "admin", IP: "192.0.2.4"})
	pool := testdb.New(t)
	s := New(pool)
	c := newCollector(t, nil)

	// Off: nothing queued.
	if err := audit.Record(ctx, pool, audit.Entry{Action: "user.update", TargetName: "emma.moreau"}); err != nil {
		t.Fatal(err)
	}
	s.Emit(ctx, StreamAttempts, "192.0.2.9", Message{Short: "x"})
	if st, _ := s.Get(ctx); st.Status.Pending != 0 || st.Status.State != "off" {
		t.Fatalf("queued while off: %+v", st.Status)
	}

	yes, host, port := true, "127.0.0.1", c.port()
	streams := []string{StreamAudit, StreamSignIns, StreamAttempts, StreamNetwork}
	st, err := s.Update(ctx, Input{Enabled: &yes, Host: &host, Port: &port, Streams: &streams})
	if err != nil {
		t.Fatal(err)
	}
	if st.Status.State != "waiting" || st.UpdatedBy != "admin" {
		t.Fatalf("after update: %+v", st)
	}
	// gelf.update itself is an audit event: queued.
	if err := audit.Record(ctx, pool, audit.Entry{Action: "auth.login", TargetName: "emma.moreau",
		Outcome: audit.Failure, Details: map[string]any{"reason": "invalid_credentials", "method": "password"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO radius_events (at, controller, client, username, mac, method, result, reason)
VALUES (now(), 'dc1', 'borne-1', 'emma.moreau', 'aa:bb:cc:dd:ee:ff', 'peap', 'reject', 'bad_password')`); err != nil {
		t.Fatal(err)
	}
	s.Emit(ctx, StreamAttempts, "192.0.2.9", Message{Short: "sign-in attempt", Level: LevelWarning,
		Fields: map[string]any{"username": "inconnu", "source_ip": "192.0.2.9"}})
	s.Emit(ctx, StreamHealth, "", Message{Short: "not selected"})
	n, err := s.SendDue(ctx)
	if err != nil || n != 4 {
		t.Fatalf("SendDue = %d, %v", n, err)
	}
	docs := c.wait(t, 4)
	byStream := map[string]map[string]any{}
	for _, d := range docs {
		byStream[d["_stream"].(string)+"/"+d["short_message"].(string)[:6]] = d
	}
	upd := byStream["audit/gelf.u"]
	if upd == nil || upd["_actor_name"] != "admin" || upd["_source_ip"] != "192.0.2.4" || upd["level"] != float64(LevelInfo) {
		t.Errorf("gelf.update: %v", upd)
	}
	login := byStream["sign_ins/auth.l"]
	if login == nil || login["_username"] != "emma.moreau" || login["_reason"] != "invalid_credentials" ||
		login["_method"] != "password" || login["level"] != float64(LevelWarning) {
		t.Errorf("auth.login: %v (all: %v)", login, docs)
	}
	rad := byStream["network/radius"]
	if rad == nil || rad["_protocol"] != "radius" || rad["_mac"] != "aa:bb:cc:dd:ee:ff" || rad["_result"] != "reject" {
		t.Errorf("radius: %v", rad)
	}
	att := byStream["attempts/sign-i"]
	if att == nil || att["_username"] != "inconnu" {
		t.Errorf("attempt: %v", att)
	}
	st, _ = s.Get(ctx)
	if st.Status.State != "ok" || st.Status.Pending != 0 {
		t.Fatalf("after send: %+v", st.Status)
	}

	// Server down: kept, error recorded, sent after the wait.
	c.ln.Close()
	s.closeConn()
	if err := audit.Record(ctx, pool, audit.Entry{Action: "user.update", TargetName: "x"}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.SendDue(ctx); err != nil || n != 0 {
		t.Fatalf("down: %d %v", n, err)
	}
	st, _ = s.Get(ctx)
	if st.Status.State != "failing" || st.Status.LastError != "refused" || st.Status.Pending != 1 {
		t.Fatalf("down: %+v", st.Status)
	}
	if n, _ := s.SendDue(ctx); n != 0 {
		t.Fatal("tried again before the wait")
	}
	c2 := newCollector(t, nil)
	port = c2.port()
	if _, err := s.Update(ctx, Input{Port: &port}); err != nil {
		t.Fatal(err)
	}
	s.nextTry = time.Time{}
	if n, err := s.SendDue(ctx); err != nil || n != 2 { // user.update + gelf.update
		t.Fatalf("again: %d %v", n, err)
	}
	c2.wait(t, 2)

	// Turning off empties the queue.
	if err := audit.Record(ctx, pool, audit.Entry{Action: "user.update", TargetName: "y"}); err != nil {
		t.Fatal(err)
	}
	no := false
	if st, err = s.Update(ctx, Input{Enabled: &no}); err != nil || st.Status.Pending != 0 || st.Status.State != "off" {
		t.Fatalf("off: %+v %v", st.Status, err)
	}
}

func TestTrim(t *testing.T) {
	ctx := context.Background()
	pool := testdb.New(t)
	s := New(pool)
	if _, err := pool.Exec(ctx, `UPDATE gelf_settings SET enabled = true, host = '192.0.2.1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO gelf_outbox (stream, payload) SELECT 'health', '{}' FROM generate_series(1, $1)`, MaxQueue+3); err != nil {
		t.Fatal(err)
	}
	if err := s.trim(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ := s.Get(ctx)
	if st.Status.Pending != MaxQueue || st.Status.Dropped != 3 || st.Status.DroppedAt == nil {
		t.Fatalf("%+v", st.Status)
	}
	var first int64
	_ = pool.QueryRow(ctx, `SELECT min(id) FROM gelf_outbox`).Scan(&first)
	if first < 4 {
		t.Fatalf("oldest kept: %d", first)
	}
}

func TestSendTLSAndTest(t *testing.T) {
	ctx := audit.WithActor(context.Background(), audit.Actor{Name: "admin"})
	pool := testdb.New(t)
	dir := t.TempDir()
	files, err := selftls.Ensure(dir, []string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(files.CertFile, files.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	c := newCollector(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	s := New(pool)
	s.Timeout = 3 * time.Second

	if _, err := s.Test(ctx); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("test unconfigured: %v", err)
	}
	host, port, tr := "127.0.0.1", c.port(), TransportTLS
	if _, err := s.Update(ctx, Input{Host: &host, Port: &port, Transport: &tr}); err != nil {
		t.Fatal(err)
	}
	// Unknown CA.
	r, err := s.Test(ctx)
	if err != nil || r.OK || r.Error != "tls_certificate" {
		t.Fatalf("unknown CA: %+v %v", r, err)
	}
	// Trusted by the CA given in the settings.
	ca, err := os.ReadFile(files.CACert)
	if err != nil {
		t.Fatal(err)
	}
	pemCA := string(ca)
	if _, err := s.Update(ctx, Input{CACertificate: &pemCA}); err != nil {
		t.Fatal(err)
	}
	if r, err = s.Test(ctx); err != nil || !r.OK {
		t.Fatalf("test: %+v %v", r, err)
	}
	if d := c.wait(t, 1)[0]; d["_stream"] != "test" || d["_actor_name"] != "admin" {
		t.Fatalf("test message: %v", d)
	}
	// Or by the console's internal CA.
	empty := ""
	if _, err := s.Update(ctx, Input{CACertificate: &empty}); err != nil {
		t.Fatal(err)
	}
	s.CAFile = files.CACert
	yes := true
	if _, err := s.Update(ctx, Input{Enabled: &yes}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.SendDue(ctx); err != nil || n != 1 {
		t.Fatalf("SendDue = %d %v", n, err)
	}
	c.wait(t, 2)
}

func TestUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	c, err := dial(context.Background(), target{host: "127.0.0.1", port: pc.LocalAddr().(*net.UDPAddr).Port,
		transport: TransportUDP, timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	doc, _ := Encode(Message{Short: "hello", Time: time.Now()}, "h", StreamHealth)
	if err := c.send(doc); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(buf[:n]))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(z)
	if !bytes.Equal(got, doc) {
		t.Fatalf("got %s", got)
	}
}
