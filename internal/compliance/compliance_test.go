package compliance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/testdb"
)

func TestReplacer(t *testing.T) {
	r := newReplacer([]string{"jdupont", "Jean Dupont", "jean.dupont@example.test", "li"}, "anonyme-1")
	for in, want := range map[string]string{
		"jdupont":                               "anonyme-1",
		"JDUPONT signed in":                     "anonyme-1 signed in",
		"ENTREPRISE\\jdupont":                   "ENTREPRISE\\anonyme-1",
		"jdupont2":                              "jdupont2",
		"xjdupont":                              "xjdupont",
		"CN=Jean Dupont,OU=Staff":               "CN=anonyme-1,OU=Staff",
		"mail jean.dupont@example.test (perso)": "mail anonyme-1 (perso)",
		"client":                                "client",
		"Jean Martin":                           "Jean Martin",
		"":                                      "",
	} {
		if got, _ := r.str(in); got != want {
			t.Errorf("str(%q) = %q, want %q", in, got, want)
		}
	}
	doc := `{"login": "jdupont", "n": 12345678901234567890, "list": ["a", "Jean Dupont"], "jdupont": true}`
	out, changed, err := r.json(&doc)
	if err != nil || !changed {
		t.Fatalf("json: %v %v", changed, err)
	}
	if !strings.Contains(*out, `"login":"anonyme-1"`) || !strings.Contains(*out, `12345678901234567890`) ||
		!strings.Contains(*out, `["a","anonyme-1"]`) || !strings.Contains(*out, `"jdupont":true`) {
		t.Fatalf("json = %s", *out)
	}
	if _, changed, _ := r.json(nil); changed {
		t.Fatal("nil changed")
	}
}

type env struct {
	pool *pgxpool.Pool
	s    *Service
	dir  *fakeDir
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := testdb.New(t)
	box, err := secretbox.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	e := &env{pool: pool, s: New(pool, box), dir: &fakeDir{users: map[string]directory.User{}, deleted: map[string]directory.User{}}}
	e.s.Dir = e.dir
	return e
}

func (e *env) record(t *testing.T, actor string, entry audit.Entry) {
	t.Helper()
	ctx := audit.WithActor(context.Background(), audit.Actor{Name: actor, IP: "192.0.2.10", UserAgent: "Navigateur/1.0"})
	if err := audit.Record(ctx, e.pool, entry); err != nil {
		t.Fatal(err)
	}
}

func (e *env) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := e.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func (e *env) verify(t *testing.T) Verification {
	t.Helper()
	v, err := e.s.Verify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func kinds(v Verification) []string {
	var out []string
	for _, p := range v.Problems {
		out = append(out, p.Kind)
	}
	return out
}

func TestChain(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if v := e.verify(t); !v.OK || v.Checked != 0 {
		t.Fatalf("empty chain: %+v", v)
	}
	for i := range 5 {
		e.record(t, "admin", audit.Entry{Action: "users.update", TargetType: "user", TargetID: "id-" + string(rune('a'+i)),
			TargetName: "user", After: map[string]any{"n": i}})
	}
	n, err := e.s.Seal(ctx)
	if err != nil || n != 5 {
		t.Fatalf("seal: %d %v", n, err)
	}
	if n, _ := e.s.Seal(ctx); n != 0 {
		t.Fatalf("sealed twice: %d", n)
	}
	a, err := e.s.Anchor(ctx)
	if err != nil || a.Seq != 5 || len(a.Signature) != ed25519.SignatureSize {
		t.Fatalf("anchor: %+v %v", a, err)
	}
	pemKey, fp, err := e.s.PublicKey(ctx)
	if err != nil || !strings.Contains(pemKey, "PUBLIC KEY") || !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("public key: %q %q %v", pemKey, fp, err)
	}
	// The anchor is an audit event of its own, sealed next.
	var details string
	if err := e.pool.QueryRow(ctx, `SELECT details::text FROM audit_events WHERE action = 'audit.anchor'`).Scan(&details); err != nil ||
		!strings.Contains(details, a.Hash) {
		t.Fatalf("anchor event: %s %v", details, err)
	}
	if _, err := e.s.Seal(ctx); err != nil {
		t.Fatal(err)
	}
	v := e.verify(t)
	if !v.OK || v.Checked != 6 || v.Anchors != 1 || v.FromSeq != 1 || v.ToSeq != 6 {
		t.Fatalf("verify: %+v", v)
	}

	// Changes behind LibreDS's back are found.
	e.exec(t, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update`)
	e.exec(t, `UPDATE audit_events SET target_name = 'other' WHERE target_id = 'id-b'`)
	e.exec(t, `UPDATE audit_events SET action = 'users.delete' WHERE target_id = 'id-c'`)
	e.exec(t, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update`)
	v = e.verify(t)
	if v.OK || !slices.Equal(kinds(v), []string{"altered", "broken"}) || v.Problems[0].Seq != 2 || v.Problems[1].Seq != 3 {
		t.Fatalf("tampered: %+v", v)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE audit_events SET target_name = 'x' WHERE id = 1`); err == nil {
		t.Fatal("update allowed")
	}
	if _, err := e.pool.Exec(ctx, `DELETE FROM audit_events WHERE id = 1`); err == nil {
		t.Fatal("delete allowed")
	}
}

func TestChainDeletions(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for i := range 6 {
		e.record(t, "admin", audit.Entry{Action: "dns.create", TargetName: "record", Details: map[string]any{"i": i}})
	}
	if _, err := e.s.Anchor(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Seal(ctx); err != nil {
		t.Fatal(err)
	}
	// One event in the middle, then the last one with the head moved back.
	e.exec(t, `SELECT set_config('libreds.audit_purge', 'on', false)`)
	tx := func(sql string) {
		t.Helper()
		if err := pgx.BeginFunc(ctx, e.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT set_config('libreds.audit_purge', 'on', true)`); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, sql)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	tx(`DELETE FROM audit_events WHERE id = 3`)
	v := e.verify(t)
	if v.OK || !slices.Equal(kinds(v), []string{"gap"}) || v.Problems[0].Seq != 3 {
		t.Fatalf("gap: %+v", v)
	}
	tx(`DELETE FROM audit_events WHERE id = (SELECT max(id) FROM audit_events)`)
	v = e.verify(t)
	if !slices.Contains(kinds(v), "head_mismatch") {
		t.Fatalf("truncated: %+v", v)
	}
	// A seal removed: the event is outside the chain.
	e.exec(t, `DELETE FROM audit_seals WHERE event_id = 1`)
	if v = e.verify(t); !slices.Contains(kinds(v), "unsealed") {
		t.Fatalf("unsealed: %+v", v)
	}
	// A forged anchor.
	e.exec(t, `UPDATE audit_anchors SET seq = seq - 1`)
	if v = e.verify(t); !slices.Contains(kinds(v), "anchor_signature") {
		t.Fatalf("anchor: %+v", v)
	}
}

func TestPurge(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for i := range 4 {
		e.record(t, "admin", audit.Entry{Action: "users.update", TargetName: "old", Details: map[string]any{"i": i}})
	}
	if _, err := e.s.Anchor(ctx); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		e.record(t, "admin", audit.Entry{Action: "users.update", TargetName: "new", Details: map[string]any{"i": i}})
	}
	// The first five (four events and the anchor) are older than the
	// retention.
	e.exec(t, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update`)
	e.exec(t, `UPDATE audit_events SET occurred_at = now() - interval '400 days' WHERE id <= 5`)
	e.exec(t, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update`)
	// Resealed: the dates changed (as written when sealed).
	e.exec(t, `DELETE FROM audit_seals`)
	e.exec(t, `INSERT INTO audit_pending SELECT id FROM audit_events ON CONFLICT DO NOTHING`)
	e.exec(t, `UPDATE audit_chain SET head_seq = 0, head_hash = '\x'`)
	e.exec(t, `DELETE FROM audit_anchors`)
	e.exec(t, `INSERT INTO radius_events (at, username, result) VALUES (now() - interval '100 days', 'u', 'accept'), (now(), 'u', 'accept')`)
	e.exec(t, `INSERT INTO health_alerts (key, kind, severity, domain, message, raised_at, seen_at, resolved_at)
VALUES ('a', 'a', 'info', 'x', 'm', now() - interval '60 days', now() - interval '60 days', now() - interval '40 days')`)
	res, err := e.s.Purge(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Audit != 5 || res.Anchor == nil || res.Anchor.Seq != 5 || res.Anchor.Purged != 5 || res.RADIUS != 1 || res.HealthAlerts != 1 {
		t.Fatalf("purge: %+v", res)
	}
	if _, err := e.s.Seal(ctx); err != nil {
		t.Fatal(err)
	}
	v := e.verify(t)
	if !v.OK || v.FromSeq != 6 || v.Checked != 4 {
		t.Fatalf("verify after purge: %+v", v)
	}
	r, err := e.s.Retention(ctx)
	if err != nil || r.LastPurgeAt == nil || !strings.Contains(string(r.LastPurge), `"audit": 5`) && !strings.Contains(string(r.LastPurge), `"audit":5`) {
		t.Fatalf("retention: %+v %s %v", r, r.LastPurge, err)
	}
	// Nothing more to purge.
	if res, err := e.s.Purge(ctx); err != nil || res.Audit != 0 || res.Anchor != nil {
		t.Fatalf("second purge: %+v %v", res, err)
	}
	var n int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'retention.purge'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("retention.purge events: %d %v", n, err)
	}
	if _, err := e.s.UpdateRetention(audit.WithActor(ctx, audit.Actor{Name: "admin"}), RetentionInput{AuditDays: ptr(30)}); err == nil {
		t.Fatal("30 days accepted")
	}
	r, err = e.s.UpdateRetention(audit.WithActor(ctx, audit.Actor{Name: "admin"}), RetentionInput{AuditDays: ptr(730), NetworkDays: ptr(30)})
	if err != nil || r.AuditDays != 730 || r.NetworkDays != 30 || r.DeliveryDays != 30 || r.UpdatedBy != "admin" {
		t.Fatalf("update retention: %+v %v", r, err)
	}
}

func ptr[T any](v T) *T { return &v }

type fakeDir struct {
	users, deleted map[string]directory.User
}

func (f *fakeDir) User(_ context.Context, id string) (directory.User, error) {
	if u, ok := f.users[id]; ok {
		return u, nil
	}
	return directory.User{}, directory.ErrNotFound
}

func (f *fakeDir) DeletedUser(_ context.Context, id string) (directory.User, error) {
	if u, ok := f.deleted[id]; ok {
		return u, nil
	}
	return directory.User{}, directory.ErrNotFound
}

func (f *fakeDir) FindUser(_ context.Context, name string) (directory.User, error) {
	for _, u := range f.users {
		if strings.EqualFold(u.Login, name) || strings.EqualFold(u.Mail, name) || strings.EqualFold(u.UPN, name) {
			return u, nil
		}
	}
	return directory.User{}, directory.ErrNotFound
}

func (f *fakeDir) UserAttributes(_ context.Context, id string) ([]directory.Attribute, error) {
	return []directory.Attribute{{Name: "sAMAccountName", Values: []string{f.users[id].Login}}}, nil
}

func (f *fakeDir) UserGroups(context.Context, directory.User) ([]directory.Group, error) {
	return []directory.Group{{Name: "Équipe Test"}}, nil
}

const (
	gone    = "6f1c3b0e-0000-4000-8000-000000000001"
	present = "6f1c3b0e-0000-4000-8000-000000000002"
)

func TestRequests(t *testing.T) {
	e := newEnv(t)
	ctx := audit.WithActor(context.Background(), audit.Actor{Name: "admin"})
	e.dir.users[present] = directory.User{GUID: present, Login: "cmartin", Mail: "claire.martin@example.test", DisplayName: "Claire Martin"}
	e.dir.deleted[gone] = directory.User{GUID: gone, Login: "jdupont", UPN: "jdupont@example.test", Mail: "jean.dupont@example.test",
		DisplayName: "Jean Dupont", GivenName: "Jean", FamilyName: "Dupont", Aliases: []string{"j.dupont@example.test"}}

	// Validation.
	_, err := e.s.CreateRequest(ctx, RequestInput{Kind: ptr("erase"), SubjectID: ptr(present)})
	var fe FieldErrors
	if !errors.As(err, &fe) || fe["subject_id"] != "still_present" {
		t.Fatalf("erase present: %v", err)
	}
	if _, err := e.s.CreateRequest(ctx, RequestInput{Kind: ptr("other")}); !errors.As(err, &fe) || fe["kind"] != "invalid" {
		t.Fatalf("kind: %v", err)
	}
	if _, err := e.s.CreateRequest(ctx, RequestInput{Kind: ptr("export")}); !errors.As(err, &fe) || fe["identifiers"] != "required" {
		t.Fatalf("no subject: %v", err)
	}

	// Export of a present account.
	received := time.Now().AddDate(0, 0, -3).UTC().Truncate(time.Second)
	ex, err := e.s.CreateRequest(ctx, RequestInput{Kind: ptr("export"), SubjectID: ptr(present), ReceivedAt: &received})
	if err != nil {
		t.Fatal(err)
	}
	if ex.Subject != "Claire Martin" || !slices.Contains(ex.Identifiers, "cmartin") || !ex.DueAt.Equal(received.AddDate(0, 1, 0)) {
		t.Fatalf("export request: %+v", ex)
	}
	if _, err := e.s.Complete(ctx, ex.ID); !errors.Is(err, ErrNotExported) {
		t.Fatalf("complete before export: %v", err)
	}
	e.record(t, "cmartin", audit.Entry{Action: "sso.sign_in", TargetType: "user", TargetID: present, TargetName: "cmartin"})
	e.exec(t, `INSERT INTO radius_events (at, username, result) VALUES (now(), 'CMARTIN', 'accept')`)
	data, err := e.s.ExportData(ctx, ex.ID)
	if err != nil {
		t.Fatal(err)
	}
	if data.Account == nil || data.Account.Groups[0] != "Équipe Test" || len(data.RADIUS) != 1 || len(data.Audit) < 2 {
		t.Fatalf("export: %+v", data)
	}
	if ex, err = e.s.Complete(ctx, ex.ID); err != nil || ex.Status != StatusDone || ex.ClosedBy != "admin" {
		t.Fatalf("complete: %+v %v", ex, err)
	}
	if _, err := e.s.Extend(ctx, ex.ID, "complexe"); !errors.Is(err, ErrClosed) {
		t.Fatalf("extend closed: %v", err)
	}

	// Erasure of a deleted account.
	er, err := e.s.CreateRequest(ctx, RequestInput{Kind: ptr("erase"), SubjectID: ptr(gone), Notes: ptr("Demande de Jean Dupont par courrier")})
	if err != nil {
		t.Fatal(err)
	}
	if er.Subject != "Jean Dupont" || !slices.Contains(er.Identifiers, "j.dupont@example.test") {
		t.Fatalf("erase request: %+v", er)
	}
	if er, err = e.s.Extend(ctx, er.ID, "Volume des journaux"); err != nil || !er.Extended || !er.DueAt.Equal(er.ReceivedAt.AddDate(0, 3, 0)) {
		t.Fatalf("extend: %+v %v", er, err)
	}
	if _, err := e.s.Extend(ctx, er.ID, "encore"); !errors.Is(err, ErrExtended) {
		t.Fatalf("extend twice: %v", err)
	}
	// What LibreDS keeps about them, and someone else.
	e.record(t, "jdupont", audit.Entry{Action: "sso.sign_in", TargetType: "user", TargetID: gone, TargetName: "jdupont"})
	e.record(t, "admin", audit.Entry{Action: "users.delete", TargetType: "user", TargetID: gone, TargetName: "jdupont",
		Before: directory.User{GUID: gone, Login: "jdupont", DisplayName: "Jean Dupont", Mail: "jean.dupont@example.test",
			DN: "CN=Jean Dupont,OU=Staff,DC=example,DC=test"}})
	e.record(t, "admin", audit.Entry{Action: "groups.members", TargetType: "group", TargetID: "g1", TargetName: "Équipe",
		Details: map[string]any{"added": []string{"cmartin", "jdupont"}}})
	e.record(t, "jdupont", audit.Entry{Action: "dns.create", TargetName: "www"})
	e.exec(t, `INSERT INTO user_ssh_keys (user_id, user_login, public_key, key_type, fingerprint) VALUES ($1, 'jdupont', 'k', 'ssh-ed25519', 'f')`, gone)
	e.exec(t, `INSERT INTO radius_events (at, username, result) VALUES (now(), 'jdupont@example.test', 'accept'), (now(), 'cmartin', 'accept')`)
	e.exec(t, `INSERT INTO recycle_bin (object_guid, kind, name, dn, snapshot, deleted_by) VALUES ($1, 'user', 'Jean Dupont', 'CN=Jean Dupont', '{}', 'admin')`, gone)
	e.exec(t, `INSERT INTO webhooks (name, url, events, secret, created_at) VALUES ('w', 'https://hooks.example.test/', '{x}', '\x00', now())`)
	if _, err := e.s.Anchor(ctx); err != nil {
		t.Fatal(err)
	}

	// Refused while a console account or a live account bears the names.
	e.exec(t, `INSERT INTO accounts (username, email, password_hash) VALUES ('jdupont', '', 'x')`)
	if _, err := e.s.Erase(ctx, er.ID); !errors.Is(err, ErrConsoleAccount) {
		t.Fatalf("console account: %v", err)
	}
	e.exec(t, `DELETE FROM accounts WHERE username = 'jdupont'`)
	e.dir.users["other"] = directory.User{GUID: "other", Login: "jdupont"}
	var inUse *InUseError
	if _, err := e.s.Erase(ctx, er.ID); !errors.As(err, &inUse) || inUse.Identifier != "jdupont" {
		t.Fatalf("in use: %v", err)
	}
	delete(e.dir.users, "other")

	er, err = e.s.Erase(ctx, er.ID)
	if err != nil {
		t.Fatal(err)
	}
	if er.Status != StatusDone || !strings.HasPrefix(er.Subject, "anonyme-") || er.Subject != er.Pseudonym ||
		len(er.Identifiers) != 0 || er.Notes != "Demande de "+er.Pseudonym+" par courrier" {
		t.Fatalf("erased request: %+v", er)
	}
	p := er.Pseudonym
	var res EraseResult
	if err := jsonUnmarshal(er.Result, &res); err != nil || res.Deleted["ssh_keys"] != 1 || !res.RecycleBin || res.Replaced["radius"] != 1 {
		t.Fatalf("result: %s %v", er.Result, err)
	}
	// Nothing names them any more.
	var leftover int
	if err := e.pool.QueryRow(context.Background(), `
SELECT count(*) FROM audit_events WHERE actor_name ILIKE '%dupont%' OR target_name ILIKE '%dupont%'
   OR before::text ILIKE '%dupont%' OR after::text ILIKE '%dupont%' OR details::text ILIKE '%dupont%'`).Scan(&leftover); err != nil || leftover != 0 {
		t.Fatalf("leftover in the audit: %d %v", leftover, err)
	}
	var ip, details, name string
	if err := e.pool.QueryRow(context.Background(), `
SELECT actor_ip, (SELECT details::text FROM audit_events WHERE action = 'groups.members'),
    (SELECT name FROM recycle_bin WHERE object_guid = $1) FROM audit_events WHERE action = 'sso.sign_in' AND target_id = $1`, gone).
		Scan(&ip, &details, &name); err != nil {
		t.Fatal(err)
	}
	if ip != "" || !strings.Contains(details, "cmartin") || !strings.Contains(details, p) || name != p {
		t.Fatalf("pseudonymized: ip=%q details=%s bin=%q", ip, details, name)
	}
	var users []string
	rows, _ := e.pool.Query(context.Background(), `SELECT username FROM radius_events ORDER BY id`)
	users, _ = pgx.CollectRows(rows, pgx.RowTo[string])
	if !slices.Contains(users, p) || !slices.Contains(users, "cmartin") || slices.Contains(users, "jdupont@example.test") {
		t.Fatalf("radius: %v", users)
	}
	// The chain still verifies, with the erased links accounted for.
	if _, err := e.s.Seal(context.Background()); err != nil {
		t.Fatal(err)
	}
	v := e.verify(t)
	if !v.OK || v.Pseudonymized < 5 {
		t.Fatalf("verify after erasure: %+v", v)
	}
	// A salt dropped behind LibreDS's back is not an erasure.
	e.exec(t, `UPDATE audit_seals SET salt = NULL, erased_by = gen_random_uuid() WHERE seq = 1`)
	if v = e.verify(t); !slices.Contains(kinds(v), "unexplained_erasure") {
		t.Fatalf("unexplained: %+v", v)
	}
	// The pseudonym is stable.
	if e.s.pseudonym(gone) != p || e.s.pseudonym(strings.ToUpper(gone)) != p {
		t.Fatal("pseudonym not stable")
	}
	d, err := e.s.Due(context.Background())
	if err != nil || d.Open != 0 {
		t.Fatalf("due: %+v %v", d, err)
	}
	_ = hex.EncodeToString
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
