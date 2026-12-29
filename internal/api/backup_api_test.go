package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/dpnac/libreds/internal/backup"
)

// rawPost sends bytes like the companion's chunk upload.
func (c *client) rawPost(path string, body []byte, hdr ...string) resp {
	c.env.t.Helper()
	req, err := http.NewRequest(http.MethodPost, c.env.srv.URL+apiPrefix+path, bytes.NewReader(body))
	if err != nil {
		c.env.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := c.hc.Do(req)
	if err != nil {
		c.env.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := resp{status: res.StatusCode, body: map[string]any{}, header: res.Header, raw: string(raw)}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func TestBackupsAPI(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()

	b := admin.must(200, "GET", "/backups", nil)
	st := b["settings"].(map[string]any)
	if st["configured"] != false || st["keep_daily"] != float64(14) || len(b["runs"].([]any)) != 0 || len(b["controllers"].([]any)) != 0 {
		t.Fatalf("overview = %v", b)
	}
	admin.expectErr(409, "backup_not_configured", "POST", "/backups/run", nil)

	// Settings.
	admin.expectErr(422, "validation_failed", "PUT", "/backups/settings", map[string]any{"recipients": []string{"age1nope"}})
	if c := fieldErr(t, admin.do("PUT", "/backups/settings", map[string]any{"recipients": []string{"ecdsa-sha2-nistp384 AAAAE2VjZHNh x"}}), "recipients"); c != "ssh_type" {
		t.Fatalf("ECDSA recipient: %q", c)
	}
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // age-keygen's default key type.
	if err != nil {
		t.Fatal(err)
	}
	st = admin.must(200, "PUT", "/backups/settings", map[string]any{"recipients": []string{id.Recipient().String()}, "schedule_time": "03:15"})
	if st["configured"] != true || st["schedule_time"] != "03:15" {
		t.Fatalf("settings = %v", st)
	}

	// Destinations.
	r := admin.do("POST", "/backups/destinations", map[string]any{"name": "Disque", "kind": "folder", "config": map[string]any{"path": "/etc"}})
	if r.status != 422 || !strings.Contains(r.raw, "config.path") {
		t.Fatalf("folder outside the roots = %d %s", r.status, r.raw)
	}
	folder := t.TempDir()
	d := admin.must(201, "POST", "/backups/destinations", map[string]any{"name": "Disque", "kind": "folder", "config": map[string]any{"path": folder}})
	did := d["id"].(string)
	if d["status"] != "unverified" {
		t.Fatalf("destination = %v", d)
	}
	admin.expectErr(422, "validation_failed", "POST", "/backups/destinations", map[string]any{"name": "Disque", "kind": "folder", "config": map[string]any{"path": folder}})
	if d = admin.must(200, "POST", "/backups/destinations/"+did+"/test", nil); d["status"] != "ok" {
		t.Fatalf("test = %v", d)
	}
	sftp := admin.must(201, "POST", "/backups/destinations", map[string]any{"name": "Serveur SFTP", "kind": "sftp",
		"config": map[string]any{"host": "sauvegarde.example.test", "username": "libreds", "auth": "key", "path": "/srv/libreds"}})
	cfg := sftp["config"].(map[string]any)
	if pk, _ := cfg["public_key"].(string); !strings.HasPrefix(pk, "ssh-ed25519 ") || strings.Contains(r.raw, "PRIVATE") {
		t.Fatalf("sftp = %v", sftp)
	}
	sid := sftp["id"].(string)
	if u := admin.must(200, "PUT", "/backups/destinations/"+sid, map[string]any{"enabled": false}); u["enabled"] != false {
		t.Fatalf("update = %v", u)
	}
	if r := admin.do("DELETE", "/backups/destinations/"+sid, nil); r.status != 204 {
		t.Fatalf("delete = %d", r.status)
	}
	admin.expectErr(404, "not_found", "DELETE", "/backups/destinations/"+sid, nil)

	// RBAC: read-only administrators see the backups, change nothing.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/backups", nil)
	ro.expectErr(403, "forbidden", "PUT", "/backups/settings", map[string]any{"enabled": true})
	ro.expectErr(403, "forbidden", "POST", "/backups/run", nil)
	ro.expectErr(403, "forbidden", "POST", "/backups/destinations/"+did+"/test", nil)
	ro.expectErr(403, "forbidden", "GET", "/backups/runs/1/download", nil)

	// A run.
	run := admin.must(202, "POST", "/backups/run", nil)
	runID := strconv.FormatInt(int64(run["id"].(float64)), 10)
	if run["status"] != "queued" || run["trigger"] != "manual" || run["requested_by"] != adminUser {
		t.Fatalf("run = %v", run)
	}
	admin.expectErr(409, "backup_busy", "POST", "/backups/run", nil)
	if g := admin.must(200, "GET", "/backups/runs/"+runID, nil); g["id"] != run["id"] {
		t.Fatalf("run = %v", g)
	}
	admin.expectErr(404, "not_found", "GET", "/backups/runs/999999", nil)
	admin.expectErr(404, "backup_no_local_copy", "GET", "/backups/runs/"+runID+"/download", nil)

	// The companion: enrolled, it announces the backup feature.
	cs := admin.must(200, "GET", "/controllers", nil)["controllers"].([]any)
	cid := cs[0].(map[string]any)["id"].(string)
	tok := admin.must(200, "POST", "/controllers/"+cid+"/enrollment", nil)["token"].(string)
	comp := env.client()
	secret := comp.must(200, "POST", "/dc/enroll", map[string]any{"token": tok, "hostname": "dc1.entreprise.lan"})["secret"].(string)
	bearer := []string{"Authorization", "Bearer " + secret}
	policy := func() map[string]any {
		r := comp.do("POST", "/dc/policy", map[string]any{"features": []string{"backup"}}, bearer...)
		if r.status != 200 {
			t.Fatalf("policy = %d %s", r.status, r.raw)
		}
		return r.body
	}
	if p := policy(); p["backup"] != nil {
		t.Fatalf("policy asks for a backup: %v", p)
	}
	if c := admin.must(200, "GET", "/backups", nil)["controllers"].([]any); len(c) != 1 || c[0] != "dc1" {
		t.Fatalf("controllers = %v", c)
	}
	if r := comp.rawPost("/dc/backup/"+runID+"/chunk?offset=0", []byte("x"), bearer...); r.status != 409 || r.errCode() != "backup_not_requested" {
		t.Fatalf("chunk not asked = %d %s", r.status, r.raw)
	}
	// The run asks this controller (as the backup service does).
	if _, err := env.pool.Exec(ctx, `UPDATE backup_runs SET status = 'running', dir_controller = $2, dir_hostname = 'dc1', dir_state = 'requested' WHERE id = $1`,
		run["id"], cid); err != nil {
		t.Fatal(err)
	}
	p := policy()
	req, _ := p["backup"].(map[string]any)
	if req == nil || req["run"] != run["id"] || req["chunk_size"] != float64(backup.ChunkSize) {
		t.Fatalf("policy = %v", p)
	}
	if r := comp.rawPost("/dc/backup/"+runID+"/chunk?offset=0", []byte("x"), "Authorization", "Bearer nope"); r.status != 401 {
		t.Fatalf("bad secret = %d", r.status)
	}
	data := bytes.Repeat([]byte("directory "), 100)
	if r := comp.rawPost("/dc/backup/"+runID+"/chunk?offset=0", data[:600], bearer...); r.status != 204 {
		t.Fatalf("chunk = %d %s", r.status, r.raw)
	}
	r = comp.rawPost("/dc/backup/"+runID+"/chunk?offset=100", data[100:], bearer...)
	if r.status != 409 || r.errCode() != "backup_offset" || !strings.Contains(r.raw, `"expected":600`) {
		t.Fatalf("wrong offset = %d %s", r.status, r.raw)
	}
	if r := comp.rawPost("/dc/backup/"+runID+"/chunk?offset=-1", data, bearer...); r.status != 422 {
		t.Fatalf("negative offset = %d", r.status)
	}
	if r := comp.rawPost("/dc/backup/"+runID+"/chunk?offset=600", make([]byte, backup.ChunkSize+128<<10), bearer...); r.status != 413 {
		t.Fatalf("large chunk = %d %s", r.status, r.raw)
	}
	if r := comp.rawPost("/dc/backup/"+runID+"/chunk?offset=600", data[600:], bearer...); r.status != 204 {
		t.Fatalf("chunk = %d %s", r.status, r.raw)
	}
	// Still asked while uploading (a companion restarted starts again).
	if p := policy(); p["backup"] == nil {
		t.Fatal("upload not asked while uploading")
	}
	sum := sha256.Sum256(data)
	r = comp.do("POST", "/dc/backup/"+runID+"/done", map[string]any{"size": len(data) + 1, "sha256": hex.EncodeToString(sum[:])}, bearer...)
	if r.status != 422 || r.errCode() != "backup_mismatch" {
		t.Fatalf("mismatch = %d %s", r.status, r.raw)
	}
	if g := admin.must(200, "GET", "/backups/runs/"+runID, nil); g["directory_state"] != "failed" {
		t.Fatalf("run = %v", g)
	}
	if p := policy(); p["backup"] != nil {
		t.Fatal("failed upload still asked")
	}
	// Again, received whole.
	if _, err := env.pool.Exec(ctx, `UPDATE backup_runs SET dir_state = 'requested' WHERE id = $1`, run["id"]); err != nil {
		t.Fatal(err)
	}
	if r := comp.rawPost("/dc/backup/"+runID+"/chunk?offset=0", data, bearer...); r.status != 204 {
		t.Fatalf("chunk = %d %s", r.status, r.raw)
	}
	if r := comp.do("POST", "/dc/backup/"+runID+"/done", map[string]any{"size": len(data), "sha256": hex.EncodeToString(sum[:])}, bearer...); r.status != 204 {
		t.Fatalf("done = %d %s", r.status, r.raw)
	}
	if g := admin.must(200, "GET", "/backups/runs/"+runID, nil); g["directory_state"] != "received" {
		t.Fatalf("run = %v", g)
	}
	got, err := os.ReadFile(filepath.Join(env.dataDir, "backups", "staging", runID, "directory.tar.bz2"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("received file: %v", err)
	}

	// Download of a local archive.
	archive := "libreds-backup-20260101T013000Z.tar.age"
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(env.dataDir, "backups", "archives"), 0o700))
	must(os.WriteFile(filepath.Join(env.dataDir, "backups", "archives", archive), []byte("age-encryption.org/v1\nencrypted"), 0o600))
	if _, err := env.pool.Exec(ctx, `UPDATE backup_runs SET status = 'ok', file_name = $2, local_present = true WHERE id = $1`, run["id"], archive); err != nil {
		t.Fatal(err)
	}
	res, err := admin.hc.Get(env.srv.URL + apiPrefix + "/backups/runs/" + runID + "/download")
	must(err)
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(string(body), "age-encryption.org/v1") || !strings.Contains(res.Header.Get("Content-Disposition"), archive) {
		t.Fatalf("download = %d %v", res.StatusCode, res.Header)
	}

	var n int
	_ = env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action IN ('backup.settings', 'backup.destination.create',
		'backup.destination.test', 'backup.destination.update', 'backup.destination.delete', 'backup.start', 'backup.download')`).Scan(&n)
	if n != 8 {
		t.Fatalf("audit entries = %d", n)
	}
	var leaks int
	_ = env.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action LIKE 'backup.%' AND concat(before::text, after::text, details::text) LIKE '%PRIVATE KEY%'`).Scan(&leaks)
	if leaks != 0 {
		t.Fatal("a private key in the audit")
	}
}
