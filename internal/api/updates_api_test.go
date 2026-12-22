package api

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/dpnac/libreds/internal/pkgupdate"
	"github.com/dpnac/libreds/internal/updates"
	"github.com/dpnac/libreds/internal/upgrade"
)

type staticChecker struct{ st updates.Status }

func (c staticChecker) Status() updates.Status { return c.st }
func (c staticChecker) Check(context.Context)  {}

func TestUpdatesAPI(t *testing.T) {
	env := newTestEnv(t)
	dir := t.TempDir()
	unit := filepath.Join(dir, "libreds-update.path")
	request := filepath.Join(dir, pkgupdate.RequestFile)
	env.server.upgrades = upgrade.New(env.pool, env.server.backup, env.server.dc,
		staticChecker{updates.Status{Latest: "0.18.1", Available: true}},
		upgrade.Options{Version: "0.18.0", Hostname: "console", RequestPath: request,
			StatusPath: filepath.Join(dir, "status.json"), Units: []string{unit}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	_, codes := admin.enroll()

	o := admin.must(200, "GET", "/updates", nil)
	console := o["console"].(map[string]any)
	if console["version"] != "0.18.0" || console["latest"] != "0.18.1" || console["installer"] != false || console["blocked"] != "updater_missing" {
		t.Fatalf("console = %v", console)
	}
	// The repository check is off here.
	admin.expectErr(404, "not_found", "POST", "/updates/check", nil)

	body := map[string]any{"version": "0.18.1", "current_code": "000000"}
	admin.expectErr(422, "invalid_current_code", "POST", "/updates/console", body)
	body["current_code"] = codes[0]
	admin.expectErr(409, "updater_missing", "POST", "/updates/console", body)
	if err := os.WriteFile(unit, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	body["current_code"] = codes[1]
	admin.expectErr(409, "backup_not_configured", "POST", "/updates/console", body)
	body["current_code"], body["version"] = codes[2], "0.18.0"
	admin.expectErr(409, "version_changed", "POST", "/updates/console", body)
	body["current_code"], body["version"], body["skip_backup"] = codes[3], "0.18.1", true
	run := admin.must(202, "POST", "/updates/console", body)
	if run["status"] != "pending" || run["backup_skipped"] != true || run["target"] != "console" {
		t.Fatalf("run = %v", run)
	}
	req, err := pkgupdate.TakeRequest(request)
	if err != nil || req.Version != "0.18.1" {
		t.Fatalf("request = %+v, %v", req, err)
	}
	body["current_code"] = codes[4]
	admin.expectErr(409, "update_in_progress", "POST", "/updates/console", body)

	cs := admin.must(200, "GET", "/controllers", nil)["controllers"].([]any)
	id := cs[0].(map[string]any)["id"].(string)
	body["current_code"] = codes[5]
	admin.expectErr(409, "controller_inactive", "POST", "/updates/controllers/"+id, body)
	o = admin.must(200, "GET", "/updates", nil)
	if runs := o["runs"].([]any); len(runs) != 1 || o["console"].(map[string]any)["blocked"] != "update_in_progress" {
		t.Fatalf("overview = %v", o)
	}
	var n int
	if err := env.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE action = 'update.start'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit = %d, %v", n, err)
	}
}
