package upgrade

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/backup"
	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/pkgupdate"
	"github.com/dpnac/libreds/internal/testdb"
	"github.com/dpnac/libreds/internal/updates"
)

type fakeChecker struct{ st updates.Status }

func (f *fakeChecker) Status() updates.Status { return f.st }
func (f *fakeChecker) Check(context.Context)  {}

// fakeBackups keeps its runs in backup_runs (update_runs refers to them).
type fakeBackups struct {
	pool       *pgxpool.Pool
	configured bool
}

func (f *fakeBackups) Settings(context.Context) (backup.Settings, error) {
	return backup.Settings{Configured: f.configured}, nil
}

func (f *fakeBackups) Runs(ctx context.Context, limit int) ([]backup.RunInfo, error) {
	rows, err := f.pool.Query(ctx, `SELECT id, status, finished_at FROM backup_runs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (backup.RunInfo, error) {
		var b backup.RunInfo
		return b, r.Scan(&b.ID, &b.Status, &b.FinishedAt)
	})
}

func (f *fakeBackups) RunByID(ctx context.Context, id int64) (backup.RunInfo, error) {
	b := backup.RunInfo{ID: id}
	err := f.pool.QueryRow(ctx, `SELECT status, error FROM backup_runs WHERE id = $1`, id).Scan(&b.Status, &b.Error)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, backup.ErrNotFound
	}
	return b, err
}

func (f *fakeBackups) StartFor(ctx context.Context, trigger string) (backup.RunInfo, error) {
	var b backup.RunInfo
	err := f.pool.QueryRow(ctx, `INSERT INTO backup_runs (trigger) VALUES ($1) RETURNING id, status`, trigger).Scan(&b.ID, &b.Status)
	return b, err
}

type fakeControllers struct {
	cs     map[string]dc.Controller
	queued []string
	fail   error
}

func (f *fakeControllers) List(context.Context) ([]dc.Controller, error) {
	out := []dc.Controller{}
	for _, c := range f.cs {
		out = append(out, c)
	}
	return out, nil
}

func (f *fakeControllers) Get(_ context.Context, id string) (dc.Controller, error) {
	c, ok := f.cs[id]
	if !ok {
		return c, dc.ErrNotFound
	}
	return c, nil
}

func (f *fakeControllers) QueueUpdate(_ context.Context, id string, run int64, version string) error {
	if f.fail != nil {
		return f.fail
	}
	f.queued = append(f.queued, id+" "+version)
	_ = run
	return nil
}

type env struct {
	s       *Service
	pool    *pgxpool.Pool
	checker *fakeChecker
	backups *fakeBackups
	dcs     *fakeControllers
	now     time.Time
	unit    string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := testdb.New(t)
	dir := t.TempDir()
	e := &env{pool: pool, checker: &fakeChecker{}, backups: &fakeBackups{pool: pool}, dcs: &fakeControllers{cs: map[string]dc.Controller{}},
		now: time.Now(), unit: filepath.Join(dir, "libreds-update.path")}
	e.s = New(pool, e.backups, e.dcs, e.checker, Options{Version: "0.18.0", Hostname: "dc1",
		RequestPath: filepath.Join(dir, "data", pkgupdate.RequestFile), StatusPath: filepath.Join(dir, "status.json"),
		Units: []string{e.unit}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.s.now = func() time.Time { return e.now }
	return e
}

func (e *env) step(t *testing.T) Run {
	t.Helper()
	if err := e.s.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	runs, err := e.s.Runs(context.Background(), 1)
	if err != nil || len(runs) == 0 {
		t.Fatalf("runs: %v %v", runs, err)
	}
	return runs[0]
}

func (e *env) status(t *testing.T, st pkgupdate.Status) {
	t.Helper()
	if err := pkgupdate.WriteStatus(e.s.opts.StatusPath, st); err != nil {
		t.Fatal(err)
	}
}

func admin() context.Context {
	return audit.WithActor(context.Background(), audit.Actor{Name: "admin"})
}

func TestConsoleUpdate(t *testing.T) {
	e := newEnv(t)
	ctx := admin()
	if _, err := e.s.StartConsole(ctx, "0.18.1", false); !errors.Is(err, ErrNoUpdate) {
		t.Fatalf("no update: %v", err)
	}
	e.checker.st = updates.Status{Latest: "0.18.1", Available: true}
	if _, err := e.s.StartConsole(ctx, "0.18.1", false); !errors.Is(err, ErrNoInstaller) {
		t.Fatalf("no installer: %v", err)
	}
	if err := os.WriteFile(e.unit, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.StartConsole(ctx, "0.18.0", false); !errors.Is(err, ErrVersionChanged) {
		t.Fatalf("other version: %v", err)
	}
	if _, err := e.s.StartConsole(ctx, "0.18.1", false); !errors.Is(err, ErrBackupNotConfigured) {
		t.Fatalf("no backup: %v", err)
	}
	e.backups.configured = true
	r, err := e.s.StartConsole(ctx, "0.18.1", false)
	if err != nil || r.Status != StatusBackup || r.BackupRun == nil || r.FromVersion != "0.18.0" || r.RequestedBy != "admin" {
		t.Fatalf("start = %+v, %v", r, err)
	}
	if _, err := e.s.StartConsole(ctx, "0.18.1", false); !errors.Is(err, ErrBusy) {
		t.Fatalf("second: %v", err)
	}
	if o, _ := e.s.Overview(ctx); o.Console.Blocked != "update_in_progress" {
		t.Errorf("blocked = %q", o.Console.Blocked)
	}
	// The backup runs: the update waits.
	if got := e.step(t); got.Status != StatusBackup {
		t.Fatalf("status = %s", got.Status)
	}
	if _, err := os.Stat(e.s.opts.RequestPath); err == nil {
		t.Fatal("asked before the backup")
	}
	if _, err := e.pool.Exec(ctx, `UPDATE backup_runs SET status = 'ok', finished_at = now() WHERE id = $1`, *r.BackupRun); err != nil {
		t.Fatal(err)
	}
	if got := e.step(t); got.Status != StatusPending || got.SentAt == nil {
		t.Fatalf("after backup = %+v", got)
	}
	req, err := pkgupdate.TakeRequest(e.s.opts.RequestPath)
	if err != nil || req.Version != "0.18.1" || req.ID == "" {
		t.Fatalf("request = %+v, %v", req, err)
	}
	// A status of another update is not this one's.
	e.status(t, pkgupdate.Status{ID: "999", State: pkgupdate.StateOK})
	if got := e.step(t); got.Status != StatusPending {
		t.Fatalf("other status taken: %s", got.Status)
	}
	e.status(t, pkgupdate.Status{ID: req.ID, Version: "0.18.1", State: pkgupdate.StateRunning, StartedAt: e.now})
	if got := e.step(t); got.Status != StatusRunning || got.StartedAt == nil {
		t.Fatalf("running = %+v", got)
	}
	fin := e.now.Add(time.Minute)
	e.status(t, pkgupdate.Status{ID: req.ID, Version: "0.18.1", State: pkgupdate.StateOK, StartedAt: e.now, FinishedAt: &fin,
		Packages: map[string]string{"libreds": "0.18.1"}, Output: "Setting up libreds (0.18.1)"})
	got := e.step(t)
	if got.Status != StatusOK || got.Packages["libreds"] != "0.18.1" || !strings.Contains(got.Output, "Setting up") || got.FinishedAt == nil {
		t.Fatalf("done = %+v", got)
	}
	var n int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action IN ('update.start', 'update.finish')`).Scan(&n); err != nil || n != 2 {
		t.Errorf("audit = %d, %v", n, err)
	}

	// Without backups, asked as such: sent at once. Never taken: failed.
	e.backups.configured = false
	if _, err := e.pool.Exec(ctx, `DELETE FROM backup_runs`); err != nil {
		t.Fatal(err)
	}
	r, err = e.s.StartConsole(ctx, "0.18.1", true)
	if err != nil || r.Status != StatusPending || !r.BackupSkipped || r.SentAt == nil {
		t.Fatalf("skip = %+v, %v", r, err)
	}
	e.now = e.now.Add(6 * time.Minute)
	got = e.step(t)
	if got.Status != StatusFailed || !strings.Contains(got.Error, "libreds-update") {
		t.Fatalf("pickup = %+v", got)
	}
	if _, err := os.Stat(e.s.opts.RequestPath); !errors.Is(err, os.ErrNotExist) {
		t.Error("request left")
	}
}

func TestUpdateBackups(t *testing.T) {
	e := newEnv(t)
	ctx := admin()
	e.checker.st = updates.Status{Latest: "0.18.1", Available: true}
	e.backups.configured = true
	if err := os.WriteFile(e.unit, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// A recent successful backup is enough.
	var recent int64
	if err := e.pool.QueryRow(ctx, `INSERT INTO backup_runs (trigger, status, finished_at) VALUES ('schedule', 'ok', now() - interval '10 minutes') RETURNING id`).Scan(&recent); err != nil {
		t.Fatal(err)
	}
	if o, _ := e.s.Overview(ctx); !o.Backup.Reused || !o.Backup.Configured {
		t.Errorf("backup = %+v", o.Backup)
	}
	r, err := e.s.StartConsole(ctx, "0.18.1", false)
	if err != nil || r.Status != StatusPending || r.BackupRun == nil || *r.BackupRun != recent {
		t.Fatalf("reuse = %+v, %v", r, err)
	}
	if _, err := pkgupdate.TakeRequest(e.s.opts.RequestPath); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE update_runs SET status = 'failed'`); err != nil {
		t.Fatal(err)
	}
	// An old one is not: a new backup, which fails, and the update with it.
	if _, err := e.pool.Exec(ctx, `UPDATE backup_runs SET finished_at = now() - interval '2 hours'`); err != nil {
		t.Fatal(err)
	}
	r, err = e.s.StartConsole(ctx, "0.18.1", false)
	if err != nil || r.Status != StatusBackup || *r.BackupRun == recent {
		t.Fatalf("new backup = %+v, %v", r, err)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE backup_runs SET status = 'partial', error = 'contrôleur injoignable' WHERE id = $1`, *r.BackupRun); err != nil {
		t.Fatal(err)
	}
	got := e.step(t)
	if got.Status != StatusFailed || !strings.Contains(got.Error, "partielle") || !strings.Contains(got.Error, "injoignable") {
		t.Fatalf("backup failed = %+v", got)
	}
	if _, err := os.Stat(e.s.opts.RequestPath); err == nil {
		t.Error("asked after a failed backup")
	}
	var trigger string
	if err := e.pool.QueryRow(ctx, `SELECT trigger FROM backup_runs WHERE id = $1`, *r.BackupRun).Scan(&trigger); err != nil || trigger != "update" {
		t.Errorf("trigger = %q, %v", trigger, err)
	}
}

func TestControllerUpdate(t *testing.T) {
	e := newEnv(t)
	ctx := admin()
	var id, localID string
	if err := e.pool.QueryRow(ctx, `INSERT INTO domain_controllers (role, hostname, address) VALUES ('replica', 'dc2', '192.0.2.12') RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := e.pool.QueryRow(ctx, `INSERT INTO domain_controllers (role, hostname, address) VALUES ('primary', 'dc1', '192.0.2.11') RETURNING id`).Scan(&localID); err != nil {
		t.Fatal(err)
	}
	c := dc.Controller{ID: id, Hostname: "dc2", Role: "replica", Status: dc.StatusActive,
		Facts: dcproto.Facts{Companion: "0.18.0", Console: "0.17.0"}}
	e.dcs.cs[id] = c
	e.dcs.cs[localID] = dc.Controller{ID: localID, Hostname: "dc1", Role: "primary", Status: dc.StatusActive,
		Facts: dcproto.Facts{Companion: "0.17.0", Console: "0.17.0"}}
	if _, err := e.s.StartController(ctx, localID, true); !errors.Is(err, ErrLocalController) {
		t.Fatalf("local: %v", err)
	}
	// The console itself has a newer version waiting: it goes first.
	e.checker.st = updates.Status{Latest: "0.18.1", Available: true}
	if _, err := e.s.StartController(ctx, id, true); !errors.Is(err, ErrConsoleOutdated) {
		t.Fatalf("console outdated: %v", err)
	}
	e.checker.st = updates.Status{Latest: "0.18.0"}
	c.Facts = dcproto.Facts{Companion: "0.17.0"}
	e.dcs.cs[id] = c
	if _, err := e.s.StartController(ctx, id, true); !errors.Is(err, dc.ErrCompanionOutdated) {
		t.Fatalf("old companion: %v", err)
	}
	c.Facts = dcproto.Facts{Companion: "0.18.0"}
	e.dcs.cs[id] = c
	if _, err := e.s.StartController(ctx, id, true); !errors.Is(err, ErrControllerCurrent) {
		t.Fatalf("current: %v", err)
	}
	c.Facts = dcproto.Facts{Companion: "0.18.0", Console: "0.17.0"}
	e.dcs.cs[id] = c
	o, err := e.s.Overview(ctx)
	if err != nil || o.TargetVersion != "0.18.0" {
		t.Fatalf("overview = %+v, %v", o, err)
	}
	for _, ct := range o.Controllers {
		if want := map[string]string{"dc1": "local_controller", "dc2": ""}[ct.Hostname]; ct.Blocked != want {
			t.Errorf("%s blocked = %q", ct.Hostname, ct.Blocked)
		}
	}
	r, err := e.s.StartController(ctx, id, true)
	if err != nil || r.Status != StatusPending || r.FromVersion != "0.17.0" || r.Version != "0.18.0" || len(e.dcs.queued) != 1 {
		t.Fatalf("start = %+v, %v, %v", r, err, e.dcs.queued)
	}
	runID := r.ID
	// The companion reports the update in its health.
	c.Health.Update = &pkgupdate.Status{ID: "0", State: pkgupdate.StateOK}
	e.dcs.cs[id] = c
	if got := e.step(t); got.Status != StatusPending {
		t.Fatalf("other update taken: %s", got.Status)
	}
	c.Health.Update = &pkgupdate.Status{ID: itoa(runID), State: pkgupdate.StateRunning, StartedAt: e.now}
	e.dcs.cs[id] = c
	if got := e.step(t); got.Status != StatusRunning {
		t.Fatalf("running: %s", got.Status)
	}
	c.Health.Update = &pkgupdate.Status{ID: itoa(runID), State: pkgupdate.StateFailed, Error: "apt-get install a échoué"}
	e.dcs.cs[id] = c
	if got := e.step(t); got.Status != StatusFailed || got.Error != "apt-get install a échoué" {
		t.Fatalf("failed: %+v", got)
	}
	// The companion's job failed (systemd-run): so does the update.
	c.Health.Update = nil
	r, err = e.s.StartController(ctx, id, true)
	if err != nil {
		t.Fatal(err)
	}
	c.Jobs = []dc.Job{{Kind: "update", Status: "failed", Error: "lancement de la mise à jour : systemd-run", CreatedAt: r.CreatedAt.Add(time.Second)}}
	e.dcs.cs[id] = c
	if got := e.step(t); got.Status != StatusFailed || !strings.Contains(got.Error, "systemd-run") {
		t.Fatalf("job failed: %+v", got)
	}
	// The job cannot be queued: failed at once.
	e.dcs.fail = dc.ErrCompanionOutdated
	r, err = e.s.StartController(ctx, id, true)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != StatusFailed || !strings.Contains(r.Error, "companion_outdated") {
		t.Fatalf("queue failed: %+v", r)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
