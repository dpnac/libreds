// Package upgrade installs new versions of LibreDS from the console. The
// primary console makes a backup first, then asks the host to upgrade its
// LibreDS packages: its own host through libreds-update.service (root),
// which takes a request file (pkgupdate), and a controller's host through
// its companion (job update). It follows each update to its end, also
// across the restart of the console the upgrade brings. One update runs at
// a time.
package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/backup"
	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/pkgupdate"
	"github.com/dpnac/libreds/internal/updates"
)

// Status of an update.
const (
	StatusBackup  = "backup"
	StatusPending = "pending"
	StatusRunning = "running"
	StatusOK      = "ok"
	StatusFailed  = "failed"
)

var (
	// ErrNotFound means: no such controller or update.
	ErrNotFound = errors.New("upgrade: not found")
	// ErrNoUpdate means: no newer version is published (or this is a
	// development build).
	ErrNoUpdate = errors.New("upgrade: no newer version")
	// ErrVersionChanged means: the version asked is no longer the newest.
	ErrVersionChanged = errors.New("upgrade: the newest version changed")
	// ErrBusy means: an update is already under way.
	ErrBusy = errors.New("upgrade: an update is already in progress")
	// ErrBackupNotConfigured means: backups are off, and the update was not
	// asked without one.
	ErrBackupNotConfigured = errors.New("upgrade: backups are not configured")
	// ErrNoInstaller means: libreds-update.path is not installed.
	ErrNoInstaller = errors.New("upgrade: libreds-update is not installed")
	// ErrConsoleOutdated means: the console must be updated before the
	// controllers.
	ErrConsoleOutdated = errors.New("upgrade: update the console first")
	// ErrControllerCurrent means: the controller has the console's version.
	ErrControllerCurrent = errors.New("upgrade: the controller is up to date")
	// ErrLocalController means: the controller is on the console's host, which
	// the console's update upgrades.
	ErrLocalController = errors.New("upgrade: the controller is updated with the console")
)

// Code names an error for the API and the console.
func Code(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrNoUpdate):
		return "no_update"
	case errors.Is(err, ErrVersionChanged):
		return "version_changed"
	case errors.Is(err, ErrBusy):
		return "update_in_progress"
	case errors.Is(err, ErrBackupNotConfigured):
		return "backup_not_configured"
	case errors.Is(err, ErrNoInstaller):
		return "updater_missing"
	case errors.Is(err, ErrConsoleOutdated):
		return "console_outdated"
	case errors.Is(err, ErrControllerCurrent):
		return "controller_current"
	case errors.Is(err, ErrLocalController):
		return "local_controller"
	case errors.Is(err, dc.ErrCompanionOutdated):
		return "companion_outdated"
	case errors.Is(err, dc.ErrState):
		return "controller_inactive"
	case errors.Is(err, ErrNotFound), errors.Is(err, dc.ErrNotFound):
		return "not_found"
	}
	return "internal"
}

// Backups are the backups made before an update (backup.Service).
type Backups interface {
	Settings(ctx context.Context) (backup.Settings, error)
	Runs(ctx context.Context, limit int) ([]backup.RunInfo, error)
	RunByID(ctx context.Context, id int64) (backup.RunInfo, error)
	StartFor(ctx context.Context, trigger string) (backup.RunInfo, error)
}

// Controllers are the domain controllers (dc.Service).
type Controllers interface {
	List(ctx context.Context) ([]dc.Controller, error)
	Get(ctx context.Context, id string) (dc.Controller, error)
	QueueUpdate(ctx context.Context, id string, run int64, version string) error
}

// Checker tells the newest version published (updates.Checker).
type Checker interface {
	Status() updates.Status
	Check(ctx context.Context)
}

// Options configure the service.
type Options struct {
	// Version is the running console's.
	Version string
	// Hostname is the console's host (a controller of the same name is
	// updated with it).
	Hostname string
	// RequestPath is where the console leaves its request
	// (DataDir/update/request.json); StatusPath where libreds-update.service
	// writes its status.
	RequestPath string
	StatusPath  string
	// Units are the paths where libreds-update.path may be installed.
	Units []string
}

// Service starts and follows the updates.
type Service struct {
	pool    *pgxpool.Pool
	backups Backups
	dcs     Controllers
	checker Checker
	opts    Options
	log     *slog.Logger
	now     func() time.Time
	wake    chan struct{}
}

// New returns the service.
func New(pool *pgxpool.Pool, backups Backups, dcs Controllers, checker Checker, opts Options, log *slog.Logger) *Service {
	if opts.StatusPath == "" {
		opts.StatusPath = pkgupdate.ConsoleStatusPath
	}
	if opts.Units == nil {
		opts.Units = []string{"/lib/systemd/system/libreds-update.path", "/usr/lib/systemd/system/libreds-update.path"}
	}
	return &Service{pool: pool, backups: backups, dcs: dcs, checker: checker, opts: opts, log: log,
		now: time.Now, wake: make(chan struct{}, 1)}
}

// Run is an update.
type Run struct {
	ID            int64             `json:"id"`
	Target        string            `json:"target"`
	ControllerID  string            `json:"controller_id,omitempty"`
	Hostname      string            `json:"hostname"`
	FromVersion   string            `json:"from_version,omitempty"`
	Version       string            `json:"version"`
	Status        string            `json:"status"`
	BackupRun     *int64            `json:"backup_run,omitempty"`
	BackupSkipped bool              `json:"backup_skipped"`
	RequestedBy   string            `json:"requested_by,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	SentAt        *time.Time        `json:"sent_at,omitempty"`
	StartedAt     *time.Time        `json:"started_at,omitempty"`
	FinishedAt    *time.Time        `json:"finished_at,omitempty"`
	Error         string            `json:"error,omitempty"`
	Output        string            `json:"output,omitempty"`
	Packages      map[string]string `json:"packages"`
}

// Open tells whether the update is under way.
func (r Run) Open() bool {
	return r.Status == StatusBackup || r.Status == StatusPending || r.Status == StatusRunning
}

const runCols = `id, target, COALESCE(controller_id::text, ''), hostname, from_version, version, status, backup_run,
    backup_skipped, requested_by, created_at, sent_at, started_at, finished_at, error, output, packages`

func scanRun(row pgx.Row) (Run, error) {
	var r Run
	var pkgs []byte
	err := row.Scan(&r.ID, &r.Target, &r.ControllerID, &r.Hostname, &r.FromVersion, &r.Version, &r.Status, &r.BackupRun,
		&r.BackupSkipped, &r.RequestedBy, &r.CreatedAt, &r.SentAt, &r.StartedAt, &r.FinishedAt, &r.Error, &r.Output, &pkgs)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, fmt.Errorf("read update: %w", err)
	}
	_ = json.Unmarshal(pkgs, &r.Packages)
	if r.Packages == nil {
		r.Packages = map[string]string{}
	}
	return r, nil
}

// Runs lists the latest updates, newest first.
func (s *Service) Runs(ctx context.Context, limit int) ([]Run, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+runCols+` FROM update_runs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list updates: %w", err)
	}
	defer rows.Close()
	out := []Run{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx error.
}

// RunByID returns one update.
func (s *Service) RunByID(ctx context.Context, id int64) (Run, error) {
	return scanRun(s.pool.QueryRow(ctx, `SELECT `+runCols+` FROM update_runs WHERE id = $1`, id))
}

func (s *Service) open(ctx context.Context) (Run, bool, error) {
	r, err := scanRun(s.pool.QueryRow(ctx, `SELECT `+runCols+` FROM update_runs WHERE status IN ('backup', 'pending', 'running')`))
	if errors.Is(err, ErrNotFound) {
		return r, false, nil
	}
	return r, err == nil, err
}

// ---------------------------------------------------------------- overview

// ConsoleTarget is the console's host.
type ConsoleTarget struct {
	Hostname  string     `json:"hostname"`
	Version   string     `json:"version"`
	Latest    string     `json:"latest,omitempty"`
	Available bool       `json:"available"`
	CheckedAt *time.Time `json:"checked_at,omitempty"`
	// CheckError: the last check of the repository failed.
	CheckError string `json:"check_error,omitempty"`
	// Disabled: the check is off (configuration, development build).
	Disabled bool `json:"disabled,omitempty"`
	// Installer: libreds-update.path is installed.
	Installer bool `json:"installer"`
	// Blocked names why it cannot be updated now (Code), if it can't.
	Blocked string `json:"blocked,omitempty"`
}

// ControllerTarget is a controller's host.
type ControllerTarget struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	Role     string `json:"role"`
	// Local: on the console's host, updated with it.
	Local        bool   `json:"local"`
	Companion    string `json:"companion_version,omitempty"`
	Console      string `json:"console_version,omitempty"`
	VersionState string `json:"version_state,omitempty"`
	Blocked      string `json:"blocked,omitempty"`
}

// BackupState is what the update's backup would be.
type BackupState struct {
	Configured bool `json:"configured"`
	// LastOK is the last successful backup; one of less than ReuseWithin
	// is used instead of a new one.
	LastOK *time.Time `json:"last_ok,omitempty"`
	Reused bool       `json:"reused"`
}

// Overview is the update page.
type Overview struct {
	Console     ConsoleTarget      `json:"console"`
	Controllers []ControllerTarget `json:"controllers"`
	Runs        []Run              `json:"runs"`
	Backup      BackupState        `json:"backup"`
	// TargetVersion is the version the controllers are updated to: the
	// console's (Debian form).
	TargetVersion string `json:"target_version,omitempty"`
}

// ReuseWithin is how recent a successful backup must be: one this recent is enough before an update.
const ReuseWithin = time.Hour

// Overview returns the versions, what can be updated, and the updates.
func (s *Service) Overview(ctx context.Context) (Overview, error) {
	st := s.checker.Status()
	o := Overview{Console: ConsoleTarget{
		Hostname: s.opts.Hostname, Version: s.opts.Version, Latest: st.Latest, Available: st.Available,
		CheckedAt: st.CheckedAt, CheckError: st.Error, Disabled: st.Disabled, Installer: s.installer(),
	}, Controllers: []ControllerTarget{}}
	o.Console.Blocked = Code(s.consoleBlock(st, st.Latest))
	var err error
	if o.Runs, err = s.Runs(ctx, 20); err != nil {
		return o, err
	}
	busy := len(o.Runs) > 0 && o.Runs[0].Open()
	if busy && o.Console.Blocked == "" {
		o.Console.Blocked = Code(ErrBusy)
	}
	if _, ok := updates.Parse(s.opts.Version); ok {
		o.TargetVersion = pkgupdate.DebVersion(s.opts.Version)
	}
	cs, err := s.dcs.List(ctx)
	if err != nil {
		return o, err //nolint:wrapcheck // dc wraps.
	}
	for _, c := range cs {
		t := ControllerTarget{ID: c.ID, Hostname: c.Hostname, Role: c.Role, Local: s.local(c),
			Companion: c.Facts.Companion, Console: c.Facts.Console, VersionState: s.versionState(c)}
		t.Blocked = Code(s.controllerBlock(c, st))
		if busy && t.Blocked == "" {
			t.Blocked = Code(ErrBusy)
		}
		o.Controllers = append(o.Controllers, t)
	}
	o.Backup, err = s.backupState(ctx)
	return o, err
}

func (s *Service) installer() bool {
	for _, p := range s.opts.Units {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func (s *Service) local(c dc.Controller) bool {
	return s.opts.Hostname != "" && c.Hostname == s.opts.Hostname
}

// versionState situates the controller's packages against the console.
func (s *Service) versionState(c dc.Controller) string {
	state := updates.Compare(s.opts.Version, c.Facts.Companion)
	if c.Facts.Console != "" {
		if cs := updates.Compare(s.opts.Version, c.Facts.Console); cs == "outdated" || state == "" {
			state = cs
		}
	}
	return state
}

func (s *Service) consoleBlock(st updates.Status, version string) error {
	switch {
	case !st.Available || st.Latest == "":
		return ErrNoUpdate
	case version != st.Latest:
		return ErrVersionChanged
	case !s.installer():
		return ErrNoInstaller
	}
	return nil
}

func (s *Service) controllerBlock(c dc.Controller, st updates.Status) error {
	switch {
	case s.local(c):
		return ErrLocalController
	case c.Status != dc.StatusActive:
		return dc.ErrState
	}
	if _, ok := updates.Parse(s.opts.Version); !ok {
		return ErrNoUpdate // a development build installs nothing
	}
	switch {
	case s.versionState(c) != "outdated":
		return ErrControllerCurrent
	case st.Available:
		// The repository only offers the newest version.
		return ErrConsoleOutdated
	case !dc.SupportsUpdates(c):
		return dc.ErrCompanionOutdated
	}
	return nil
}

func (s *Service) backupState(ctx context.Context) (BackupState, error) {
	var b BackupState
	set, err := s.backups.Settings(ctx)
	if err != nil {
		return b, err //nolint:wrapcheck // backup wraps.
	}
	b.Configured = set.Configured
	runs, err := s.backups.Runs(ctx, 20)
	if err != nil {
		return b, err //nolint:wrapcheck // backup wraps.
	}
	for _, r := range runs {
		if r.Status == backup.RunOK && r.FinishedAt != nil {
			b.LastOK = r.FinishedAt
			b.Reused = s.now().Sub(*r.FinishedAt) < ReuseWithin
			break
		}
	}
	return b, nil
}

// ---------------------------------------------------------------- start

// StartConsole updates the console's host to version (the newest
// published). Without backups configured, skipBackup must say so.
func (s *Service) StartConsole(ctx context.Context, version string, skipBackup bool) (Run, error) {
	st := s.checker.Status()
	if err := s.consoleBlock(st, version); err != nil {
		return Run{}, err
	}
	return s.start(ctx, Run{Target: "console", Hostname: s.opts.Hostname, FromVersion: s.opts.Version, Version: st.Latest}, skipBackup)
}

// StartController updates a controller's host to the console's version.
func (s *Service) StartController(ctx context.Context, id string, skipBackup bool) (Run, error) {
	c, err := s.dcs.Get(ctx, id)
	if err != nil {
		return Run{}, err //nolint:wrapcheck // dc errors are matched by Code.
	}
	if err := s.controllerBlock(c, s.checker.Status()); err != nil {
		return Run{}, err
	}
	from := c.Facts.Companion
	if c.Facts.Console != "" && updates.Compare(from, c.Facts.Console) == "outdated" {
		from = c.Facts.Console
	}
	return s.start(ctx, Run{Target: "controller", ControllerID: c.ID, Hostname: c.Hostname, FromVersion: from,
		Version: pkgupdate.DebVersion(s.opts.Version)}, skipBackup)
}

// start makes or picks the backup, then records the update.
func (s *Service) start(ctx context.Context, r Run, skipBackup bool) (Run, error) {
	if open, ok, err := s.open(ctx); err != nil {
		return r, err
	} else if ok && open.Open() {
		return r, ErrBusy
	}
	r.Status = StatusBackup
	b, err := s.backupState(ctx)
	if err != nil {
		return r, err
	}
	switch {
	case !b.Configured && !skipBackup:
		return r, ErrBackupNotConfigured
	case !b.Configured:
		r.BackupSkipped, r.Status = true, StatusPending
	default:
		id, done, err := s.pickBackup(ctx)
		if err != nil {
			return r, err
		}
		r.BackupRun = &id
		if done {
			r.Status = StatusPending
		}
	}
	r.RequestedBy = audit.ActorFrom(ctx).Name
	var cid any
	if r.ControllerID != "" {
		cid = r.ControllerID
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
INSERT INTO update_runs (target, controller_id, hostname, from_version, version, status, backup_run, backup_skipped, requested_by)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id, created_at`,
			r.Target, cid, r.Hostname, r.FromVersion, r.Version, r.Status, r.BackupRun, r.BackupSkipped, r.RequestedBy).
			Scan(&r.ID, &r.CreatedAt)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrBusy
		}
		if err != nil {
			return fmt.Errorf("record update: %w", err)
		}
		details := map[string]any{"target": r.Target, "from": r.FromVersion, "version": r.Version, "backup_skipped": r.BackupSkipped}
		if r.BackupRun != nil {
			details["backup_run"] = *r.BackupRun
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "update.start", TargetType: "update",
			TargetID: strconv.FormatInt(r.ID, 10), TargetName: r.Hostname, Details: details})
	})
	if err != nil {
		return r, err //nolint:wrapcheck // wrapped inside.
	}
	if r.Status == StatusPending {
		// No backup to wait for: ask the host now.
		s.send(ctx, r)
	}
	s.Wake()
	return s.RunByID(ctx, r.ID)
}

// pickBackup returns the backup the update waits for: a recent successful
// one, the one under way, or a new one; done if it already succeeded.
func (s *Service) pickBackup(ctx context.Context) (int64, bool, error) {
	runs, err := s.backups.Runs(ctx, 20)
	if err != nil {
		return 0, false, err //nolint:wrapcheck // backup wraps.
	}
	for _, r := range runs {
		if r.Status == backup.RunQueued || r.Status == backup.RunRunning {
			return r.ID, false, nil
		}
		if r.Status == backup.RunOK && r.FinishedAt != nil {
			if s.now().Sub(*r.FinishedAt) < ReuseWithin {
				return r.ID, true, nil
			}
			break
		}
	}
	run, err := s.backups.StartFor(ctx, "update")
	if errors.Is(err, backup.ErrBusy) {
		// Started meanwhile (schedule): wait for that one.
		return s.pickBackup(ctx)
	}
	if err != nil {
		return 0, false, err //nolint:wrapcheck // backup wraps.
	}
	return run.ID, false, nil
}

// ---------------------------------------------------------------- follow

// Timeouts of an update.
const (
	// The console's host takes the request within seconds
	// (libreds-update.path); a companion polls every 5 s, but may be
	// offline for a while.
	consolePickup    = 5 * time.Minute
	controllerPickup = 30 * time.Minute
	// APT itself.
	installTimeout = 90 * time.Minute
)

// Wake makes Run look at the update now.
func (s *Service) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run follows the update under way until ctx ends (primary only).
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		if err := s.Step(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("updates: follow-up failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

// Step moves the update under way on, if any.
func (s *Service) Step(ctx context.Context) error {
	r, ok, err := s.open(ctx)
	if err != nil || !ok {
		return err
	}
	switch r.Status {
	case StatusBackup:
		return s.stepBackup(ctx, r)
	case StatusPending, StatusRunning:
		if r.SentAt == nil {
			s.send(ctx, r)
			return nil
		}
		if r.Target == "console" {
			return s.followConsole(ctx, r)
		}
		return s.followController(ctx, r)
	}
	return nil
}

func (s *Service) stepBackup(ctx context.Context, r Run) error {
	if r.BackupRun == nil {
		return s.finish(ctx, r, StatusFailed, "la sauvegarde faite avant la mise à jour a été effacée", nil)
	}
	b, err := s.backups.RunByID(ctx, *r.BackupRun)
	if errors.Is(err, backup.ErrNotFound) {
		return s.finish(ctx, r, StatusFailed, "la sauvegarde faite avant la mise à jour a été effacée", nil)
	}
	if err != nil {
		return err //nolint:wrapcheck // backup wraps.
	}
	switch b.Status {
	case backup.RunOK:
		if _, err := s.pool.Exec(ctx, `UPDATE update_runs SET status = 'pending' WHERE id = $1 AND status = 'backup'`, r.ID); err != nil {
			return fmt.Errorf("update after backup: %w", err)
		}
		r.Status = StatusPending
		s.send(ctx, r)
	case backup.RunFailed, backup.RunPartial:
		msg := fmt.Sprintf("la sauvegarde n° %d n'a pas réussi", b.ID)
		if b.Status == backup.RunPartial {
			msg = fmt.Sprintf("la sauvegarde n° %d est partielle (annuaire absent)", b.ID)
		}
		if b.Error != "" {
			msg += " : " + b.Error
		}
		return s.finish(ctx, r, StatusFailed, msg+" ; la mise à jour n'a pas été lancée", nil)
	}
	return nil
}

// send asks the host to update: the request file, or the companion's job.
func (s *Service) send(ctx context.Context, r Run) {
	var err error
	if r.Target == "console" {
		err = pkgupdate.WriteRequest(s.opts.RequestPath, pkgupdate.Request{ID: strconv.FormatInt(r.ID, 10), Version: r.Version})
		if err != nil {
			err = fmt.Errorf("demande non écrite : %w", err)
		}
	} else {
		err = s.dcs.QueueUpdate(ctx, r.ControllerID, r.ID, r.Version)
		if err != nil {
			err = fmt.Errorf("tâche non créée (%s) : %w", Code(err), err)
		}
	}
	if err != nil {
		if ferr := s.finish(ctx, r, StatusFailed, err.Error(), nil); ferr != nil {
			s.log.Warn("updates: failure not recorded", "id", r.ID, "err", ferr)
		}
		return
	}
	if _, err := s.pool.Exec(ctx, `UPDATE update_runs SET sent_at = now() WHERE id = $1`, r.ID); err != nil {
		s.log.Warn("updates: sending not recorded", "id", r.ID, "err", err)
	}
	s.log.Info("update asked", "id", r.ID, "host", r.Hostname, "version", r.Version)
}

func (s *Service) followConsole(ctx context.Context, r Run) error {
	st, err := pkgupdate.ReadStatus(s.opts.StatusPath)
	if err != nil && !errors.Is(err, pkgupdate.ErrNoStatus) {
		s.log.Warn("updates: status unreadable", "err", err)
	}
	if err == nil && st.ID == strconv.FormatInt(r.ID, 10) {
		return s.follow(ctx, r, st)
	}
	if r.Status == StatusPending && s.now().Sub(*r.SentAt) > consolePickup {
		_ = os.Remove(s.opts.RequestPath)
		return s.finish(ctx, r, StatusFailed, "le service libreds-update n'a pas pris la demande (systemctl status libreds-update.path)", nil)
	}
	return s.timeout(ctx, r)
}

func (s *Service) followController(ctx context.Context, r Run) error {
	if r.ControllerID == "" {
		return s.finish(ctx, r, StatusFailed, "le contrôleur a été supprimé", nil)
	}
	c, err := s.dcs.Get(ctx, r.ControllerID)
	if errors.Is(err, dc.ErrNotFound) {
		return s.finish(ctx, r, StatusFailed, "le contrôleur a été supprimé", nil)
	}
	if err != nil {
		return err //nolint:wrapcheck // dc wraps.
	}
	if u := c.Health.Update; u != nil && u.ID == strconv.FormatInt(r.ID, 10) {
		return s.follow(ctx, r, *u)
	}
	for _, j := range c.Jobs {
		if j.Kind == "update" && j.CreatedAt.After(r.CreatedAt) && j.Status == "failed" {
			msg := j.Error
			if msg == "" {
				msg = "la tâche du compagnon a échoué"
			}
			return s.finish(ctx, r, StatusFailed, msg, nil)
		}
	}
	if r.Status == StatusPending && s.now().Sub(*r.SentAt) > controllerPickup {
		return s.finish(ctx, r, StatusFailed, "le compagnon du contrôleur n'a pas pris la tâche (hors ligne ?)", nil)
	}
	return s.timeout(ctx, r)
}

// follow applies the status the host reported.
func (s *Service) follow(ctx context.Context, r Run, st pkgupdate.Status) error {
	if st.Finished() {
		state := StatusOK
		if st.State == pkgupdate.StateFailed {
			state = StatusFailed
		}
		r.Output = st.Output
		return s.finish(ctx, r, state, st.Error, st.Packages)
	}
	if r.Status == StatusPending {
		started := st.StartedAt
		if started.IsZero() {
			started = s.now()
		}
		if _, err := s.pool.Exec(ctx, `UPDATE update_runs SET status = 'running', started_at = $2 WHERE id = $1 AND status = 'pending'`, r.ID, started); err != nil {
			return fmt.Errorf("update started: %w", err)
		}
		return nil
	}
	return s.timeout(ctx, r)
}

func (s *Service) timeout(ctx context.Context, r Run) error {
	since := r.SentAt
	if r.StartedAt != nil {
		since = r.StartedAt
	}
	if r.Status == StatusRunning && since != nil && s.now().Sub(*since) > installTimeout {
		return s.finish(ctx, r, StatusFailed, "aucun résultat de l'installation après 90 minutes", nil)
	}
	return nil
}

// finish closes the update and records it in the audit.
func (s *Service) finish(ctx context.Context, r Run, status, msg string, pkgs map[string]string) error {
	if pkgs == nil {
		pkgs = map[string]string{}
	}
	body, err := json.Marshal(pkgs)
	if err != nil {
		return fmt.Errorf("encode packages: %w", err)
	}
	actx := audit.WithActor(ctx, audit.Actor{Name: "system"})
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
UPDATE update_runs SET status = $2, error = $3, output = $4, packages = $5, finished_at = now(),
    started_at = COALESCE(started_at, now())
WHERE id = $1 AND status IN ('backup', 'pending', 'running')`, r.ID, status, msg, r.Output, body)
		if err != nil {
			return fmt.Errorf("close update: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
		e := audit.Entry{Action: "update.finish", TargetType: "update", TargetID: strconv.FormatInt(r.ID, 10),
			TargetName: r.Hostname, Details: map[string]any{"target": r.Target, "version": r.Version, "status": status}}
		if status == StatusFailed {
			e.Outcome, e.Details.(map[string]any)["error"] = audit.Failure, msg
		}
		return audit.Record(actx, tx, e)
	})
	if err != nil {
		return err //nolint:wrapcheck // wrapped inside.
	}
	s.log.Info("update finished", "id", r.ID, "host", r.Hostname, "version", r.Version, "status", status, "error", msg)
	return nil
}
