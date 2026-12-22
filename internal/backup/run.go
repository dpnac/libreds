package backup

import (
	"archive/tar"
	"compress/bzip2"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
)

// Status of a run.
const (
	RunQueued  = "queued"
	RunRunning = "running"
	RunOK      = "ok"
	RunPartial = "partial"
	RunFailed  = "failed"
)

// Check is a verification made before encryption.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// CopyResult is the copy of an archive to a destination.
type CopyResult struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Status  string `json:"status"`
	Error   string `json:"error,omitempty"`
	Removed int    `json:"removed,omitempty"`
}

// Contents is what an archive holds.
type Contents struct {
	DatabaseSize  int64  `json:"database_size,omitempty"`
	Files         int    `json:"files,omitempty"`
	Directory     string `json:"directory,omitempty"`
	DirectorySize int64  `json:"directory_size,omitempty"`
	SchemaVersion int    `json:"schema_version,omitempty"`
}

// RunInfo is a backup run.
type RunInfo struct {
	ID              int64        `json:"id"`
	Trigger         string       `json:"trigger"`
	RequestedBy     string       `json:"requested_by,omitempty"`
	Status          string       `json:"status"`
	Step            string       `json:"step,omitempty"`
	CreatedAt       time.Time    `json:"created_at"`
	StartedAt       *time.Time   `json:"started_at,omitempty"`
	FinishedAt      *time.Time   `json:"finished_at,omitempty"`
	FileName        string       `json:"file_name,omitempty"`
	Size            int64        `json:"size"`
	SHA256          string       `json:"sha256,omitempty"`
	Contents        Contents     `json:"contents"`
	Checks          []Check      `json:"checks"`
	Destinations    []CopyResult `json:"destinations"`
	Error           string       `json:"error,omitempty"`
	Warnings        []string     `json:"warnings"`
	LocalPresent    bool         `json:"local_present"`
	DirHostname     string       `json:"directory_controller,omitempty"`
	DirState        string       `json:"directory_state,omitempty"`
	DirError        string       `json:"directory_error,omitempty"`
	RestoreTestedAt *time.Time   `json:"restore_tested_at,omitempty"`
	RestoreTestedBy string       `json:"restore_tested_by,omitempty"`
}

const runCols = `id, trigger, requested_by, status, step, created_at, started_at, finished_at, file_name, size, sha256,
    contents, checks, destinations, error, warnings, local_present, dir_hostname, dir_state, dir_error,
    restore_tested_at, restore_tested_by`

func scanRun(row pgx.Row) (RunInfo, error) {
	var r RunInfo
	var contents, checks, dests []byte
	err := row.Scan(&r.ID, &r.Trigger, &r.RequestedBy, &r.Status, &r.Step, &r.CreatedAt, &r.StartedAt, &r.FinishedAt,
		&r.FileName, &r.Size, &r.SHA256, &contents, &checks, &dests, &r.Error, &r.Warnings, &r.LocalPresent,
		&r.DirHostname, &r.DirState, &r.DirError, &r.RestoreTestedAt, &r.RestoreTestedBy)
	if err != nil {
		return r, err //nolint:wrapcheck // callers wrap.
	}
	_ = json.Unmarshal(contents, &r.Contents)
	_ = json.Unmarshal(checks, &r.Checks)
	_ = json.Unmarshal(dests, &r.Destinations)
	if r.Checks == nil {
		r.Checks = []Check{}
	}
	if r.Destinations == nil {
		r.Destinations = []CopyResult{}
	}
	if r.Warnings == nil {
		r.Warnings = []string{}
	}
	return r, nil
}

// Runs lists the latest runs, newest first.
func (s *Service) Runs(ctx context.Context, limit int) ([]RunInfo, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+runCols+` FROM backup_runs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list backup runs: %w", err)
	}
	defer rows.Close()
	out := []RunInfo{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, fmt.Errorf("list backup runs: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx error.
}

// RunByID returns one run.
func (s *Service) RunByID(ctx context.Context, id int64) (RunInfo, error) {
	r, err := scanRun(s.pool.QueryRow(ctx, `SELECT `+runCols+` FROM backup_runs WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, fmt.Errorf("read backup run: %w", err)
	}
	return r, nil
}

// Start queues a backup now.
func (s *Service) Start(ctx context.Context) (RunInfo, error) { return s.StartFor(ctx, "manual") }

// StartFor queues a backup now: trigger is manual, or update (the backup
// made before an update of LibreDS).
func (s *Service) StartFor(ctx context.Context, trigger string) (RunInfo, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return RunInfo{}, err
	}
	if !st.Configured {
		return RunInfo{}, ErrNotConfigured
	}
	var id int64
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE backup_runs IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("lock backup runs: %w", err)
		}
		var busy bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM backup_runs WHERE status IN ('queued', 'running'))`).Scan(&busy); err != nil {
			return fmt.Errorf("check backup runs: %w", err)
		}
		if busy {
			return ErrBusy
		}
		by := audit.ActorFrom(ctx).Name
		if err := tx.QueryRow(ctx, `INSERT INTO backup_runs (trigger, requested_by) VALUES ($1, $2) RETURNING id`, trigger, by).Scan(&id); err != nil {
			return fmt.Errorf("queue backup: %w", err)
		}
		e := audit.Entry{Action: "backup.start", TargetType: "backup", TargetID: strconv.FormatInt(id, 10)}
		if trigger != "manual" {
			e.Details = map[string]any{"trigger": trigger}
		}
		return audit.Record(ctx, tx, e)
	})
	if err != nil {
		return RunInfo{}, err //nolint:wrapcheck // wrapped inside.
	}
	s.Wake()
	return s.RunByID(ctx, id)
}

// Run makes the queued and scheduled backups until ctx ends. Only the
// primary console runs it.
func (s *Service) Run(ctx context.Context) {
	if _, err := s.pool.Exec(ctx, `
UPDATE backup_runs SET status = 'failed', finished_at = now(), error = 'interrompue (arrêt de la console)'
WHERE status = 'running'`); err != nil {
		s.log.Warn("backups: interrupted runs not closed", "err", err)
	}
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		s.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

func (s *Service) tick(ctx context.Context) {
	if err := s.schedule(ctx); err != nil {
		s.log.Warn("backups: schedule", "err", err)
	}
	for ctx.Err() == nil {
		id, ok, err := s.claim(ctx)
		if err != nil {
			s.log.Warn("backups: claim", "err", err)
			return
		}
		if !ok {
			return
		}
		s.execute(ctx, id)
	}
}

// due reports whether the daily run is due: its time passed today and
// none ran since (a missed run is caught up, but not on the day the
// schedule is first set).
func due(now time.Time, hhmm string, last *time.Time) bool {
	t, err := time.Parse("15:04", hhmm)
	if err != nil {
		return false
	}
	slot := time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, now.Location())
	if now.Before(slot) {
		return false
	}
	if last == nil {
		return now.Sub(slot) < 15*time.Minute
	}
	return last.Before(slot)
}

func (s *Service) schedule(ctx context.Context) error {
	st, err := s.Settings(ctx)
	if err != nil || !st.Enabled || !st.Configured {
		return err
	}
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		if _, err := tx.Exec(ctx, `LOCK TABLE backup_runs IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("lock backup runs: %w", err)
		}
		var last *time.Time
		var busy bool
		if err := tx.QueryRow(ctx, `
SELECT (SELECT max(created_at) FROM backup_runs WHERE trigger = 'schedule'),
       EXISTS (SELECT 1 FROM backup_runs WHERE status IN ('queued', 'running'))`).Scan(&last, &busy); err != nil {
			return fmt.Errorf("read backup runs: %w", err)
		}
		if busy || !due(s.now(), st.ScheduleTime, last) {
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO backup_runs (trigger) VALUES ('schedule')`); err != nil {
			return fmt.Errorf("queue scheduled backup: %w", err)
		}
		return nil
	})
}

func (s *Service) claim(ctx context.Context) (int64, bool, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `
UPDATE backup_runs SET status = 'running', started_at = now(), step = 'start'
WHERE id = (SELECT id FROM backup_runs WHERE status = 'queued' ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED)
RETURNING id`).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("claim backup: %w", err)
	}
	return id, true, nil
}

func (s *Service) backupsDir() string  { return filepath.Join(s.paths.DataDir, "backups") }
func (s *Service) archivesDir() string { return filepath.Join(s.backupsDir(), "archives") }
func (s *Service) stagingDir(run int64) string {
	return filepath.Join(s.backupsDir(), "staging", strconv.FormatInt(run, 10))
}

func (s *Service) setStep(ctx context.Context, id int64, step string) {
	_, _ = s.pool.Exec(ctx, `UPDATE backup_runs SET step = $2 WHERE id = $1`, id, step)
}

// runState collects a run's results.
type runState struct {
	id       int64
	started  time.Time
	checks   []Check
	warnings []string
	contents Contents
	dests    []CopyResult
	fatal    error
	partial  bool
}

func (r *runState) warn(format string, args ...any) {
	r.warnings = append(r.warnings, fmt.Sprintf(format, args...))
	r.partial = true
}

func (s *Service) execute(ctx context.Context, id int64) {
	r := &runState{id: id, started: s.now()}
	file, size, sum, err := s.build(ctx, r)
	if err != nil {
		r.fatal = err
	}
	if r.fatal == nil {
		s.setStep(ctx, id, "copy")
		s.copyAll(ctx, r, file, size)
		s.setStep(ctx, id, "retention")
		s.keepLocal(ctx)
	}
	status := RunOK
	switch {
	case r.fatal != nil:
		status = RunFailed
	case r.partial:
		status = RunPartial
	}
	errMsg := ""
	if r.fatal != nil {
		errMsg = truncate(r.fatal.Error(), 1000)
		s.log.Error("backup failed", "run", id, "err", r.fatal)
	} else {
		s.log.Info("backup done", "run", id, "status", status, "file", filepath.Base(file), "size", size)
	}
	contents, _ := json.Marshal(r.contents)
	checks, _ := json.Marshal(r.checks)
	dests, _ := json.Marshal(r.dests)
	if r.warnings == nil {
		r.warnings = []string{}
	}
	name := ""
	if file != "" {
		name = filepath.Base(file)
	}
	// The run's result is written even when the console is stopping.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if _, err := s.pool.Exec(wctx, `
UPDATE backup_runs SET status = $2, step = '', finished_at = now(), file_name = $3, size = $4, sha256 = $5, contents = $6,
    checks = $7, destinations = $8, error = $9, warnings = $10, local_present = $3 <> ''
WHERE id = $1`, id, status, name, size, sum, contents, checks, dests, errMsg, r.warnings); err != nil {
		s.log.Error("backup result not recorded", "run", id, "err", err)
	}
	s.keepLocal(wctx)
	ctx = audit.WithActor(wctx, audit.Actor{Name: "system"})
	_ = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		return audit.Record(ctx, tx, audit.Entry{Action: "backup.run", TargetType: "backup", TargetID: strconv.FormatInt(id, 10),
			TargetName: name, Outcome: outcome(status), Details: map[string]any{"status": status, "size": size,
				"destinations": r.dests, "error": errMsg, "warnings": r.warnings}})
	})
}

func outcome(status string) audit.Outcome {
	if status == RunFailed {
		return audit.Failure
	}
	return audit.Success
}

// build makes the archive: database, directory, files. It returns the
// local file, its size and SHA-256.
func (s *Service) build(ctx context.Context, r *runState) (string, int64, string, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return "", 0, "", err
	}
	recipients, err := Recipients(st.Recipients)
	if err != nil {
		return "", 0, "", fmt.Errorf("clés de chiffrement : %w", err)
	}
	staging := s.stagingDir(r.id)
	if err := os.MkdirAll(staging, 0o700); err != nil {
		return "", 0, "", fmt.Errorf("dossier de travail : %w", err)
	}
	defer os.RemoveAll(staging)

	// The controller makes its backup while the database is dumped.
	dirHost := ""
	if st.IncludeDirectory {
		if dirHost, err = s.requestDirectory(ctx, r.id); err != nil {
			return "", 0, "", err
		}
		if dirHost == "" {
			r.warn("Annuaire non sauvegardé : aucun contrôleur avec un compagnon 0.10.0 ou plus récent ne répond.")
		}
	}

	s.setStep(ctx, r.id, "database")
	dump := filepath.Join(staging, DatabaseName)
	if err := db.Dump(ctx, s.PGDump, s.paths.DatabaseURL, dump, s.DumpArgs...); err != nil {
		r.checks = append(r.checks, Check{Name: "database", Detail: err.Error()})
		return "", 0, "", fmt.Errorf("base de données : %w", err)
	}
	c, err := s.checkDump(ctx, dump)
	r.checks = append(r.checks, c)
	if err != nil {
		return "", 0, "", err
	}
	var schema int
	_ = s.pool.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&schema)

	dirFile := ""
	if dirHost != "" {
		s.setStep(ctx, r.id, "directory")
		f, werr := s.waitDirectory(ctx, r.id)
		switch {
		case werr != nil:
			r.warn("Annuaire non sauvegardé (%s) : %v", dirHost, werr)
			r.checks = append(r.checks, Check{Name: "directory", Detail: werr.Error()})
		default:
			c := checkSambaBackup(f)
			r.checks = append(r.checks, c)
			if c.OK {
				dirFile = f
			} else {
				r.warn("Annuaire non sauvegardé (%s) : %s", dirHost, c.Detail)
			}
		}
	}

	s.setStep(ctx, r.id, "archive")
	if err := os.MkdirAll(s.archivesDir(), 0o700); err != nil {
		return "", 0, "", fmt.Errorf("dossier des archives : %w", err)
	}
	name := ArchiveName(r.started)
	final := filepath.Join(s.archivesDir(), name)
	tmp := final + ".part"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // under the state directory.
	if err != nil {
		return "", 0, "", fmt.Errorf("archive : %w", err)
	}
	fail := func(err error) (string, int64, string, error) {
		_ = out.Close()
		_ = os.Remove(tmp)
		return "", 0, "", fmt.Errorf("archive : %w", err)
	}
	hw := newHashWriter(out)
	enc, err := age.Encrypt(hw, recipients...)
	if err != nil {
		return fail(err)
	}
	host, _ := os.Hostname()
	aw := &archiveWriter{tw: tar.NewWriter(enc), m: Manifest{Format: FormatVersion, Product: "libreds", Version: s.Version,
		SchemaVersion: schema, RunID: r.id, CreatedAt: r.started.UTC(), Host: host,
		ConfigDir: s.paths.ConfigDir, DataDir: s.paths.DataDir}}
	if aw.m.Database, err = aw.addFile(DatabaseName, dump); err != nil {
		return fail(err)
	}
	_ = os.Remove(dump) // the space is needed for the archive.
	if dirFile != "" {
		p, err := aw.addFile(directoryDir+dirHost+".tar.bz2", dirFile)
		if err != nil {
			return fail(err)
		}
		aw.m.Directory = &DirectoryPart{Part: p, Controller: dirHost}
		r.contents.Directory, r.contents.DirectorySize = dirHost, p.Size
	}
	if s.paths.ConfigDir != "" {
		if err := aw.addTree(s.paths.ConfigDir, nil); err != nil {
			return fail(err)
		}
	}
	if err := aw.addTree(s.paths.DataDir, []string{s.backupsDir(), filepath.Join(s.paths.DataDir, "hydra")}); err != nil {
		return fail(err)
	}
	for _, w := range aw.warnings {
		r.warn("Fichier non sauvegardé : %s", w)
	}
	if err := aw.finish(); err != nil {
		return fail(err)
	}
	if err := enc.Close(); err != nil {
		return fail(err)
	}
	if err := out.Sync(); err != nil {
		return fail(err)
	}
	if err := out.Close(); err != nil {
		return fail(err)
	}
	if err := os.Rename(tmp, final); err != nil {
		return fail(err)
	}
	keyFound := false
	for _, f := range aw.m.Files {
		if f.Path == filepath.Join(s.paths.DataDir, "master.key") {
			keyFound = true
		}
	}
	r.checks = append(r.checks, Check{Name: "files", OK: keyFound, Detail: fmt.Sprintf("%d fichiers et dossiers", len(aw.m.Files))})
	if !keyFound {
		r.warn("La clé maîtresse (master.key) n'est pas dans l'archive : la restauration ne pourra pas relire les secrets.")
	}
	r.contents.DatabaseSize, r.contents.Files, r.contents.SchemaVersion = aw.m.Database.Size, len(aw.m.Files), schema
	return final, hw.n, hw.sum(), nil
}

// checkDump reads the whole dump with pg_restore: the table of contents,
// then every data block (to /dev/null).
func (s *Service) checkDump(ctx context.Context, dump string) (Check, error) {
	c := Check{Name: "database"}
	out, err := exec.CommandContext(ctx, s.PGRestore, "--list", dump).Output() //nolint:gosec // fixed binary and file.
	if err != nil {
		c.Detail = "pg_restore --list : " + err.Error()
		return c, fmt.Errorf("base de données illisible : %w", err)
	}
	n := 0
	for _, l := range strings.Split(string(out), "\n") {
		if l != "" && !strings.HasPrefix(l, ";") {
			n++
		}
	}
	if b, err := exec.CommandContext(ctx, s.PGRestore, "--file=/dev/null", dump).CombinedOutput(); err != nil { //nolint:gosec // as above.
		c.Detail = "pg_restore : " + truncate(strings.TrimSpace(string(b)), 300)
		return c, fmt.Errorf("base de données illisible : %w", err)
	}
	st, _ := os.Stat(dump)
	c.OK = true
	c.Detail = fmt.Sprintf("%d objets relus", n)
	if st != nil {
		c.Detail += ", " + humanSize(st.Size())
	}
	return c, nil
}

// checkSambaBackup reads the whole backup the controller sent.
func checkSambaBackup(file string) Check {
	c := Check{Name: "directory"}
	f, err := os.Open(file) //nolint:gosec // staging file of this run.
	if err != nil {
		c.Detail = err.Error()
		return c
	}
	defer f.Close()
	tr := tar.NewReader(bzip2.NewReader(f))
	n, sam := 0, false
	budget := int64(maxExpandedDirectory)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			c.Detail = "archive de l'annuaire illisible : " + err.Error()
			return c
		}
		// Read, not stored: bounded so that a corrupt or hostile archive
		// cannot keep the console busy for ever.
		read, err := io.Copy(io.Discard, io.LimitReader(tr, budget+1))
		if err != nil {
			c.Detail = "archive de l'annuaire illisible : " + err.Error()
			return c
		}
		if budget -= read; budget < 0 {
			c.Detail = "archive de l'annuaire trop grande une fois décompressée"
			return c
		}
		n++
		if h.Name == "private/sam.ldb" {
			sam = true
		}
	}
	if !sam {
		c.Detail = "private/sam.ldb absent de l'archive de l'annuaire"
		return c
	}
	c.OK = true
	c.Detail = fmt.Sprintf("%d fichiers relus", n)
	return c
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f Gio", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f Mio", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f Kio", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d o", n)
}

// copyAll sends the archive to every enabled destination, then applies
// the retention there.
func (s *Service) copyAll(ctx context.Context, r *runState, file string, size int64) {
	st, err := s.Settings(ctx)
	if err != nil {
		r.warn("Réglages illisibles : %v", err)
		return
	}
	rows, err := s.pool.Query(ctx, `SELECT `+destinationCols+` FROM backup_destinations WHERE enabled ORDER BY lower(name)`)
	if err != nil {
		r.warn("Destinations illisibles : %v", err)
		return
	}
	var dests []storedDestination
	for rows.Next() {
		d, err := scanDestination(rows)
		if err != nil {
			rows.Close()
			r.warn("Destinations illisibles : %v", err)
			return
		}
		dests = append(dests, d)
	}
	rows.Close()
	for _, d := range dests {
		res := CopyResult{ID: d.ID, Name: d.Name, Kind: d.Kind, Status: StatusOK}
		removed, err := s.copyTo(ctx, d, file, size, st)
		res.Removed = removed
		if err != nil {
			res.Status, res.Error = StatusFailed, truncate(err.Error(), 500)
			r.warn("Copie vers « %s » en échec : %v", d.Name, err)
		}
		_ = s.recordDestination(ctx, d, err)
		r.dests = append(r.dests, res)
	}
}

func (s *Service) copyTo(ctx context.Context, d storedDestination, file string, size int64, st Settings) (int, error) {
	// Hours for a large archive on a slow link, not forever.
	ctx, cancel := context.WithTimeout(ctx, 6*time.Hour)
	defer cancel()
	t, err := s.open(d)
	if err != nil {
		return 0, err
	}
	defer t.Close()
	f, err := os.Open(file) //nolint:gosec // archive of this run.
	if err != nil {
		return 0, fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()
	name := filepath.Base(file)
	if err := t.Put(ctx, name, f, size); err != nil {
		return 0, err
	}
	if err := s.pinHostKey(ctx, d, t); err != nil {
		return 0, err
	}
	objs, err := t.List(ctx)
	if err != nil {
		return 0, fmt.Errorf("vérification : %w", err)
	}
	var names []string
	ok := false
	for _, o := range objs {
		if o.Name == name {
			ok = o.Size == size
		}
		if _, isArchive := ArchiveTime(o.Name); isArchive {
			names = append(names, o.Name)
		}
	}
	if !ok {
		return 0, errors.New("vérification : l'archive copiée n'a pas la bonne taille")
	}
	removed := 0
	for _, old := range Expired(names, st.KeepDaily, st.KeepMonthly, s.now().Location()) {
		if err := t.Delete(ctx, old); err != nil {
			return removed, fmt.Errorf("conservation : %w", err)
		}
		removed++
	}
	return removed, nil
}

// Expired returns the archives to delete: kept are the newest of each of
// the keepDaily latest days and of each of the keepMonthly latest months.
func Expired(names []string, keepDaily, keepMonthly int, loc *time.Location) []string {
	type arch struct {
		name string
		t    time.Time
	}
	var all []arch
	for _, n := range names {
		if t, ok := ArchiveTime(n); ok {
			all = append(all, arch{n, t.In(loc)})
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.After(all[j].t) })
	days, months := map[string]bool{}, map[string]bool{}
	var out []string
	for i, a := range all {
		keep := i == 0
		if d := a.t.Format("2006-01-02"); !days[d] && len(days) < keepDaily {
			days[d], keep = true, true
		}
		if m := a.t.Format("2006-01"); !months[m] && len(months) < keepMonthly {
			months[m], keep = true, true
		}
		if !keep {
			out = append(out, a.name)
		}
	}
	return out
}

// keepLocal keeps the newest keep_local archives on this server.
func (s *Service) keepLocal(ctx context.Context) {
	st, err := s.Settings(ctx)
	if err != nil {
		return
	}
	ents, err := os.ReadDir(s.archivesDir())
	if err != nil {
		return
	}
	var names []string
	for _, e := range ents {
		if _, ok := ArchiveTime(e.Name()); ok && e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	kept := names
	if len(names) > st.KeepLocal {
		for _, n := range names[st.KeepLocal:] {
			if err := os.Remove(filepath.Join(s.archivesDir(), n)); err != nil {
				s.log.Warn("backups: old local archive not removed", "file", n, "err", err)
			}
		}
		kept = names[:st.KeepLocal]
	}
	if kept == nil {
		kept = []string{}
	}
	_, _ = s.pool.Exec(ctx, `UPDATE backup_runs SET local_present = (file_name = ANY($1)) WHERE local_present OR file_name = ANY($1)`, kept)
	// Leftovers of an interrupted run.
	if ents, err := os.ReadDir(filepath.Join(s.backupsDir(), "staging")); err == nil {
		for _, e := range ents {
			id, err := strconv.ParseInt(e.Name(), 10, 64)
			if err != nil {
				continue
			}
			var running bool
			_ = s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM backup_runs WHERE id = $1 AND status = 'running')`, id).Scan(&running)
			if !running {
				_ = os.RemoveAll(filepath.Join(s.backupsDir(), "staging", e.Name()))
			}
		}
	}
}

// LocalArchive opens a run's archive kept on this server.
func (s *Service) LocalArchive(ctx context.Context, id int64) (*os.File, RunInfo, error) {
	r, err := s.RunByID(ctx, id)
	if err != nil {
		return nil, r, err
	}
	if r.FileName == "" || !r.LocalPresent {
		return nil, r, ErrNoLocalCopy
	}
	if _, ok := ArchiveTime(r.FileName); !ok {
		return nil, r, ErrNoLocalCopy
	}
	f, err := os.Open(filepath.Join(s.archivesDir(), r.FileName)) //nolint:gosec // name checked above.
	if err != nil {
		return nil, r, ErrNoLocalCopy
	}
	return f, r, nil
}

// DiskFree is the free space where archives are made.
func (s *Service) DiskFree() (int64, bool) {
	return diskFree(s.backupsDir())
}
