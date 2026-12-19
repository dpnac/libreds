package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// migrationLockID is the pg_advisory_lock key that serialises migrators.
const migrationLockID = 0x4c69627265445301 // "LibreDS\x01"

var migrationName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

// Migration is one embedded schema change.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

// Migrations returns the embedded migrations in version order.
func Migrations() ([]Migration, error) {
	return loadMigrations(migrationFiles, "migrations")
}

func loadMigrations(fsys fs.FS, dir string) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("read migrations: %w", err)
	}
	var out []Migration
	seen := map[int]string{}
	for _, e := range entries {
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("migration file %q does not match NNNN_name.sql", e.Name())
		}
		v, _ := strconv.Atoi(m[1])
		if prev, dup := seen[v]; dup {
			return nil, fmt.Errorf("migrations %q and %q share version %d", prev, e.Name(), v)
		}
		seen[v] = e.Name()
		body, err := fs.ReadFile(fsys, dir+"/"+e.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", e.Name(), err)
		}
		out = append(out, Migration{Version: v, Name: m[2], SQL: string(body)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

// Status describes the migration state of a database.
type Status struct {
	Applied []int
	Pending []Migration
}

const createMigrationsTable = `CREATE TABLE IF NOT EXISTS schema_migrations (
    version    integer PRIMARY KEY,
    name       text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
)`

// GetStatus compares the embedded migrations with the database.
func GetStatus(ctx context.Context, pool *pgxpool.Pool) (Status, error) {
	all, err := Migrations()
	if err != nil {
		return Status{}, err
	}
	applied, err := appliedVersions(ctx, pool)
	if err != nil {
		return Status{}, err
	}
	return diff(all, applied)
}

func diff(all []Migration, applied []int) (Status, error) {
	known := map[int]bool{}
	for _, m := range all {
		known[m.Version] = true
	}
	done := map[int]bool{}
	for _, v := range applied {
		if !known[v] {
			return Status{}, fmt.Errorf("database has migration %d that this binary does not know: refusing to run an older LibreDS against a newer schema", v)
		}
		done[v] = true
	}
	st := Status{Applied: applied}
	for _, m := range all {
		if !done[m.Version] {
			st.Pending = append(st.Pending, m)
		}
	}
	return st, nil
}

func appliedVersions(ctx context.Context, q Querier) ([]int, error) {
	var exists bool
	if err := q.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return nil, fmt.Errorf("check schema_migrations: %w", err)
	}
	if !exists {
		return nil, nil
	}
	rows, err := q.Query(ctx, `SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("list applied migrations: %w", err)
	}
	versions, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		return nil, fmt.Errorf("list applied migrations: %w", err)
	}
	return versions, nil
}

// Migrate applies every pending migration, each in its own transaction,
// while holding an advisory lock so that concurrent starts are safe.
func Migrate(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) (int, error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return 0, fmt.Errorf("acquire connection: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, int64(migrationLockID)); err != nil {
		return 0, fmt.Errorf("take migration lock: %w", err)
	}
	defer func() {
		_, _ = conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, int64(migrationLockID))
	}()

	if _, err := conn.Exec(ctx, createMigrationsTable); err != nil {
		return 0, fmt.Errorf("create schema_migrations: %w", err)
	}
	all, err := Migrations()
	if err != nil {
		return 0, err
	}
	applied, err := appliedVersions(ctx, conn)
	if err != nil {
		return 0, err
	}
	st, err := diff(all, applied)
	if err != nil {
		return 0, err
	}
	for _, m := range st.Pending {
		start := time.Now()
		tx, err := conn.Begin(ctx)
		if err != nil {
			return 0, fmt.Errorf("begin migration %04d: %w", m.Version, err)
		}
		if _, err := tx.Exec(ctx, m.SQL); err != nil {
			_ = tx.Rollback(ctx)
			return 0, fmt.Errorf("apply migration %04d_%s: %w", m.Version, m.Name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, m.Version, m.Name); err != nil {
			_ = tx.Rollback(ctx)
			return 0, fmt.Errorf("record migration %04d: %w", m.Version, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return 0, fmt.Errorf("commit migration %04d: %w", m.Version, err)
		}
		log.Info("migration applied", "version", m.Version, "name", m.Name, "duration", time.Since(start))
	}
	return len(st.Pending), nil
}

// Backup writes a pg_dump custom-format archive of the database into dir
// and returns its path. The connection password, if any, is passed through
// the environment rather than the command line.
func Backup(ctx context.Context, url, dir, label string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create backup directory: %w", err)
	}
	name := fmt.Sprintf("libreds-%s-%s.dump", label, time.Now().UTC().Format("20060102T150405Z"))
	path := filepath.Join(dir, name)
	if err := Dump(ctx, "pg_dump", url, path); err != nil {
		return "", err
	}
	return path, nil
}

// Dump writes a pg_dump custom-format archive of the database to path
// (mode 0600) with the pg_dump binary given and extra arguments.
func Dump(ctx context.Context, pgDump, url, path string, extra ...string) error {
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		return fmt.Errorf("parse database url: %w", err)
	}
	args := []string{
		"--format=custom", "--no-owner",
		"--host=" + cfg.Host, "--port=" + strconv.Itoa(int(cfg.Port)),
		"--username=" + cfg.User, "--dbname=" + cfg.Database,
		"--file=" + path,
	}
	args = append(args, extra...)
	// The file is created by pg_dump: make it private from the start.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // path chosen by the caller.
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	_ = f.Close()
	cmd := exec.CommandContext(ctx, pgDump, args...) //nolint:gosec // fixed binary, arguments are not passed to a shell.
	cmd.Env = append(os.Environ(), "PGPASSWORD="+cfg.Password)
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.Remove(path)
		var ee *exec.Error
		if errors.As(err, &ee) {
			return fmt.Errorf("pg_dump not found (install postgresql-client): %w", err)
		}
		return fmt.Errorf("pg_dump failed: %w: %s", err, out)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("restrict backup permissions: %w", err)
	}
	return nil
}
