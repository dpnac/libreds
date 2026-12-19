package backup

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
)

// Restoring: the archive is first read whole and checked (Extract), so
// that nothing is changed from an altered or incomplete archive.

// ParseIdentities reads the private keys of a file: age keys
// (AGE-SECRET-KEY-…) or an unencrypted SSH private key.
func ParseIdentities(data []byte) ([]age.Identity, error) {
	if ids, err := age.ParseIdentities(strings.NewReader(string(data))); err == nil {
		return ids, nil
	}
	if strings.Contains(string(data), "PRIVATE KEY") {
		id, err := agessh.ParseIdentity(data)
		if err != nil {
			return nil, fmt.Errorf("clé SSH : %w (une clé protégée par une phrase de passe doit être déchiffrée avant, avec ssh-keygen -p)", err)
		}
		return []age.Identity{id}, nil
	}
	return nil, errors.New("aucune clé privée age (AGE-SECRET-KEY-…) ni SSH dans ce fichier")
}

// Extract reads and checks an archive, writing its members under dir
// (created 0700): database.dump, files/…, directory/…. It returns the
// manifest and the archive's SHA-256.
func Extract(r io.Reader, ids []age.Identity, dir string) (Manifest, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Manifest{}, "", fmt.Errorf("dossier de travail : %w", err)
	}
	h := sha256.New()
	m, err := ReadArchive(io.TeeReader(r, h), ids, func(e Entry) error {
		if e.Header.Typeflag != tar.TypeReg {
			return nil
		}
		dst := filepath.Join(dir, filepath.FromSlash(path.Clean(e.Header.Name)))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return fmt.Errorf("dossier de travail : %w", err)
		}
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // under the work directory, name checked by ReadArchive.
		if err != nil {
			return fmt.Errorf("dossier de travail : %w", err)
		}
		if _, err := io.Copy(f, e.Body); err != nil {
			_ = f.Close()
			return fmt.Errorf("archive illisible (%s) : %w", e.Header.Name, err)
		}
		return f.Close() //nolint:wrapcheck // close error.
	})
	if err != nil {
		return m, "", err
	}
	// The rest of the stream (age's padding, tar's end) for the hash.
	_, _ = io.Copy(h, r)
	return m, hex.EncodeToString(h.Sum(nil)), nil
}

// Runner runs a PostgreSQL client tool (as the postgres user when the
// restore runs as root).
type Runner func(ctx context.Context, name string, args ...string) (string, error)

// RestoreTest restores a dump into a throwaway database, checks its
// schema version and drops it.
func RestoreTest(ctx context.Context, run Runner, dump string, schema int) (Check, error) {
	c := Check{Name: "restore"}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	name := "libreds_restore_test_" + hex.EncodeToString(b)
	if out, err := run(ctx, "createdb", name); err != nil {
		c.Detail = "createdb : " + firstLine(out, err)
		return c, errors.New(c.Detail)
	}
	defer func() { _, _ = run(context.WithoutCancel(ctx), "dropdb", "--if-exists", name) }()
	if out, err := run(ctx, "pg_restore", "--no-owner", "--no-privileges", "--exit-on-error", "--dbname="+name, dump); err != nil {
		c.Detail = "pg_restore : " + firstLine(out, err)
		return c, errors.New(c.Detail)
	}
	out, err := run(ctx, "psql", "-XAtq", "--dbname="+name, "-c",
		`SELECT schemaname FROM pg_tables WHERE tablename = 'schema_migrations' AND schemaname NOT LIKE 'hydra%' LIMIT 1`)
	sch := strings.TrimSpace(out)
	if err != nil || sch == "" {
		c.Detail = "base restaurée sans table schema_migrations"
		return c, errors.New(c.Detail)
	}
	q := `SELECT coalesce(max(version), 0) || ' ' || (SELECT count(*) FROM pg_tables WHERE schemaname = ` +
		quoteLiteral(sch) + `) FROM ` + pgx.Identifier{sch, "schema_migrations"}.Sanitize()
	out, err = run(ctx, "psql", "-XAtq", "--dbname="+name, "-c", q)
	if err != nil {
		c.Detail = "psql : " + firstLine(out, err)
		return c, errors.New(c.Detail)
	}
	var got, tables int
	if _, err := fmt.Sscanf(strings.TrimSpace(out), "%d %d", &got, &tables); err != nil {
		c.Detail = "réponse inattendue de psql : " + strings.TrimSpace(out)
		return c, errors.New(c.Detail)
	}
	if got != schema {
		c.Detail = fmt.Sprintf("version du schéma restauré %d, %d attendue", got, schema)
		return c, errors.New(c.Detail)
	}
	c.OK = true
	c.Detail = fmt.Sprintf("base restaurée dans une base temporaire : schéma %d, %d tables", got, tables)
	return c, nil
}

func quoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func firstLine(out string, err error) string {
	out = strings.TrimSpace(out)
	if out == "" {
		return err.Error()
	}
	for l := range strings.SplitSeq(out, "\n") {
		if strings.Contains(l, "ERROR") || strings.Contains(l, "error") || strings.Contains(l, "FATAL") {
			return strings.TrimSpace(l)
		}
	}
	return strings.TrimSpace(strings.SplitN(out, "\n", 2)[0])
}

// RecordRestoreTest marks the run whose archive has this SHA-256 as
// restored successfully; it returns the run (0 when the archive is not
// one of this console's).
func RecordRestoreTest(ctx context.Context, pool *pgxpool.Pool, sha string, by string) (int64, error) {
	var id int64
	err := db.InTx(ctx, pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE backup_runs SET restore_tested_at = now(), restore_tested_by = $2
WHERE sha256 = $1 AND sha256 <> '' RETURNING id`, sha, by).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("record restore test: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "backup.restore_test", TargetType: "backup",
			TargetID: strconv.FormatInt(id, 10), Details: map[string]any{"by": by}})
	})
	return id, err //nolint:wrapcheck // wrapped inside.
}

// LocalDatabase tells whether a database URL is on this host (restored
// by the postgres user), and returns its name and owner.
func LocalDatabase(dbURL string) (name, owner string, local bool, err error) {
	cfg, err := pgx.ParseConfig(dbURL)
	if err != nil {
		return "", "", false, fmt.Errorf("adresse de la base : %w", err)
	}
	h := cfg.Host
	local = strings.HasPrefix(h, "/") || h == "localhost" || h == "127.0.0.1" || h == "::1"
	owner = cfg.User
	if u, perr := url.Parse(dbURL); perr == nil {
		if strings.HasPrefix(u.Query().Get("host"), "/") {
			local = true
		}
		// Without a user, the service connects as its system user.
		if u.User == nil || u.User.Username() == "" {
			owner = "libreds"
		}
	}
	return cfg.Database, owner, local, nil
}

// RestoreDatabase replaces a local database with the dump: dropped,
// created again for its owner, restored with the owner's role.
func RestoreDatabase(ctx context.Context, run Runner, name, owner, dump string) error {
	if out, err := run(ctx, "dropdb", "--if-exists", "--force", name); err != nil {
		return fmt.Errorf("dropdb : %s", firstLine(out, err))
	}
	if out, err := run(ctx, "createdb", "--owner="+owner, name); err != nil {
		return fmt.Errorf("createdb : %s", firstLine(out, err))
	}
	if out, err := run(ctx, "pg_restore", "--no-owner", "--no-privileges", "--exit-on-error", "--role="+owner, "--dbname="+name, dump); err != nil {
		return fmt.Errorf("pg_restore : %s", firstLine(out, err))
	}
	return nil
}

// RestoreFiles puts the files of an extracted archive back in place, with
// their mode and owner. Only paths under the manifest's configuration
// and state directories are written; files added since are kept.
func RestoreFiles(m Manifest, dir string) ([]string, error) {
	roots := []string{}
	for _, r := range []string{m.ConfigDir, m.DataDir} {
		if r = filepath.Clean(r); r != "" && r != "." && r != "/" && filepath.IsAbs(r) {
			roots = append(roots, r)
		}
	}
	allowed := func(p string) bool {
		p = filepath.Clean(p)
		for _, r := range roots {
			if p == r || strings.HasPrefix(p, r+string(filepath.Separator)) {
				return true
			}
		}
		return false
	}
	var warnings []string
	owner := func(p string, e FileEntry) {
		uid, gid := -1, -1
		if e.Owner != "" {
			if u, err := user.Lookup(e.Owner); err == nil {
				uid, _ = strconv.Atoi(u.Uid)
			} else {
				warnings = append(warnings, fmt.Sprintf("%s : utilisateur %s inconnu", p, e.Owner))
			}
		}
		if e.Group != "" {
			if g, err := user.LookupGroup(e.Group); err == nil {
				gid, _ = strconv.Atoi(g.Gid)
			} else {
				warnings = append(warnings, fmt.Sprintf("%s : groupe %s inconnu", p, e.Group))
			}
		}
		if (uid >= 0 || gid >= 0) && os.Geteuid() == 0 {
			if err := os.Lchown(p, uid, gid); err != nil {
				warnings = append(warnings, fmt.Sprintf("%s : %v", p, err))
			}
		}
	}
	mode := func(e FileEntry) os.FileMode {
		v, err := strconv.ParseUint(e.Mode, 8, 32)
		if err != nil {
			return 0o600
		}
		return os.FileMode(v) & os.ModePerm
	}
	for _, e := range m.Files {
		if !allowed(e.Path) {
			return warnings, fmt.Errorf("archive : chemin hors des dossiers de LibreDS refusé (%s)", e.Path)
		}
	}
	// Directories first, then files and links.
	for _, e := range m.Files {
		if !e.Dir {
			continue
		}
		if err := os.MkdirAll(e.Path, 0o700); err != nil {
			return warnings, fmt.Errorf("%s : %w", e.Path, err)
		}
		if err := os.Chmod(e.Path, mode(e)); err != nil {
			return warnings, fmt.Errorf("%s : %w", e.Path, err)
		}
		owner(e.Path, e)
	}
	for _, e := range m.Files {
		switch {
		case e.Dir:
		case e.Link != "":
			if cur, err := os.Readlink(e.Path); err == nil && cur == e.Link {
				continue
			}
			_ = os.Remove(e.Path)
			if err := os.Symlink(e.Link, e.Path); err != nil {
				return warnings, fmt.Errorf("%s : %w", e.Path, err)
			}
			owner(e.Path, e)
		default:
			src := filepath.Join(dir, strings.TrimSuffix(filesPrefix, "/"), filepath.FromSlash(strings.TrimPrefix(e.Path, "/")))
			if err := replaceFile(src, e.Path, mode(e)); err != nil {
				return warnings, err
			}
			owner(e.Path, e)
		}
	}
	return warnings, nil
}

// replaceFile copies src over dst through a temporary file in dst's
// directory (never following a link at dst).
func replaceFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src) //nolint:gosec // extracted file under the work directory.
	if err != nil {
		return fmt.Errorf("%s : %w", dst, err)
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return fmt.Errorf("%s : %w", dst, err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".libreds-restore-*")
	if err != nil {
		return fmt.Errorf("%s : %w", dst, err)
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%s : %w", dst, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%s : %w", dst, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("%s : %w", dst, err)
	}
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return fmt.Errorf("%s : %w", dst, err)
	}
	return nil
}

// SafetyCopy writes an unencrypted archive of the current state (the
// database dumped by dumpDB, the configuration and state directories) to
// path, readable by root only: a restore can be undone with it.
func SafetyCopy(path string, paths Paths, dumpDB func(file string) error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("copie de sécurité : %w", err)
	}
	dump := filepath.Join(dir, ".database.dump")
	defer os.Remove(dump)
	if err := dumpDB(dump); err != nil {
		return fmt.Errorf("copie de sécurité de la base : %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // path chosen by the caller.
	if err != nil {
		return fmt.Errorf("copie de sécurité : %w", err)
	}
	host, _ := os.Hostname()
	aw := &archiveWriter{tw: tar.NewWriter(f), m: Manifest{Format: FormatVersion, Product: "libreds", Host: host,
		ConfigDir: paths.ConfigDir, DataDir: paths.DataDir}}
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("copie de sécurité : %w", err)
	}
	if aw.m.Database, err = aw.addFile(DatabaseName, dump); err != nil {
		return fail(err)
	}
	if paths.ConfigDir != "" {
		if err := aw.addTree(paths.ConfigDir, nil); err != nil {
			return fail(err)
		}
	}
	if err := aw.addTree(paths.DataDir, []string{filepath.Join(paths.DataDir, "backups")}); err != nil {
		return fail(err)
	}
	if err := aw.finish(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		return fail(err)
	}
	return nil
}
