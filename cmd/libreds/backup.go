package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/backup"
	"github.com/dpnac/libreds/internal/db"
)

const backupUsage = `Usage: libreds backup <action> [flags] ARCHIVE

Actions:
  verify   decrypt and check an archive (every part against its manifest);
           with -restore-test (root), restore its database into a
           throwaway database and record the test in the console
  restore  put an archive back on this server (root, service stopped):
           a safety copy of the current state first, then the database,
           the files of /etc/libreds and /var/lib/libreds, the migrations

Flags:
  -identity FILE   private key: age (AGE-SECRET-KEY-…) or unencrypted SSH key
  -config FILE     configuration (default /etc/libreds/libreds.yaml)
  -work-dir DIR    where the archive is unpacked while checked (default /var/tmp)
`

func runBackup(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, backupUsage)
		return errors.New("missing action")
	}
	switch args[0] {
	case "verify":
		return backupVerify(ctx, args[1:])
	case "restore":
		return backupRestore(ctx, args[1:])
	case "record-test":
		return backupRecordTest(ctx, args[1:])
	case "help", "-h", "--help":
		fmt.Print(backupUsage)
		return nil
	}
	fmt.Fprint(os.Stderr, backupUsage)
	return fmt.Errorf("unknown action %q", args[0])
}

// openArchive reads the identity file and opens the archive.
func openArchive(identity, archive string) (*os.File, []age.Identity, error) {
	var ids []age.Identity
	if identity != "" {
		data, err := os.ReadFile(identity) //nolint:gosec // file named by the administrator.
		if err != nil {
			return nil, nil, fmt.Errorf("clé privée : %w", err)
		}
		if ids, err = backup.ParseIdentities(data); err != nil {
			return nil, nil, err
		}
	}
	f, err := os.Open(archive) //nolint:gosec // file named by the administrator.
	if err != nil {
		return nil, nil, fmt.Errorf("archive : %w", err)
	}
	return f, ids, nil
}

func printManifest(m backup.Manifest, sum string) {
	fmt.Printf("Archive vérifiée : toutes les parties correspondent au manifeste.\n")
	fmt.Printf("  créée le      %s sur %s (LibreDS %s, schéma %d)\n", m.CreatedAt.Local().Format("02/01/2006 15:04"), m.Host, m.Version, m.SchemaVersion)
	fmt.Printf("  base          %s\n", humanBytes(m.Database.Size))
	fmt.Printf("  fichiers      %d (%s, %s)\n", len(m.Files), m.ConfigDir, m.DataDir)
	if m.Directory != nil {
		fmt.Printf("  annuaire      %s (%s)\n", m.Directory.Controller, humanBytes(m.Directory.Size))
	} else {
		fmt.Printf("  annuaire      absent\n")
	}
	fmt.Printf("  SHA-256       %s\n", sum)
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d o", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %co", float64(n)/float64(div), "KMGTPE"[exp])
}

// postgresRunner runs the PostgreSQL tools as the postgres user when this
// runs as root, as the current user otherwise.
func postgresRunner() backup.Runner {
	return func(ctx context.Context, name string, args ...string) (string, error) {
		cmd := asPostgres(ctx, name, args...)
		out, err := cmd.CombinedOutput()
		return string(out), err //nolint:wrapcheck // the caller adds the output.
	}
}

func asPostgres(ctx context.Context, name string, args ...string) *exec.Cmd {
	if os.Geteuid() == 0 {
		if _, err := user.Lookup("postgres"); err == nil {
			return exec.CommandContext(ctx, "runuser", append([]string{"-u", "postgres", "--", name}, args...)...) //nolint:gosec // fixed tools.
		}
	}
	return exec.CommandContext(ctx, name, args...) //nolint:gosec // fixed tools.
}

func invokerName() string {
	if inv := os.Getenv("LIBREDS_INVOKER"); inv != "" {
		return inv
	}
	if su := os.Getenv("SUDO_USER"); su != "" {
		return su + " (sudo)"
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "unknown"
}

func backupVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("backup verify", flag.ExitOnError)
	cfgPath := configFlag(fs)
	identity := fs.String("identity", "", "private key (age or SSH)")
	restoreTest := fs.Bool("restore-test", false, "restore the database into a throwaway database (root)")
	workDir := fs.String("work-dir", "/var/tmp", "where the archive is unpacked")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: libreds backup verify -identity FILE [-restore-test] ARCHIVE")
	}
	if *restoreTest && os.Geteuid() != 0 {
		return errors.New("-restore-test crée une base temporaire : lancez la commande en root (sudo)")
	}
	f, ids, err := openArchive(*identity, fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()
	work, err := os.MkdirTemp(*workDir, "libreds-verify-")
	if err != nil {
		return fmt.Errorf("dossier de travail : %w", err)
	}
	defer os.RemoveAll(work)
	m, sum, err := backup.Extract(f, ids, work)
	if err != nil {
		return err //nolint:wrapcheck // French message for the administrator.
	}
	printManifest(m, sum)
	if !*restoreTest {
		return nil
	}
	dump, done, err := postgresDump(filepath.Join(work, backup.DatabaseName))
	if err != nil {
		return err
	}
	defer done()
	c, err := backup.RestoreTest(ctx, postgresRunner(), dump, m.SchemaVersion)
	if err != nil {
		return fmt.Errorf("test de restauration en échec : %w", err)
	}
	fmt.Println("Test de restauration réussi :", c.Detail)
	return recordTest(ctx, *cfgPath, sum)
}

// recordTest marks the run in the console (as the libreds user).
func recordTest(ctx context.Context, cfgPath, sum string) error {
	args := []string{"backup", "record-test", "-sha256", sum, "-by", invokerName()}
	if cfgPath != "" {
		args = append(args, "-config", cfgPath)
	}
	if os.Geteuid() == 0 {
		if _, err := user.Lookup("libreds"); err == nil {
			self, err := os.Executable()
			if err != nil {
				return fmt.Errorf("record the test: %w", err)
			}
			cmd := exec.CommandContext(ctx, "runuser", append([]string{"-u", "libreds", "--", self}, args...)...) //nolint:gosec // ourselves.
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("test réussi mais non enregistré dans la console : %w", err)
			}
			return nil
		}
	}
	return backupRecordTest(ctx, args[2:])
}

func backupRecordTest(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("backup record-test", flag.ExitOnError)
	cfgPath := configFlag(fs)
	sum := fs.String("sha256", "", "SHA-256 of the archive")
	by := fs.String("by", "", "who ran the test")
	_ = fs.Parse(args)
	e, err := load(ctx, *cfgPath, true)
	if err != nil {
		return err
	}
	defer e.close()
	ctx = audit.WithActor(ctx, cliActor())
	id, err := backup.RecordRestoreTest(ctx, e.pool, *sum, *by)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if id == 0 {
		fmt.Println("Cette archive n'a pas été faite par cette console : le test n'est pas enregistré.")
		return nil
	}
	fmt.Printf("Test enregistré pour la sauvegarde n°%d (colonne « Restauration testée » de la console).\n", id)
	return nil
}

func backupRestore(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("backup restore", flag.ExitOnError)
	cfgPath := configFlag(fs)
	identity := fs.String("identity", "", "private key (age or SSH)")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: libreds backup restore -identity FILE ARCHIVE")
	}
	if os.Geteuid() != 0 {
		return errors.New("la restauration remplace la base et les fichiers de LibreDS : lancez la commande en root (sudo)")
	}
	if err := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "libreds").Run(); err == nil {
		return errors.New("le service tourne encore : arrêtez-le d'abord (systemctl stop libreds)")
	}
	e, err := load(ctx, *cfgPath, false)
	if err != nil {
		return err
	}
	f, ids, err := openArchive(*identity, fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()

	stamp := time.Now().UTC().Format("20060102T150405Z")
	base := filepath.Join(e.cfg.DataDir, "backups")
	work := filepath.Join(base, "restore-"+stamp)
	fmt.Println("Lecture et vérification de l'archive…")
	m, sum, err := backup.Extract(f, ids, work)
	if err != nil {
		_ = os.RemoveAll(work)
		return err //nolint:wrapcheck // French message for the administrator.
	}
	keepWork := false
	defer func() {
		if !keepWork {
			_ = os.RemoveAll(work)
		}
	}()
	printManifest(m, sum)
	if filepath.Clean(m.DataDir) != filepath.Clean(e.cfg.DataDir) {
		return fmt.Errorf("l'archive vient d'un serveur dont les données sont dans %s, pas %s", m.DataDir, e.cfg.DataDir)
	}
	name, owner, local, err := backup.LocalDatabase(e.cfg.Database.URL)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if !*yes {
		fmt.Printf("\nLa base %s et les fichiers de %s et %s vont être remplacés par ceux de l'archive.\n", name, m.ConfigDir, m.DataDir)
		fmt.Print("Tapez RESTAURER pour continuer : ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "RESTAURER" {
			return errors.New("restauration annulée")
		}
	}

	safety := filepath.Join(base, "safety", "avant-restauration-"+stamp+".tar")
	fmt.Println("Copie de sécurité de l'état actuel :", safety)
	confDir := ""
	if *cfgPath != "" {
		confDir = filepath.Dir(*cfgPath)
	}
	err = backup.SafetyCopy(safety, backup.Paths{DataDir: e.cfg.DataDir, ConfigDir: confDir}, func(file string) error {
		if !local {
			return db.Dump(ctx, "pg_dump", e.cfg.Database.URL, file) //nolint:wrapcheck // already wrapped.
		}
		out, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // under the backups directory.
		if err != nil {
			return err //nolint:wrapcheck // wrapped by SafetyCopy.
		}
		defer out.Close()
		cmd := asPostgres(ctx, "pg_dump", "--format=custom", "--no-owner", "--dbname="+name)
		cmd.Stdout = out
		var stderr strings.Builder
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("pg_dump : %w : %s", err, strings.TrimSpace(stderr.String()))
		}
		return nil
	})
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}

	fmt.Println("Restauration de la base…")
	dump := filepath.Join(work, backup.DatabaseName)
	if local {
		pgDump, done, err := postgresDump(dump)
		if err != nil {
			return err
		}
		err = backup.RestoreDatabase(ctx, postgresRunner(), name, owner, pgDump)
		done()
		if err != nil {
			return fmt.Errorf("%w (état précédent : %s)", err, safety)
		}
	} else {
		cmd := exec.CommandContext(ctx, "pg_restore", "--clean", "--if-exists", "--no-owner", "--no-privileges", "--exit-on-error", "--dbname="+e.cfg.Database.URL, dump) //nolint:gosec // fixed tool.
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("pg_restore : %w : %s (état précédent : %s)", err, strings.TrimSpace(string(out)), safety)
		}
	}
	fmt.Println("Restauration des fichiers…")
	warnings, err := backup.RestoreFiles(m, work)
	for _, w := range warnings {
		fmt.Println("  attention :", w)
	}
	if err != nil {
		return fmt.Errorf("%w (état précédent : %s)", err, safety)
	}
	fmt.Println("Migrations de la base…")
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("migrations: %w", err)
	}
	margs := []string{"migrate"}
	if *cfgPath != "" {
		margs = append(margs, "-config", *cfgPath)
	}
	cmd := exec.CommandContext(ctx, self, margs...) //nolint:gosec // ourselves.
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("migrations : %w", err)
	}

	if m.Directory != nil {
		keepWork = true
		file := filepath.Join(work, "directory", m.Directory.Controller+".tar.bz2")
		for _, p := range []string{backup.DatabaseName, "files"} {
			_ = os.RemoveAll(filepath.Join(work, p))
		}
		fmt.Printf("\nAnnuaire : la sauvegarde de %s est dans\n  %s\n", m.Directory.Controller, file)
		fmt.Println("Pour reconstruire un contrôleur à partir de celle-ci (voir docs/sauvegarde.md) :")
		fmt.Printf("  samba-tool domain backup restore --backup-file=%s --newservername=NOUVEAU-NOM --targetdir=/var/lib/samba-restore\n", file)
	}
	fmt.Println("\nRestauration terminée. Démarrez le service : systemctl start libreds")
	fmt.Println("Copie de l'état précédent :", safety)
	return nil
}

// postgresDump returns a copy of the dump that only the postgres user, which
// runs pg_restore when this runs as root, can read: the work directories
// are under directories postgres cannot enter (/var/lib/libreds is 0750).
// done removes the copy.
func postgresDump(dump string) (string, func(), error) {
	if os.Geteuid() != 0 {
		return dump, func() {}, nil
	}
	u, err := user.Lookup("postgres")
	if err != nil {
		return dump, func() {}, nil //nolint:nilerr // no postgres user: the tools run as root.
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return "", nil, fmt.Errorf("utilisateur postgres : identifiants %s:%s illisibles", u.Uid, u.Gid)
	}
	dir, err := os.MkdirTemp(tempBase(), "libreds-pg-")
	if err != nil {
		return "", nil, fmt.Errorf("copie de l'export : %w", err)
	}
	done := func() { _ = os.RemoveAll(dir) }
	// Traversable, not listable: postgres opens the one file it owns.
	if err := os.Chmod(dir, 0o711); err != nil { //nolint:gosec // see above.
		done()
		return "", nil, fmt.Errorf("copie de l'export : %w", err)
	}
	dst := filepath.Join(dir, backup.DatabaseName)
	if err := copyPrivate(dump, dst, uid, gid); err != nil {
		done()
		return "", nil, fmt.Errorf("copie de l'export : %w", err)
	}
	return dst, done, nil
}

// tempBase prefers /var/tmp, on disk, to /tmp, often in memory.
func tempBase() string {
	if st, err := os.Stat("/var/tmp"); err == nil && st.IsDir() {
		return "/var/tmp"
	}
	return os.TempDir()
}

func copyPrivate(src, dst string, uid, gid int) error {
	in, err := os.Open(src) //nolint:gosec // extracted by this command.
	if err != nil {
		return err //nolint:wrapcheck // wrapped by the caller.
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // fresh directory.
	if err != nil {
		return err //nolint:wrapcheck // wrapped by the caller.
	}
	if err := out.Chown(uid, gid); err != nil {
		_ = out.Close()
		return err //nolint:wrapcheck // wrapped by the caller.
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err //nolint:wrapcheck // wrapped by the caller.
	}
	return out.Close() //nolint:wrapcheck // wrapped by the caller.
}
