package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ssh"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/testdb"
)

func TestExpired(t *testing.T) {
	loc := time.UTC
	var names []string
	// Two archives a day for 100 days.
	start := time.Date(2026, 1, 1, 2, 30, 0, 0, loc)
	for d := range 100 {
		for _, h := range []int{0, 12} {
			names = append(names, ArchiveName(start.AddDate(0, 0, d).Add(time.Duration(h)*time.Hour)))
		}
	}
	names = append(names, "autre-fichier.txt")
	del := Expired(names, 7, 3, loc)
	kept := map[string]bool{}
	for _, n := range names {
		if _, ok := ArchiveTime(n); ok && !slices.Contains(del, n) {
			kept[n] = true
		}
	}
	if slices.Contains(del, "autre-fichier.txt") {
		t.Fatal("a foreign file would be deleted")
	}
	// 7 days (the newest of each) + the newest of 2 older months (the
	// current month is already one of the 3).
	if len(kept) != 9 {
		t.Fatalf("kept %d archives: %v", len(kept), kept)
	}
	newest := ArchiveName(start.AddDate(0, 0, 99).Add(12 * time.Hour))
	if !kept[newest] {
		t.Fatal("the newest archive is not kept")
	}
	if !kept[ArchiveName(time.Date(2026, 2, 28, 14, 30, 0, 0, loc))] || !kept[ArchiveName(time.Date(2026, 3, 31, 14, 30, 0, 0, loc))] {
		t.Fatalf("monthly archives missing: %v", kept)
	}
	if len(Expired([]string{newest}, 1, 0, loc)) != 0 {
		t.Fatal("the only archive would be deleted")
	}
}

func TestDue(t *testing.T) {
	loc := time.UTC
	at := func(h, m int) time.Time { return time.Date(2026, 5, 10, h, m, 0, 0, loc) }
	yesterday := at(2, 31).AddDate(0, 0, -1)
	today := at(2, 31)
	for _, c := range []struct {
		now  time.Time
		last *time.Time
		want bool
	}{
		{at(2, 29), &yesterday, false},
		{at(2, 30), &yesterday, true},
		{at(9, 0), &yesterday, true}, // caught up after a stop
		{at(9, 0), &today, false},
		{at(2, 35), nil, true},
		{at(9, 0), nil, false}, // first setting: not before the next slot
	} {
		if got := due(c.now, "02:30", c.last); got != c.want {
			t.Errorf("due(%v, last %v) = %v", c.now, c.last, got)
		}
	}
	if n := nextRun(at(3, 0), "02:30"); !n.Equal(at(2, 30).AddDate(0, 0, 1)) {
		t.Errorf("nextRun = %v", n)
	}
}

type env struct {
	t     *testing.T
	pool  *pgxpool.Pool
	s     *Service
	ctx   context.Context
	data  string
	conf  string
	id    *age.X25519Identity
	key   []byte
	dests string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := testdb.New(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	box, err := secretbox.New(key)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	e := &env{t: t, pool: pool, ctx: audit.WithActor(context.Background(), audit.Actor{Name: "admin.test"}),
		data: filepath.Join(root, "var", "lib", "libreds"), conf: filepath.Join(root, "etc", "libreds"), key: key,
		dests: filepath.Join(root, "mnt", "nas")}
	for _, d := range []string{filepath.Join(e.data, "tls"), filepath.Join(e.data, "backups"), filepath.Join(e.data, "hydra"), e.conf, e.dests} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, content string) {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(e.data, "master.key"), string(key))
	write(filepath.Join(e.data, "tls", "ca.crt"), "-----BEGIN CERTIFICATE-----\nfictif\n-----END CERTIFICATE-----\n")
	write(filepath.Join(e.data, "backups", "libreds-pre-migration.dump"), "ancienne sauvegarde")
	write(filepath.Join(e.data, "hydra", "hydra.yaml"), "runtime")
	write(filepath.Join(e.conf, "libreds.yaml"), "database:\n  url: postgres://example.test/libreds\n")
	if err := os.Symlink("ca.crt", filepath.Join(e.data, "tls", "current.crt")); err != nil {
		t.Fatal(err)
	}
	var schema string
	if err := pool.QueryRow(context.Background(), `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	e.s = New(pool, box, Paths{DataDir: e.data, ConfigDir: e.conf, DatabaseURL: os.Getenv("LIBREDS_TEST_DATABASE_URL")},
		slog.New(slog.DiscardHandler))
	e.s.Version = "0.10.0-test"
	e.s.DumpArgs = []string{"--schema=" + schema}
	e.s.TestFolderRoots = []string{filepath.Join(root, "mnt")}
	e.s.DirectoryWait = 20 * time.Second
	if e.id, err = age.GenerateX25519Identity(); err != nil { //nolint:staticcheck // age-keygen's default key type.
		t.Fatal(err)
	}
	return e
}

func ptr[T any](v T) *T { return &v }

func TestSettings(t *testing.T) {
	e := newEnv(t)
	st, err := e.s.Settings(e.ctx)
	if err != nil || st.Enabled || st.Configured || st.ScheduleTime != "02:30" || st.KeepDaily != 14 {
		t.Fatalf("defaults = %+v, %v", st, err)
	}
	var fe FieldErrors
	if _, err := e.s.UpdateSettings(e.ctx, SettingsInput{Enabled: ptr(true)}); !errors.As(err, &fe) || fe["recipients"] != "required" {
		t.Fatalf("enabled without key: %v", err)
	}
	if _, err := e.s.UpdateSettings(e.ctx, SettingsInput{Recipients: ptr([]string{"ssh-mldsa87-p384@openssh.com AAAAB3NzaC1tbGRzYQ=="})}); !errors.As(err, &fe) || fe["recipients"] != "post_quantum" {
		t.Fatalf("post-quantum SSH key: %v", err)
	}
	if _, err := e.s.UpdateSettings(e.ctx, SettingsInput{Recipients: ptr([]string{"ecdsa-sha2-nistp384 AAAAE2VjZHNh"})}); !errors.As(err, &fe) || fe["recipients"] != "ssh_type" {
		t.Fatalf("ECDSA key: %v", err)
	}
	if _, err := e.s.UpdateSettings(e.ctx, SettingsInput{Recipients: ptr([]string{"AGE-SECRET-KEY-1ABC"})}); !errors.As(err, &fe) || fe["recipients"] != "invalid" {
		t.Fatalf("private key as recipient: %v", err)
	}
	if _, err := e.s.UpdateSettings(e.ctx, SettingsInput{ScheduleTime: ptr("25:00"), KeepDaily: ptr(0), KeepLocal: ptr(99)}); !errors.As(err, &fe) ||
		fe["schedule_time"] != "invalid" || fe["keep_daily"] != "out_of_range" || fe["keep_local"] != "out_of_range" {
		t.Fatalf("ranges: %v", err)
	}
	_, sshPub, _ := newSSHKey("admin")
	st, err = e.s.UpdateSettings(e.ctx, SettingsInput{Enabled: ptr(true), ScheduleTime: ptr("23:45"),
		Recipients: ptr([]string{"  " + e.id.Recipient().String() + "  ", sshPub, e.id.Recipient().String()})})
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(sshPub)
	if !st.Configured || st.NextRun == nil || len(st.Recipients) != 2 || st.Recipients[1] != f[0]+" "+f[1] {
		t.Fatalf("settings = %+v", st)
	}
	var n int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM audit_events WHERE action = 'backup.settings'`).Scan(&n)
	if n != 1 {
		t.Fatalf("audit entries = %d", n)
	}
}

func TestDestinations(t *testing.T) {
	e := newEnv(t)
	var fe FieldErrors
	_, err := e.s.CreateDestination(e.ctx, DestinationInput{Name: ptr("NAS"), Kind: KindFolder, Config: &Config{Path: "/etc/libreds"}})
	if !errors.As(err, &fe) || fe["config.path"] != "not_allowed" {
		t.Fatalf("folder outside the roots: %v", err)
	}
	_, err = e.s.CreateDestination(e.ctx, DestinationInput{Name: ptr("S3"), Kind: KindS3, Config: &Config{Endpoint: "s3.example.test", Bucket: "B!", AccessKey: ""}})
	if !errors.As(err, &fe) || fe["config.bucket"] != "invalid" || fe["config.access_key"] != "required" || fe["secret_key"] != "required" {
		t.Fatalf("s3: %v", err)
	}
	_, err = e.s.CreateDestination(e.ctx, DestinationInput{Name: ptr("DAV"), Kind: KindWebDAV, Config: &Config{URL: "http://nas.example.test/dav"}})
	if !errors.As(err, &fe) || fe["config.url"] != "https_required" {
		t.Fatalf("webdav http: %v", err)
	}

	folder, err := e.s.CreateDestination(e.ctx, DestinationInput{Name: ptr("NAS"), Kind: KindFolder, Config: &Config{Path: e.dests}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.CreateDestination(e.ctx, DestinationInput{Name: ptr("NAS"), Kind: KindFolder, Config: &Config{Path: e.dests}}); !errors.As(err, &fe) || fe["name"] != "taken" {
		t.Fatalf("duplicate name: %v", err)
	}
	if d, err := e.s.TestDestination(e.ctx, folder.ID); err != nil || d.Status != StatusOK {
		t.Fatalf("test folder: %+v, %v", d, err)
	}

	// SFTP with LibreDS's key: the public key is given, the server's key
	// pinned at the first test, a changed key refused.
	sftpD, err := e.s.CreateDestination(e.ctx, DestinationInput{Name: ptr("Serveur SFTP"), Kind: KindSFTP,
		Config: &Config{Host: "127.0.0.1", Username: "sauvegarde", Path: "archives"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sftpD.Config.PublicKey, "ssh-ed25519 ") || sftpD.Config.Port != 22 || !sftpD.SecretSet {
		t.Fatalf("sftp = %+v", sftpD)
	}
	k, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(sftpD.Config.PublicKey))
	srv := startSFTP(t, "", k)
	host, port := hostPort(t, srv.addr)
	sftpD, err = e.s.UpdateDestination(e.ctx, sftpD.ID, DestinationInput{Config: &Config{Host: host, Port: port, Username: "sauvegarde", Auth: "key", Path: "archives"}})
	if err != nil || sftpD.Config.PublicKey == "" {
		t.Fatalf("update sftp: %+v, %v", sftpD, err)
	}
	if d, err := e.s.TestDestination(e.ctx, sftpD.ID); err != nil || d.Status != StatusOK || d.Config.HostKey != srv.hostFP {
		t.Fatalf("test sftp: %+v, %v", d, err)
	}
	other := startSFTP(t, "", k)
	host2, port2 := hostPort(t, other.addr)
	if _, err := e.s.UpdateDestination(e.ctx, sftpD.ID, DestinationInput{Config: &Config{Host: host2, Port: port2, Username: "sauvegarde", Auth: "key", Path: "archives"}}); err != nil {
		t.Fatal(err)
	}
	if d, _ := e.s.TestDestination(e.ctx, sftpD.ID); d.Status != StatusFailed || !strings.Contains(d.LastError, "a changé") {
		t.Fatalf("changed server key: %+v", d)
	}
	if d, _ := e.s.UpdateDestination(e.ctx, sftpD.ID, DestinationInput{ResetHostKey: true}); d.Config.HostKey != "" || d.Status != StatusUnverified {
		t.Fatalf("reset host key: %+v", d)
	}
	if d, _ := e.s.TestDestination(e.ctx, sftpD.ID); d.Status != StatusOK || d.Config.HostKey != other.hostFP {
		t.Fatalf("after reset: %+v", d)
	}

	// The secret is sealed, never in the audit.
	var raw []byte
	_ = e.pool.QueryRow(e.ctx, `SELECT secret FROM backup_destinations WHERE id = $1`, sftpD.ID).Scan(&raw)
	if bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Fatal("private key stored in clear")
	}
	var leaks int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM audit_events WHERE action LIKE 'backup.%' AND (before::text LIKE '%PRIVATE%' OR after::text LIKE '%PRIVATE%' OR after::text LIKE '%password":"%')`).Scan(&leaks)
	if leaks != 0 {
		t.Fatal("secret in the audit")
	}
	if err := e.s.DeleteDestination(e.ctx, sftpD.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Destination(e.ctx, sftpD.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted destination: %v", err)
	}
}

// sambaBackup makes a small tar.bz2 shaped like samba-tool's.
func sambaBackup(t *testing.T, dir string) string {
	t.Helper()
	if _, err := exec.LookPath("bzip2"); err != nil {
		t.Skip("bzip2 not installed")
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range map[string]string{"backup.txt": "samba backup", "private/sam.ldb": "ldb", "etc/smb.conf": "[global]"} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	cmd := exec.Command("bzip2", "-c")
	cmd.Stdin = &buf
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "samba-backup.tar.bz2")
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// companion answers the console like libreds-dc: it waits for the
// request, then sends the file in chunks.
func (e *env) companion(ctrl, file string, corrupt bool) chan error {
	done := make(chan error, 1)
	go func() {
		ctx := context.Background()
		for range 200 {
			req, err := e.s.SyncController(ctx, ctrl, "dc1", []string{dcproto.FeatureBackup})
			if err != nil {
				done <- err
				return
			}
			if req == nil {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			data, _ := os.ReadFile(file)
			sum := sha256.Sum256(data)
			const chunk = 100
			for off := 0; off < len(data); off += chunk {
				end := min(off+chunk, len(data))
				if err := e.s.ReceiveChunk(ctx, req.Run, ctrl, int64(off), bytes.NewReader(data[off:end])); err != nil {
					done <- err
					return
				}
			}
			d := dcproto.BackupDone{Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
			if corrupt {
				d.SHA256 = strings.Repeat("0", 64)
			}
			done <- e.s.FinishDirectory(ctx, req.Run, ctrl, d)
			return
		}
		done <- errors.New("no request")
	}()
	return done
}

func (e *env) runOnce(t *testing.T) RunInfo {
	t.Helper()
	r, err := e.s.Start(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	e.s.tick(context.Background())
	r, err = e.s.RunByID(e.ctx, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRun(t *testing.T) {
	e := newEnv(t)
	if _, err := e.s.Start(e.ctx); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("start without key: %v", err)
	}
	if _, err := e.s.UpdateSettings(e.ctx, SettingsInput{Recipients: ptr([]string{e.id.Recipient().String()}), KeepLocal: ptr(1)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.CreateDestination(e.ctx, DestinationInput{Name: ptr("NAS"), Kind: KindFolder, Config: &Config{Path: e.dests}}); err != nil {
		t.Fatal(err)
	}
	// A destination that fails makes the run partial, not failed.
	if _, err := e.s.CreateDestination(e.ctx, DestinationInput{Name: ptr("Absent"), Kind: KindFolder, Config: &Config{Path: filepath.Join(e.dests, "absent")}}); err != nil {
		t.Fatal(err)
	}
	const ctrl = "00000000-0000-0000-0000-0000000000d1"
	if _, err := e.pool.Exec(e.ctx, `INSERT INTO domain_controllers (id, hostname, role, address) VALUES ($1, 'dc1', 'primary', '192.0.2.1')`, ctrl); err != nil {
		t.Fatal(err)
	}
	if req, err := e.s.SyncController(e.ctx, ctrl, "dc1", []string{dcproto.FeatureBackup}); err != nil || req != nil {
		t.Fatalf("sync = %v, %v", req, err)
	}
	sb := sambaBackup(t, t.TempDir())
	done := e.companion(ctrl, sb, false)

	r := e.runOnce(t)
	if err := <-done; err != nil {
		t.Fatalf("companion: %v", err)
	}
	if r.Status != RunPartial || r.FileName == "" || !r.LocalPresent || r.Size == 0 || len(r.SHA256) != 64 {
		t.Fatalf("run = %+v", r)
	}
	if r.Contents.Directory != "dc1" || r.Contents.Files == 0 || r.Contents.SchemaVersion < 40 {
		t.Fatalf("contents = %+v", r.Contents)
	}
	byName := map[string]CopyResult{}
	for _, d := range r.Destinations {
		byName[d.Name] = d
	}
	if byName["NAS"].Status != StatusOK || byName["Absent"].Status != StatusFailed {
		t.Fatalf("destinations = %+v", r.Destinations)
	}
	for _, c := range r.Checks {
		if !c.OK {
			t.Fatalf("check failed: %+v", c)
		}
	}

	// The copy on the NAS is the local archive; only the private key reads it.
	copyPath := filepath.Join(e.dests, r.FileName)
	local := filepath.Join(e.data, "backups", "archives", r.FileName)
	a, _ := os.ReadFile(copyPath)
	b, _ := os.ReadFile(local)
	if len(a) == 0 || !bytes.Equal(a, b) {
		t.Fatal("the copy differs from the local archive")
	}
	if sum := sha256.Sum256(a); hex.EncodeToString(sum[:]) != r.SHA256 {
		t.Fatal("recorded SHA-256 differs")
	}
	if bytes.Contains(a, e.key) || bytes.Contains(a, []byte("BEGIN CERTIFICATE")) {
		t.Fatal("archive not encrypted")
	}
	if _, err := ReadArchive(bytes.NewReader(a), nil, nil); !errors.Is(err, ErrIdentity) {
		t.Fatalf("no identity: %v", err)
	}
	other, _ := age.GenerateX25519Identity() //nolint:staticcheck // age-keygen's default key type.
	if _, err := ReadArchive(bytes.NewReader(a), []age.Identity{other}, nil); err == nil {
		t.Fatal("another key decrypted the archive")
	}
	got := map[string][]byte{}
	m, err := ReadArchive(bytes.NewReader(a), []age.Identity{e.id}, func(en Entry) error {
		if en.Header.Typeflag == tar.TypeReg {
			data, err := io.ReadAll(en.Body)
			got[en.Header.Name] = data
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if m.RunID != r.ID || m.Version != "0.10.0-test" || m.Directory == nil || m.Directory.Controller != "dc1" {
		t.Fatalf("manifest = %+v", m)
	}
	keyPath := "files/" + strings.TrimPrefix(filepath.Join(e.data, "master.key"), "/")
	if !bytes.Equal(got[keyPath], e.key) {
		t.Fatalf("master key not in the archive (%v)", keys(got))
	}
	if _, ok := got["files/"+strings.TrimPrefix(filepath.Join(e.conf, "libreds.yaml"), "/")]; !ok {
		t.Fatal("configuration not in the archive")
	}
	for n := range got {
		if strings.Contains(n, "/backups/") || strings.Contains(n, "/hydra/") {
			t.Fatalf("%s should not be archived", n)
		}
	}
	sbData, _ := os.ReadFile(sb)
	if !bytes.Equal(got["directory/dc1.tar.bz2"], sbData) {
		t.Fatal("directory backup differs")
	}
	if !bytes.HasPrefix(got[DatabaseName], []byte("PGDMP")) {
		t.Fatal("database dump missing")
	}
	links := 0
	for _, f := range m.Files {
		if f.Link == "ca.crt" {
			links++
		}
	}
	if links != 1 {
		t.Fatal("symlink not recorded")
	}

	// A tampered archive is refused.
	tampered := tamper(t, got, m)
	if _, err := ReadArchive(bytes.NewReader(tampered), nil, nil); err == nil || !strings.Contains(err.Error(), "altérée") {
		t.Fatalf("tampered archive: %v", err)
	}

	// Second run: the controller's backup is wrong; keep_local = 1.
	time.Sleep(1100 * time.Millisecond)
	done = e.companion(ctrl, sb, true)
	r2 := e.runOnce(t)
	if err := <-done; !errors.Is(err, ErrMismatch) {
		t.Fatalf("corrupt upload: %v", err)
	}
	if r2.Status != RunPartial || r2.Contents.Directory != "" || r2.DirState != "failed" {
		t.Fatalf("run 2 = %+v", r2)
	}
	if r1, _ := e.s.RunByID(e.ctx, r.ID); r1.LocalPresent {
		t.Fatal("old local archive kept beyond keep_local")
	}
	if _, err := os.Stat(local); !os.IsNotExist(err) {
		t.Fatal("old local archive not removed")
	}
	if f, _, err := e.s.LocalArchive(e.ctx, r2.ID); err != nil {
		t.Fatal(err)
	} else {
		_ = f.Close()
	}
	if _, _, err := e.s.LocalArchive(e.ctx, r.ID); !errors.Is(err, ErrNoLocalCopy) {
		t.Fatalf("removed archive: %v", err)
	}
	// Uploads for a finished run, or from another controller, are refused.
	if err := e.s.ReceiveChunk(e.ctx, r2.ID, ctrl, 0, strings.NewReader("x")); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("late chunk: %v", err)
	}
	var n int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM audit_events WHERE action = 'backup.run'`).Scan(&n)
	if n != 2 {
		t.Fatalf("backup.run entries = %d", n)
	}
	if staging, _ := os.ReadDir(filepath.Join(e.data, "backups", "staging")); len(staging) != 0 {
		t.Fatalf("staging left: %v", staging)
	}
}

func TestRunWithoutController(t *testing.T) {
	e := newEnv(t)
	if _, err := e.s.UpdateSettings(e.ctx, SettingsInput{Recipients: ptr([]string{e.id.Recipient().String()})}); err != nil {
		t.Fatal(err)
	}
	r := e.runOnce(t)
	if r.Status != RunPartial || r.DirState != "skipped" || len(r.Warnings) == 0 || r.FileName == "" {
		t.Fatalf("run = %+v", r)
	}
	if _, err := e.s.UpdateSettings(e.ctx, SettingsInput{IncludeDirectory: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if r := e.runOnce(t); r.Status != RunOK {
		t.Fatalf("run without directory = %+v", r)
	}
	// A second start while one is queued is refused.
	if _, err := e.s.Start(e.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Start(e.ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("second start: %v", err)
	}
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// tamper rebuilds the archive (unencrypted) with one byte changed.
func tamper(t *testing.T, parts map[string][]byte, m Manifest) []byte {
	t.Helper()
	var buf bytes.Buffer
	aw := &archiveWriter{tw: tar.NewWriter(&buf), m: m}
	for name, data := range parts {
		if name == DatabaseName {
			data = append([]byte{}, data...)
			data[len(data)-1] ^= 1
		}
		_ = aw.tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg})
		_, _ = aw.tw.Write(data)
	}
	if err := aw.finish(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
