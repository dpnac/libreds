package backup

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"golang.org/x/crypto/ssh"
)

// pgRunner runs the PostgreSQL tools against the test server.
func pgRunner(t *testing.T) Runner {
	t.Helper()
	u, err := url.Parse(os.Getenv("LIBREDS_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := u.User.Password()
	env := append(os.Environ(), "PGHOST="+u.Hostname(), "PGUSER="+u.User.Username(), "PGPASSWORD="+pw, "PGDATABASE="+strings.TrimPrefix(u.Path, "/"))
	if p := u.Port(); p != "" {
		env = append(env, "PGPORT="+p)
	}
	return func(ctx context.Context, name string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
}

func TestParseRecipientSSHTypes(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPub, _ := ssh.NewPublicKey(&ec.PublicKey)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	ed, _ := ssh.NewPublicKey(edPub)
	for line, want := range map[string]error{
		strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ecPub))):  ErrSSHKeyType,
		"sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5 x":     ErrSSHKeyType,
		"ssh-mldsa87-p384@openssh.com AAAAB3NzaC1tbGRzYQ== emma@pc": ErrPostQuantumSSH,
		strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ed))):     nil,
	} {
		if _, err := ParseRecipient(line); !errors.Is(err, want) {
			t.Errorf("ParseRecipient(%.30q) = %v, want %v", line, err, want)
		}
	}
}

func TestParseIdentities(t *testing.T) {
	id, _ := age.GenerateX25519Identity() //nolint:staticcheck // age-keygen's default key type.
	if ids, err := ParseIdentities([]byte("# clé\n" + id.String() + "\n")); err != nil || len(ids) != 1 {
		t.Fatalf("age: %v", err)
	}
	// Post-quantum keys (age-keygen -pq): recipient accepted, archive read.
	pq, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseRecipient(pq.Recipient().String())
	if err != nil {
		t.Fatalf("pq recipient: %v", err)
	}
	var sealed bytes.Buffer
	w, err := age.Encrypt(&sealed, r)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("archive"))
	_ = w.Close()
	ids, err := ParseIdentities([]byte(pq.String() + "\n"))
	if err != nil {
		t.Fatalf("pq identity: %v", err)
	}
	if rd, err := age.Decrypt(&sealed, ids...); err != nil {
		t.Fatalf("pq decrypt: %v", err)
	} else if b, _ := io.ReadAll(rd); string(b) != "archive" {
		t.Fatalf("pq content %q", b)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	if ids, err := ParseIdentities(pem.EncodeToMemory(block)); err != nil || len(ids) != 1 {
		t.Fatalf("ssh: %v", err)
	}
	enc, _ := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("phrase"))
	if _, err := ParseIdentities(pem.EncodeToMemory(enc)); err == nil || !strings.Contains(err.Error(), "ssh-keygen -p") {
		t.Fatalf("encrypted ssh key: %v", err)
	}
	if _, err := ParseIdentities([]byte("rien")); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestLocalDatabase(t *testing.T) {
	for _, c := range []struct {
		url   string
		local bool
	}{
		{"postgres:///libreds?host=/var/run/postgresql", true},
		{"postgres://libreds:x@127.0.0.1/libreds", true},
		{"postgres://libreds:x@localhost:5433/libreds", true},
		{"postgres://libreds:x@db.example.test/libreds", false},
	} {
		name, owner, local, err := LocalDatabase(c.url)
		if err != nil || name != "libreds" || owner != "libreds" || local != c.local {
			t.Errorf("%s: %s %s %v %v", c.url, name, owner, local, err)
		}
	}
}

func TestRestore(t *testing.T) {
	e := newEnv(t)
	if _, err := e.s.UpdateSettings(e.ctx, SettingsInput{Recipients: ptr([]string{e.id.Recipient().String()}), IncludeDirectory: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	r := e.runOnce(t)
	if r.Status != RunOK {
		t.Fatalf("run = %+v", r)
	}
	archive, err := os.ReadFile(filepath.Join(e.data, "backups", "archives", r.FileName))
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	m, sum, err := Extract(bytes.NewReader(archive), []age.Identity{e.id}, filepath.Join(work, "x"))
	if err != nil {
		t.Fatal(err)
	}
	if sum != r.SHA256 || m.RunID != r.ID {
		t.Fatalf("sha %s, run %d", sum, m.RunID)
	}
	// A truncated archive is refused before anything is written in place.
	if _, _, err := Extract(bytes.NewReader(archive[:len(archive)/2]), []age.Identity{e.id}, filepath.Join(work, "y")); err == nil {
		t.Fatal("truncated archive accepted")
	}

	run := pgRunner(t)
	dump := filepath.Join(work, "x", DatabaseName)
	c, err := RestoreTest(e.ctx, run, dump, m.SchemaVersion)
	if err != nil || !c.OK {
		t.Fatalf("restore test: %+v %v", c, err)
	}
	if c, err := RestoreTest(e.ctx, run, dump, m.SchemaVersion+1); err == nil || c.OK {
		t.Fatal("wrong schema version accepted")
	}
	if out, _ := run(e.ctx, "psql", "-XAtq", "-c", "SELECT count(*) FROM pg_database WHERE datname LIKE 'libreds_restore_test_%'"); strings.TrimSpace(out) != "0" {
		t.Fatalf("throwaway databases left: %s", out)
	}
	id, err := RecordRestoreTest(e.ctx, e.pool, sum, "root")
	if err != nil || id != r.ID {
		t.Fatalf("record = %d %v", id, err)
	}
	if got, _ := e.s.RunByID(e.ctx, r.ID); got.RestoreTestedAt == nil || got.RestoreTestedBy != "root" {
		t.Fatalf("run = %+v", got)
	}
	if id, err := RecordRestoreTest(e.ctx, e.pool, strings.Repeat("0", 64), "root"); err != nil || id != 0 {
		t.Fatalf("unknown archive = %d %v", id, err)
	}

	// A throwaway database replaced by the dump.
	_, owner, _, _ := LocalDatabase(os.Getenv("LIBREDS_TEST_DATABASE_URL"))
	if out, err := run(e.ctx, "createdb", "libreds_restore_db"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Cleanup(func() { _, _ = run(context.Background(), "dropdb", "--if-exists", "libreds_restore_db") })
	if err := RestoreDatabase(e.ctx, run, "libreds_restore_db", owner, dump); err != nil {
		t.Fatal(err)
	}

	// Files: the state changed since, then put back.
	safety := filepath.Join(work, "safety", "avant.tar")
	if err := SafetyCopy(safety, Paths{DataDir: e.data, ConfigDir: e.conf}, func(f string) error {
		return os.WriteFile(f, []byte("dump"), 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(safety)
	sm, err := ReadArchive(f, nil, nil)
	_ = f.Close()
	if err != nil || len(sm.Files) == 0 {
		t.Fatalf("safety copy: %v", err)
	}
	if st, _ := os.Stat(safety); st.Mode().Perm() != 0o600 {
		t.Fatalf("safety copy mode %v", st.Mode())
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(e.data, "master.key"), []byte("autre"), 0o644))
	must(os.Remove(filepath.Join(e.data, "tls", "ca.crt")))
	must(os.Remove(filepath.Join(e.data, "tls", "current.crt")))
	must(os.WriteFile(filepath.Join(e.data, "nouveau.txt"), []byte("gardé"), 0o600))
	if _, err := RestoreFiles(m, filepath.Join(work, "x")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.data, "master.key")); !bytes.Equal(b, e.key) {
		t.Fatal("master.key not restored")
	}
	if st, _ := os.Stat(filepath.Join(e.data, "master.key")); st.Mode().Perm() != 0o600 {
		t.Fatalf("master.key mode %v", st.Mode())
	}
	if l, _ := os.Readlink(filepath.Join(e.data, "tls", "current.crt")); l != "ca.crt" {
		t.Fatalf("link = %q", l)
	}
	if _, err := os.Stat(filepath.Join(e.data, "nouveau.txt")); err != nil {
		t.Fatal("a newer file was removed")
	}
	bad := m
	bad.Files = append([]FileEntry{}, m.Files...)
	bad.Files = append(bad.Files, FileEntry{Path: "/etc/passwd", Mode: "0644"})
	if _, err := RestoreFiles(bad, filepath.Join(work, "x")); err == nil || !strings.Contains(err.Error(), "refusé") {
		t.Fatalf("path outside: %v", err)
	}
}
