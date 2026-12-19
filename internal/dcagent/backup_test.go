package dcagent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
)

// backupBytes is what the fake samba-tool writes: a few chunks of 10 bytes.
var backupBytes = bytes.Repeat([]byte("0123456789abcdef"), 3)

// fakeBackupConsole receives a directory backup like the console.
type fakeBackupConsole struct {
	mu   sync.Mutex
	got  []byte
	done []dcproto.BackupDone
	// offsetOnce answers the first chunk at this offset with 409.
	offsetOnce int64
	fail5xx    int
	gone       bool
	auth       []string
}

func (c *fakeBackupConsole) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.auth = append(c.auth, r.Header.Get("Authorization"))
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/dc/backup/"), "/")
	if len(parts) != 2 || parts[0] != "7" {
		http.NotFound(w, r)
		return
	}
	fail := func(status int, code string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":{"code":"` + code + `","message":"x"}}`))
	}
	if c.gone {
		fail(http.StatusConflict, "backup_not_requested")
		return
	}
	switch parts[1] {
	case "chunk":
		off, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
		body, _ := io.ReadAll(r.Body)
		if c.fail5xx > 0 {
			c.fail5xx--
			fail(http.StatusBadGateway, "bad_gateway")
			return
		}
		if c.offsetOnce > 0 && off == c.offsetOnce {
			c.offsetOnce = 0
			c.got = c.got[:0] // the console lost its part
			fail(http.StatusConflict, "backup_offset")
			return
		}
		if off != int64(len(c.got)) {
			fail(http.StatusConflict, "backup_offset")
			return
		}
		c.got = append(c.got, body...)
		w.WriteHeader(http.StatusNoContent)
	case "done":
		var d dcproto.BackupDone
		_ = json.NewDecoder(r.Body).Decode(&d)
		c.done = append(c.done, d)
		w.WriteHeader(http.StatusNoContent)
	}
}

func backupAgent(t *testing.T) (*Agent, *fakeRunner, *fakeBackupConsole) {
	t.Helper()
	a, f := testAgent(t, "dc1", "ENTREPRISE.LAN")
	a.Paths.BackupDir = t.TempDir()
	c := &fakeBackupConsole{}
	srv := httptest.NewTLSServer(c)
	t.Cleanup(srv.Close)
	a.state = State{URL: srv.URL, Secret: "s3"}
	a.client = srv.Client()
	a.backup.retryDelay = time.Millisecond
	a.backup.finished = make(chan int64, 4)
	return a, f, c
}

func waitBackup(t *testing.T, a *Agent) {
	t.Helper()
	select {
	case <-a.backup.finished:
	case <-time.After(10 * time.Second):
		t.Fatal("backup did not finish")
	}
}

func TestBackupDirectory(t *testing.T) {
	a, f, c := backupAgent(t)
	// A leftover of an interrupted backup is removed.
	old := filepath.Join(a.Paths.BackupDir, backupPrefix+"old")
	must(t, os.Mkdir(old, 0o700))
	c.offsetOnce = 20
	c.fail5xx = 2
	a.startBackup(&dcproto.BackupRequest{Run: 7, ChunkSize: 10})
	a.startBackup(&dcproto.BackupRequest{Run: 7, ChunkSize: 10}) // already running: ignored
	waitBackup(t, a)
	if !bytes.Equal(c.got, backupBytes) {
		t.Fatalf("received %q", c.got)
	}
	sum := sha256.Sum256(backupBytes)
	if len(c.done) != 1 || c.done[0].Error != "" || c.done[0].Size != int64(len(backupBytes)) || c.done[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("done = %+v", c.done)
	}
	for _, h := range c.auth {
		if h != "Bearer s3" {
			t.Fatalf("authorization %q", h)
		}
	}
	if !f.has("samba-tool domain backup offline --targetdir=" + filepath.Join(a.Paths.BackupDir, backupPrefix)) {
		t.Fatalf("calls %v", f.calls)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "--configfile="+a.Paths.SambaConf) {
		t.Fatal("smb.conf not passed")
	}
	left, _ := filepath.Glob(filepath.Join(a.Paths.BackupDir, "*"))
	if len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
	// Answered: the same run is not sent again.
	a.startBackup(&dcproto.BackupRequest{Run: 7, ChunkSize: 10})
	select {
	case <-a.backup.finished:
		t.Fatal("run sent twice")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestBackupDirectoryFailure(t *testing.T) {
	a, f, c := backupAgent(t)
	f.fail["samba-tool domain backup offline"] = "line 1\nERROR: no space left on device"
	a.startBackup(&dcproto.BackupRequest{Run: 7, ChunkSize: 10})
	waitBackup(t, a)
	if len(c.done) != 1 || !strings.Contains(c.done[0].Error, "no space left on device") || len(c.got) != 0 {
		t.Fatalf("done = %+v", c.done)
	}
}

func TestBackupDirectoryGivenUp(t *testing.T) {
	a, _, c := backupAgent(t)
	c.gone = true
	a.startBackup(&dcproto.BackupRequest{Run: 7, ChunkSize: 10})
	waitBackup(t, a)
	if len(c.done) != 0 {
		t.Fatalf("done = %+v", c.done)
	}
	if !a.backup.done[7] {
		t.Fatal("a run the console gave up on is asked again")
	}
}

// TestBackupDirectoryReal backs up the test domain controller.
func TestBackupDirectoryReal(t *testing.T) {
	conf := os.Getenv("LIBREDS_TEST_SAMBA_CONF")
	if conf == "" {
		t.Skip("LIBREDS_TEST_SAMBA_CONF not set")
	}
	a, _, _ := backupAgent(t)
	a.runner = ExecRunner{}
	a.Paths.SambaConf = conf
	dir := t.TempDir()
	file, err := a.sambaBackup(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("tar", "-tjf", file).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !strings.Contains(string(out), "private/sam.ldb") {
		t.Fatalf("no sam.ldb in %s", out)
	}
}
