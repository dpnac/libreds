package dcagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
)

// backupPrefix names the companion's temporary backup directories.
const backupPrefix = "libreds-dc-backup-"

// backupRuntime tracks the directory backup being sent.
type backupRuntime struct {
	mu      sync.Mutex
	running int64
	// done are the runs already answered: the console keeps asking until
	// it has recorded the answer.
	done map[int64]bool
	// retryDelay spaces the attempts of a chunk (tests shorten it).
	retryDelay time.Duration
	// finished is closed by tests to know a backup ended.
	finished chan int64
}

// startBackup starts the directory backup the console asks for, unless it
// is already being sent or was answered.
func (a *Agent) startBackup(req *dcproto.BackupRequest) {
	if req == nil || req.Run <= 0 {
		return
	}
	b := &a.backup
	b.mu.Lock()
	if b.running != 0 || b.done[req.Run] {
		b.mu.Unlock()
		return
	}
	b.running = req.Run
	b.mu.Unlock()
	chunk := req.ChunkSize
	if chunk <= 0 || chunk > 4<<20 {
		chunk = 4 << 20
	}
	go func() {
		ctx := a.baseContext()
		err := a.backupDirectory(ctx, req.Run, chunk)
		if err != nil {
			a.Log.Warn("directory backup failed", "run", req.Run, "err", err)
		} else {
			a.Log.Info("directory backup sent", "run", req.Run)
		}
		b.mu.Lock()
		b.running = 0
		if b.done == nil {
			b.done = map[int64]bool{}
		}
		// Answered (sent, or its error reported): never again. An
		// unanswered run is asked again by the next policy.
		if err == nil || !errors.Is(err, errNotAnswered) {
			b.done[req.Run] = true
		}
		f := b.finished
		b.mu.Unlock()
		if f != nil {
			f <- req.Run
		}
	}()
}

// errNotAnswered: the console was not told how the backup ended.
var errNotAnswered = errors.New("console not told")

// backupDirectory makes the directory's offline backup and sends it.
func (a *Agent) backupDirectory(ctx context.Context, run int64, chunk int) error {
	cleanBackupDirs(a.Paths.BackupDir)
	dir, err := os.MkdirTemp(a.Paths.BackupDir, backupPrefix)
	if err != nil {
		return a.backupFailed(ctx, run, fmt.Errorf("dossier temporaire : %w", err))
	}
	defer os.RemoveAll(dir)
	file, err := a.sambaBackup(ctx, dir)
	if err != nil {
		return a.backupFailed(ctx, run, err)
	}
	size, sum, err := fileDigest(file)
	if err != nil {
		return a.backupFailed(ctx, run, err)
	}
	if err := a.uploadBackup(ctx, run, file, chunk); err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == http.StatusConflict && ae.Code == "backup_not_requested" {
			// The console gave up on this run (timeout, restart).
			return err
		}
		return a.backupFailed(ctx, run, err)
	}
	if _, err := a.call(ctx, backupPath(run, "done"), true, dcproto.BackupDone{Size: size, SHA256: sum}, nil); err != nil {
		return fmt.Errorf("%w: %w", errNotAnswered, err)
	}
	return nil
}

// sambaBackup runs samba-tool's offline backup (consistent, while Samba
// runs) into dir and returns the archive.
func (a *Agent) sambaBackup(ctx context.Context, dir string) (string, error) {
	out, err := a.runner.Run(ctx, nil, "samba-tool", "domain", "backup", "offline",
		"--targetdir="+dir, "--configfile="+a.Paths.SambaConf)
	if err != nil {
		return "", fmt.Errorf("samba-tool domain backup offline : %s", tailOutput(out, err))
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "*.tar.bz2"))
	if len(matches) != 1 {
		return "", errors.New("samba-tool n'a pas produit d'archive .tar.bz2")
	}
	return matches[0], nil
}

// uploadBackup sends the file in chunks; a chunk refused for its offset
// makes it start again from the beginning, once.
func (a *Agent) uploadBackup(ctx context.Context, run int64, file string, chunk int) error {
	f, err := os.Open(file) //nolint:gosec // our temporary file.
	if err != nil {
		return fmt.Errorf("archive : %w", err)
	}
	defer f.Close()
	buf := make([]byte, chunk)
	restarted := false
	var offset int64
	for {
		n, rerr := io.ReadFull(f, buf)
		if n > 0 {
			err := a.sendChunk(ctx, run, offset, buf[:n])
			var ae *apiError
			if errors.As(err, &ae) && ae.Status == http.StatusConflict && ae.Code == "backup_offset" && !restarted {
				restarted = true
				offset = 0
				if _, err := f.Seek(0, io.SeekStart); err != nil {
					return fmt.Errorf("archive : %w", err)
				}
				continue
			}
			if err != nil {
				return err
			}
			offset += int64(n)
		}
		if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
			return nil
		}
		if rerr != nil {
			return fmt.Errorf("archive : %w", rerr)
		}
	}
}

// sendChunk POSTs one chunk, tried again after a network or server error.
func (a *Agent) sendChunk(ctx context.Context, run int64, offset int64, data []byte) error {
	delay := a.backup.retryDelay
	if delay == 0 {
		delay = 5 * time.Second
	}
	var err error
	for attempt := range 5 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err() //nolint:wrapcheck // stopping.
			case <-time.After(delay):
			}
			delay *= 2
		}
		err = a.postRaw(ctx, backupPath(run, "chunk")+"?offset="+strconv.FormatInt(offset, 10), data)
		var ae *apiError
		if err == nil || (errors.As(err, &ae) && ae.Status < 500) {
			return err
		}
	}
	return err
}

// postRaw POSTs bytes to the API with the companion's secret.
func (a *Agent) postRaw(ctx context.Context, path string, data []byte) error {
	u := strings.TrimSuffix(a.state.URL, "/") + "/api/v1" + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "libreds-dc/"+a.Version)
	req.Header.Set("Authorization", "Bearer "+a.state.Secret)
	res, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s: %w", path, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode >= 300 {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		return &apiError{Status: res.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
	}
	return nil
}

// backupFailed tells the console the backup failed and returns err.
func (a *Agent) backupFailed(ctx context.Context, run int64, err error) error {
	msg := err.Error()
	if len(msg) > 400 {
		msg = msg[:400]
	}
	if _, cerr := a.call(ctx, backupPath(run, "done"), true, dcproto.BackupDone{Error: msg}, nil); cerr != nil {
		return fmt.Errorf("%w (%w: %w)", err, errNotAnswered, cerr)
	}
	return err
}

func backupPath(run int64, what string) string {
	return "/dc/backup/" + strconv.FormatInt(run, 10) + "/" + what
}

// fileDigest returns a file's size and SHA-256.
func fileDigest(path string) (int64, string, error) {
	f, err := os.Open(path) //nolint:gosec // our temporary file.
	if err != nil {
		return 0, "", fmt.Errorf("archive : %w", err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", fmt.Errorf("archive : %w", err)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// cleanBackupDirs removes what an interrupted backup left.
func cleanBackupDirs(base string) {
	old, _ := filepath.Glob(filepath.Join(base, backupPrefix+"*"))
	for _, d := range old {
		_ = os.RemoveAll(d)
	}
}

// tailOutput keeps the end of a command's output for an error message.
func tailOutput(out string, err error) string {
	out = strings.TrimSpace(out)
	if out == "" {
		return err.Error()
	}
	lines := strings.Split(out, "\n")
	if len(lines) > 3 {
		lines = lines[len(lines)-3:]
	}
	return strings.Join(lines, " / ")
}
