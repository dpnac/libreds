package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/dcproto"
)

const (
	// ChunkSize is the largest piece of a directory backup per request,
	// well under the console's request timeouts.
	ChunkSize = 4 << 20
	// maxDirectoryBytes bounds a directory backup.
	maxDirectoryBytes = 8 << 30
	// maxExpandedDirectory bounds its content once decompressed.
	maxExpandedDirectory = 64 << 30
	partName             = "directory.part"
	directoryName        = "directory.tar.bz2"
)

// Errors of the directory upload.
var (
	// ErrNoRequest: this controller was not asked for that run.
	ErrNoRequest = errors.New("backup: no directory backup requested from this controller")
	// ErrOffset: the chunk does not continue the file; Expected is where.
	ErrOffset = errors.New("backup: unexpected offset")
	// ErrTooLarge: the directory backup is larger than allowed.
	ErrTooLarge = errors.New("backup: directory backup too large")
	// ErrMismatch: size or SHA-256 differ from what was received.
	ErrMismatch = errors.New("backup: the directory backup does not match its size or SHA-256")
)

// OffsetError tells the companion where to resume.
type OffsetError struct{ Expected int64 }

func (e *OffsetError) Error() string { return fmt.Sprintf("%v: expected %d", ErrOffset, e.Expected) }
func (e *OffsetError) Unwrap() error { return ErrOffset }

// SyncController records whether a controller's companion can back up the
// directory and returns the backup asked of it, if any.
func (s *Service) SyncController(ctx context.Context, controllerID, hostname string, features []string) (*dcproto.BackupRequest, error) {
	if !slices.Contains(features, dcproto.FeatureBackup) {
		if _, err := s.pool.Exec(ctx, `DELETE FROM backup_controllers WHERE controller_id = $1`, controllerID); err != nil {
			return nil, fmt.Errorf("backup controllers: %w", err)
		}
		return nil, nil //nolint:nilnil // nothing asked.
	}
	if _, err := s.pool.Exec(ctx, `
INSERT INTO backup_controllers (controller_id, hostname) VALUES ($1, $2)
ON CONFLICT (controller_id) DO UPDATE SET hostname = $2, seen_at = now()`, controllerID, hostname); err != nil {
		return nil, fmt.Errorf("backup controllers: %w", err)
	}
	var run int64
	err := s.pool.QueryRow(ctx, `
SELECT id FROM backup_runs WHERE dir_controller = $1 AND dir_state IN ('requested', 'uploading') AND status = 'running'
ORDER BY id DESC LIMIT 1`, controllerID).Scan(&run)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil //nolint:nilnil // nothing asked.
	}
	if err != nil {
		return nil, fmt.Errorf("backup request: %w", err)
	}
	return &dcproto.BackupRequest{Run: run, ChunkSize: ChunkSize}, nil
}

// requestDirectory asks the controller seen last for the directory's
// backup and returns its name ("" when none can).
func (s *Service) requestDirectory(ctx context.Context, run int64) (string, error) {
	var id, host string
	err := s.pool.QueryRow(ctx, `
SELECT controller_id::text, hostname FROM backup_controllers WHERE seen_at > now() - interval '5 minutes'
ORDER BY seen_at DESC LIMIT 1`).Scan(&id, &host)
	if errors.Is(err, pgx.ErrNoRows) {
		_, _ = s.pool.Exec(ctx, `UPDATE backup_runs SET dir_state = 'skipped' WHERE id = $1`, run)
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("backup controllers: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE backup_runs SET dir_controller = $2, dir_hostname = $3, dir_state = 'requested' WHERE id = $1`,
		run, id, host); err != nil {
		return "", fmt.Errorf("request directory backup: %w", err)
	}
	return host, nil
}

// waitDirectory waits for the controller's backup and returns its file.
func (s *Service) waitDirectory(ctx context.Context, run int64) (string, error) {
	deadline := s.now().Add(s.DirectoryWait)
	for {
		var state, msg string
		if err := s.pool.QueryRow(ctx, `SELECT dir_state, dir_error FROM backup_runs WHERE id = $1`, run).Scan(&state, &msg); err != nil {
			return "", fmt.Errorf("directory backup: %w", err)
		}
		switch state {
		case "received":
			return filepath.Join(s.stagingDir(run), directoryName), nil
		case "failed":
			return "", errors.New(msg)
		}
		if s.now().After(deadline) {
			msg := "le contrôleur n'a pas envoyé sa sauvegarde à temps"
			_, _ = s.pool.Exec(ctx, `UPDATE backup_runs SET dir_state = 'failed', dir_error = $2 WHERE id = $1`, run, msg)
			return "", errors.New(msg)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err() //nolint:wrapcheck // stopping.
		case <-time.After(2 * time.Second):
		}
	}
}

func (s *Service) uploadRun(ctx context.Context, run int64, controllerID string) (string, error) {
	var state string
	err := s.pool.QueryRow(ctx, `
SELECT dir_state FROM backup_runs WHERE id = $1 AND status = 'running' AND dir_controller::text = $2`, run, controllerID).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && state != "requested" && state != "uploading") {
		return "", ErrNoRequest
	}
	if err != nil {
		return "", fmt.Errorf("directory backup: %w", err)
	}
	return state, nil
}

// ReceiveChunk appends a piece of the directory backup sent by the
// controller asked for it.
func (s *Service) ReceiveChunk(ctx context.Context, run int64, controllerID string, offset int64, body io.Reader) error {
	s.uploads.Lock()
	defer s.uploads.Unlock()
	if _, err := s.uploadRun(ctx, run, controllerID); err != nil {
		return err
	}
	dir := s.stagingDir(run)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("staging: %w", err)
	}
	p := filepath.Join(dir, partName)
	flags := os.O_WRONLY | os.O_CREATE
	if offset == 0 {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(p, flags, 0o600) //nolint:gosec // staging file of the run.
	if err != nil {
		return fmt.Errorf("staging: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("staging: %w", err)
	}
	if st.Size() != offset {
		return &OffsetError{Expected: st.Size()}
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return fmt.Errorf("staging: %w", err)
	}
	n, err := io.Copy(f, io.LimitReader(body, ChunkSize+1))
	if err != nil {
		_ = f.Truncate(offset)
		return fmt.Errorf("receive chunk: %w", err)
	}
	if n > ChunkSize || offset+n > maxDirectoryBytes {
		_ = f.Truncate(offset)
		return ErrTooLarge
	}
	_, _ = s.pool.Exec(ctx, `UPDATE backup_runs SET dir_state = 'uploading', dir_size = $2 WHERE id = $1`, run, offset+n)
	return nil
}

// FinishDirectory ends the upload: the file is checked against its size
// and SHA-256, or the controller's error is recorded.
func (s *Service) FinishDirectory(ctx context.Context, run int64, controllerID string, done dcproto.BackupDone) error {
	s.uploads.Lock()
	defer s.uploads.Unlock()
	if _, err := s.uploadRun(ctx, run, controllerID); err != nil {
		return err
	}
	fail := func(msg string) error {
		if _, err := s.pool.Exec(ctx, `UPDATE backup_runs SET dir_state = 'failed', dir_error = $2 WHERE id = $1`, run, truncate(msg, 500)); err != nil {
			return fmt.Errorf("directory backup: %w", err)
		}
		s.Wake()
		return nil
	}
	if done.Error != "" {
		return fail(done.Error)
	}
	p := filepath.Join(s.stagingDir(run), partName)
	f, err := os.Open(p) //nolint:gosec // staging file of the run.
	if err != nil {
		return ErrMismatch
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	_ = f.Close()
	if err != nil || n != done.Size || hex.EncodeToString(h.Sum(nil)) != done.SHA256 {
		_ = os.Remove(p)
		_ = fail("la sauvegarde reçue ne correspond pas à celle du contrôleur (taille ou empreinte)")
		return ErrMismatch
	}
	if err := os.Rename(p, filepath.Join(s.stagingDir(run), directoryName)); err != nil {
		return fmt.Errorf("directory backup: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE backup_runs SET dir_state = 'received', dir_size = $2 WHERE id = $1`, run, n); err != nil {
		return fmt.Errorf("directory backup: %w", err)
	}
	return nil
}

// Controllers lists the controllers that can back up the directory.
func (s *Service) Controllers(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT hostname FROM backup_controllers WHERE seen_at > now() - interval '5 minutes' ORDER BY hostname`)
	if err != nil {
		return nil, fmt.Errorf("backup controllers: %w", err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, fmt.Errorf("backup controllers: %w", err)
		}
		out = append(out, h)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx error.
}

func diskFree(dir string) (int64, bool) {
	for d := dir; ; d = filepath.Dir(d) {
		var st syscall.Statfs_t
		if err := syscall.Statfs(d, &st); err == nil {
			return int64(st.Bavail) * int64(st.Bsize), true //nolint:gosec,unconvert // block counts fit.
		}
		if d == filepath.Dir(d) {
			return 0, false
		}
	}
}
