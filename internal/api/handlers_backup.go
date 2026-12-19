package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/backup"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/dcproto"
)

// Backups: encrypted archives of LibreDS (database, configuration, keys)
// and of the directory (offline backup made by a controller's
// companion), copied to the destinations set in the console.

// chunkBodyBytes bounds a chunk of a controller's directory backup.
const chunkBodyBytes = backup.ChunkSize + 64<<10

// isBackupChunk tells whether a path receives a directory backup chunk.
func isBackupChunk(path string) bool {
	rest, ok := strings.CutPrefix(path, apiPrefix+"/dc/backup/")
	return ok && strings.HasSuffix(rest, "/chunk")
}

// isBackupDownload tells whether a path sends an archive.
func isBackupDownload(path string) bool {
	rest, ok := strings.CutPrefix(path, apiPrefix+"/backups/runs/")
	return ok && strings.HasSuffix(rest, "/download")
}

func backupError(err error) error {
	var fe backup.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	var oe *backup.OffsetError
	switch {
	case errors.As(err, &oe):
		e := errorf(http.StatusConflict, "backup_offset", "the chunk does not continue the file")
		e.Details = map[string]any{"expected": oe.Expected}
		return e
	case errors.Is(err, backup.ErrNotConfigured):
		return errorf(http.StatusConflict, "backup_not_configured", "no encryption key is set")
	case errors.Is(err, backup.ErrBusy):
		return errorf(http.StatusConflict, "backup_busy", "a backup is already in progress")
	case errors.Is(err, backup.ErrNotFound):
		return errNotFound
	case errors.Is(err, backup.ErrNoLocalCopy):
		return errorf(http.StatusNotFound, "backup_no_local_copy", "this archive is no longer kept on the server")
	case errors.Is(err, backup.ErrNoRequest):
		return errorf(http.StatusConflict, "backup_not_requested", "no directory backup is expected from this controller")
	case errors.Is(err, backup.ErrTooLarge):
		return errorf(http.StatusRequestEntityTooLarge, "backup_too_large", "the directory backup is too large")
	case errors.Is(err, backup.ErrMismatch):
		return errorf(http.StatusUnprocessableEntity, "backup_mismatch", "the directory backup does not match its size or SHA-256")
	}
	return err
}

type backupOverview struct {
	Settings     backup.Settings      `json:"settings"`
	Destinations []backup.Destination `json:"destinations"`
	Runs         []backup.RunInfo     `json:"runs"`
	// Controllers can back up the directory (seen in the last minutes).
	Controllers []string `json:"controllers"`
	// FolderRoots: where a folder destination may be.
	FolderRoots []string `json:"folder_roots"`
	// DiskFree is the free space where archives are made (bytes).
	DiskFree *int64 `json:"disk_free,omitempty"`
	// DataDir: where the local copies are, for the restore command.
	DataDir string `json:"data_dir"`
}

func (s *Server) backups(w http.ResponseWriter, r *http.Request) error {
	if s.backup == nil {
		return errNotFound
	}
	ctx := r.Context()
	var out backupOverview
	var err error
	if out.Settings, err = s.backup.Settings(ctx); err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if out.Destinations, err = s.backup.Destinations(ctx); err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if out.Runs, err = s.backup.Runs(ctx, 60); err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if out.Controllers, err = s.backup.Controllers(ctx); err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	out.FolderRoots = s.backup.FolderRoots()
	if free, ok := s.backup.DiskFree(); ok {
		out.DiskFree = &free
	}
	out.DataDir = s.cfg.DataDir
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) backupRun(w http.ResponseWriter, r *http.Request) error {
	if s.backup == nil {
		return errNotFound
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return errNotFound
	}
	run, err := s.backup.RunByID(r.Context(), id)
	if err != nil {
		return backupError(err)
	}
	writeJSON(w, http.StatusOK, run)
	return nil
}

func (s *Server) updateBackupSettings(w http.ResponseWriter, r *http.Request) error {
	if s.backup == nil {
		return errNotFound
	}
	var in backup.SettingsInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	st, err := s.backup.UpdateSettings(r.Context(), in)
	if err != nil {
		return backupError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) createBackupDestination(w http.ResponseWriter, r *http.Request) error {
	if s.backup == nil {
		return errNotFound
	}
	var in backup.DestinationInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	d, err := s.backup.CreateDestination(r.Context(), in)
	if err != nil {
		return backupError(err)
	}
	writeJSON(w, http.StatusCreated, d)
	return nil
}

func (s *Server) updateBackupDestination(w http.ResponseWriter, r *http.Request) error {
	if s.backup == nil {
		return errNotFound
	}
	var in backup.DestinationInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	d, err := s.backup.UpdateDestination(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return backupError(err)
	}
	writeJSON(w, http.StatusOK, d)
	return nil
}

func (s *Server) deleteBackupDestination(w http.ResponseWriter, r *http.Request) error {
	if s.backup == nil {
		return errNotFound
	}
	if err := s.backup.DeleteDestination(r.Context(), r.PathValue("id")); err != nil {
		return backupError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) testBackupDestination(w http.ResponseWriter, r *http.Request) error {
	if s.backup == nil {
		return errNotFound
	}
	d, err := s.backup.TestDestination(r.Context(), r.PathValue("id"))
	if err != nil {
		return backupError(err)
	}
	writeJSON(w, http.StatusOK, d)
	return nil
}

func (s *Server) startBackup(w http.ResponseWriter, r *http.Request) error {
	if s.backup == nil {
		return errNotFound
	}
	run, err := s.backup.Start(r.Context())
	if err != nil {
		return backupError(err)
	}
	writeJSON(w, http.StatusAccepted, run)
	return nil
}

// downloadBackup sends an archive kept on the server (encrypted: only the
// private key opens it).
func (s *Server) downloadBackup(w http.ResponseWriter, r *http.Request) error {
	if s.backup == nil {
		return errNotFound
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return errNotFound
	}
	f, run, err := s.backup.LocalArchive(r.Context(), id)
	if err != nil {
		return backupError(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("backup archive: %w", err)
	}
	if err := db.InTx(r.Context(), s.pool, func(tx pgx.Tx) error {
		return audit.Record(r.Context(), tx, audit.Entry{Action: "backup.download", TargetType: "backup",
			TargetID: strconv.FormatInt(run.ID, 10), TargetName: run.FileName})
	}); err != nil {
		return err //nolint:wrapcheck // audit error.
	}
	extendWrite(w, st.Size())
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+run.FileName+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
	return nil
}

// extendWrite gives a large answer time beyond the server's write
// timeout: at least 1 MB/s.
func extendWrite(w http.ResponseWriter, size int64) {
	d := 2*time.Minute + time.Duration(size/(1<<20))*time.Second
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d))
}

func backupRunID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("run"), 10, 64)
	if err != nil {
		return 0, errNotFound
	}
	return id, nil
}

// dcBackupChunk receives a piece of the directory backup a companion was
// asked for.
func (s *Server) dcBackupChunk(w http.ResponseWriter, r *http.Request) error {
	if s.backup == nil {
		return errNotFound
	}
	run, err := backupRunID(r)
	if err != nil {
		return err
	}
	offset, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if err != nil || offset < 0 {
		return fieldErrors{"offset": "invalid"}.err()
	}
	c := controllerFrom(r.Context())
	if err := s.backup.ReceiveChunk(r.Context(), run, c.ID, offset, r.Body); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return errorf(http.StatusRequestEntityTooLarge, "backup_too_large", "chunk too large")
		}
		return backupError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// dcBackupDone ends a directory backup: its size and SHA-256, or the
// controller's error.
func (s *Server) dcBackupDone(w http.ResponseWriter, r *http.Request) error {
	if s.backup == nil {
		return errNotFound
	}
	run, err := backupRunID(r)
	if err != nil {
		return err
	}
	var done dcproto.BackupDone
	if err := decodeJSON(r, &done); err != nil {
		return err
	}
	c := controllerFrom(r.Context())
	if err := s.backup.FinishDirectory(r.Context(), run, c.ID, done); err != nil {
		return backupError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
