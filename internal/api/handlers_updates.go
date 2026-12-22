package api

import (
	"net/http"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/upgrade"
)

// upgradeError maps the update errors to API errors.
func upgradeError(err error) error {
	switch code := upgrade.Code(err); code {
	case "":
		return nil
	case "internal":
		return err
	case "not_found":
		return errNotFound
	default:
		return errorf(http.StatusConflict, code, "%v", err)
	}
}

func (s *Server) getUpdates(w http.ResponseWriter, r *http.Request) error {
	if s.upgrades == nil {
		return errNotFound
	}
	o, err := s.upgrades.Overview(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // internal error.
	}
	writeJSON(w, http.StatusOK, o)
	return nil
}

// checkUpdates reads the repository now (instead of within 6 h).
func (s *Server) checkUpdates(w http.ResponseWriter, r *http.Request) error {
	if s.upgrades == nil || s.updates == nil {
		return errNotFound
	}
	s.updates.Check(r.Context())
	st := s.updates.Status()
	if err := audit.Record(r.Context(), s.pool, audit.Entry{Action: "update.check", TargetType: "update",
		Details: map[string]any{"latest": st.Latest, "error": st.Error}}); err != nil {
		return err //nolint:wrapcheck // audit wraps.
	}
	return s.getUpdates(w, r)
}

type updateRequest struct {
	Version     string `json:"version"`
	SkipBackup  bool   `json:"skip_backup"`
	CurrentCode string `json:"current_code"`
}

// updateConsole installs the newest version on the console's host.
func (s *Server) updateConsole(w http.ResponseWriter, r *http.Request) error {
	if s.upgrades == nil {
		return errNotFound
	}
	var req updateRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if err := s.requireInteractive(r); err != nil {
		return err
	}
	if err := s.confirmCode(w, r, req.CurrentCode); err != nil {
		return err
	}
	run, err := s.upgrades.StartConsole(r.Context(), req.Version, req.SkipBackup)
	if err != nil {
		return upgradeError(err)
	}
	writeJSON(w, http.StatusAccepted, run)
	return nil
}

// updateController aligns a controller's host on the console's version.
func (s *Server) updateController(w http.ResponseWriter, r *http.Request) error {
	if s.upgrades == nil {
		return errNotFound
	}
	var req updateRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if err := s.requireInteractive(r); err != nil {
		return err
	}
	if err := s.confirmCode(w, r, req.CurrentCode); err != nil {
		return err
	}
	run, err := s.upgrades.StartController(r.Context(), r.PathValue("id"), req.SkipBackup)
	if err != nil {
		return upgradeError(err)
	}
	writeJSON(w, http.StatusAccepted, run)
	return nil
}
