package api

import (
	"errors"
	"net/http"

	"github.com/dpnac/libreds/internal/gelf"
)

func (s *Server) gelfOn() error {
	if s.gelf == nil {
		return errorf(http.StatusNotFound, "not_available", "the GELF export is not available on this console")
	}
	return nil
}

func gelfError(err error) error {
	var fe gelf.FieldErrors
	switch {
	case errors.As(err, &fe):
		return fieldErrors(fe).err()
	case errors.Is(err, gelf.ErrNotConfigured):
		return errorf(http.StatusConflict, "gelf_not_configured", "set the GELF server first")
	}
	return err
}

func (s *Server) gelfSettings(w http.ResponseWriter, r *http.Request) error {
	if err := s.gelfOn(); err != nil {
		return err
	}
	st, err := s.gelf.Get(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) updateGELFSettings(w http.ResponseWriter, r *http.Request) error {
	if err := s.gelfOn(); err != nil {
		return err
	}
	var in gelf.Input
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	st, err := s.gelf.Update(r.Context(), in)
	if err != nil {
		return gelfError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) testGELF(w http.ResponseWriter, r *http.Request) error {
	if err := s.gelfOn(); err != nil {
		return err
	}
	res, err := s.gelf.Test(r.Context())
	if err != nil {
		return gelfError(err)
	}
	writeJSON(w, http.StatusOK, res)
	return nil
}

func (s *Server) listHealthAlerts(w http.ResponseWriter, r *http.Request) error {
	if s.healthSvc == nil {
		return errorf(http.StatusNotFound, "not_available", "the health alerts are not available on this console")
	}
	as, err := s.healthSvc.List(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": as})
	return nil
}
