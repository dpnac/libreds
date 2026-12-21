package api

import (
	"errors"
	"net/http"

	"github.com/dpnac/libreds/internal/autogroups"
)

// ------------------------------------------------------- automatic membership

// autoGroupError maps the automatic membership errors.
func autoGroupError(err error) error {
	if errors.Is(err, autogroups.ErrNotFound) {
		return errNotFound
	}
	return dirError(err)
}

func (s *Server) autoGroupsOn() error {
	if s.autogroups == nil {
		return errNotFound
	}
	return nil
}

func (s *Server) listAutoGroups(w http.ResponseWriter, r *http.Request) error {
	if err := s.autoGroupsOn(); err != nil {
		return err
	}
	rules, err := s.autogroups.List(r.Context())
	if err != nil {
		return autoGroupError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
	return nil
}

func (s *Server) getAutoGroup(w http.ResponseWriter, r *http.Request) error {
	if err := s.autoGroupsOn(); err != nil {
		return err
	}
	rule, err := s.autogroups.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		return autoGroupError(err)
	}
	writeJSON(w, http.StatusOK, rule)
	return nil
}

func (s *Server) createAutoGroup(w http.ResponseWriter, r *http.Request) error {
	if err := s.autoGroupsOn(); err != nil {
		return err
	}
	var in autogroups.Input
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rule, res, err := s.autogroups.Create(r.Context(), in)
	if err != nil {
		return autoGroupError(err)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"rule": rule, "result": res})
	return nil
}

func (s *Server) updateAutoGroup(w http.ResponseWriter, r *http.Request) error {
	if err := s.autoGroupsOn(); err != nil {
		return err
	}
	var in autogroups.Input
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	in.GroupID = nil
	rule, res, err := s.autogroups.Update(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return autoGroupError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rule": rule, "result": res})
	return nil
}

func (s *Server) deleteAutoGroup(w http.ResponseWriter, r *http.Request) error {
	if err := s.autoGroupsOn(); err != nil {
		return err
	}
	if err := s.autogroups.Delete(r.Context(), r.PathValue("id")); err != nil {
		return autoGroupError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) previewAutoGroup(w http.ResponseWriter, r *http.Request) error {
	if err := s.autoGroupsOn(); err != nil {
		return err
	}
	var in autogroups.Input
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	res, err := s.autogroups.Preview(r.Context(), in)
	if err != nil {
		return autoGroupError(err)
	}
	writeJSON(w, http.StatusOK, res)
	return nil
}

func (s *Server) syncAutoGroup(w http.ResponseWriter, r *http.Request) error {
	if err := s.autoGroupsOn(); err != nil {
		return err
	}
	res, err := s.autogroups.SyncGroup(r.Context(), r.PathValue("id"))
	if err != nil {
		return autoGroupError(err)
	}
	writeJSON(w, http.StatusOK, res)
	return nil
}
