package api

import (
	"net/http"

	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/dirsvc"
)

// Password policies of the domain, applied by Samba AD: the domain's and
// the fine-grained ones (PSO) for groups.

type passwordPolicies struct {
	Domain      directory.PasswordPolicy   `json:"domain"`
	FineGrained []dirsvc.FineGrainedPolicy `json:"fine_grained"`
	Limits      map[string]int             `json:"limits"`
}

func (s *Server) passwordPolicies(w http.ResponseWriter, r *http.Request) error {
	d, err := s.dir.DomainPasswordPolicy(r.Context())
	if err != nil {
		return dirError(err)
	}
	fg, err := s.dir.FineGrainedPolicies(r.Context())
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, passwordPolicies{Domain: d, FineGrained: fg, Limits: map[string]int{
		"min_length": dirsvc.MinPasswordLength, "max_length": dirsvc.MaxPasswordLength,
	}})
	return nil
}

func (s *Server) updateDomainPasswordPolicy(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.PolicyInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	p, err := s.dir.SetDomainPasswordPolicy(r.Context(), in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

func (s *Server) createFineGrainedPolicy(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.PolicyInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	p, err := s.dir.CreateFineGrainedPolicy(r.Context(), in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusCreated, p)
	return nil
}

func (s *Server) updateFineGrainedPolicy(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.PolicyInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	p, err := s.dir.UpdateFineGrainedPolicy(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

func (s *Server) deleteFineGrainedPolicy(w http.ResponseWriter, r *http.Request) error {
	if err := s.dir.DeleteFineGrainedPolicy(r.Context(), r.PathValue("id")); err != nil {
		return dirError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
