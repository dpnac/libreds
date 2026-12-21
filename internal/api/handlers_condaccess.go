package api

import (
	"net/http"

	"github.com/dpnac/libreds/internal/sso"
)

// ------------------------------------------------------------ conditional access

func (s *Server) conditionalAccess(w http.ResponseWriter, r *http.Request) error {
	rules, err := s.sso.CARules(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	networks, err := s.sso.CANetworks(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules, "networks": networks})
	return nil
}

func (s *Server) createCARule(w http.ResponseWriter, r *http.Request) error {
	var in sso.CARuleInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rule, err := s.sso.CreateCARule(r.Context(), in)
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusCreated, rule)
	return nil
}

func (s *Server) updateCARule(w http.ResponseWriter, r *http.Request) error {
	var in sso.CARuleInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rule, err := s.sso.UpdateCARule(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, rule)
	return nil
}

func (s *Server) deleteCARule(w http.ResponseWriter, r *http.Request) error {
	if err := s.sso.DeleteCARule(r.Context(), r.PathValue("id")); err != nil {
		return ssoError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) createCANetwork(w http.ResponseWriter, r *http.Request) error {
	var in sso.CANetworkInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	n, err := s.sso.CreateCANetwork(r.Context(), in)
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusCreated, n)
	return nil
}

func (s *Server) updateCANetwork(w http.ResponseWriter, r *http.Request) error {
	var in sso.CANetworkInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	n, err := s.sso.UpdateCANetwork(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, n)
	return nil
}

func (s *Server) deleteCANetwork(w http.ResponseWriter, r *http.Request) error {
	if err := s.sso.DeleteCANetwork(r.Context(), r.PathValue("id")); err != nil {
		return ssoError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
