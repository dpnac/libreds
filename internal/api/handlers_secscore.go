package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/dpnac/libreds/internal/rbac"
	"github.com/dpnac/libreds/internal/secscore"
)

func (s *Server) secscoreOn() error {
	if s.secscore == nil {
		return errNotFound
	}
	return nil
}

// getSecurityScore returns the score; the accounts and computers a check
// lists are only shown to whoever may read them.
func (s *Server) getSecurityScore(w http.ResponseWriter, r *http.Request) error {
	if err := s.secscoreOn(); err != nil {
		return err
	}
	rep, err := s.secscore.Report(r.Context(), r.URL.Query().Get("refresh") == "true")
	if err != nil {
		return err
	}
	perms := principalFrom(r.Context()).perms
	for i, c := range rep.Checks {
		if p := c.ItemsPermission(); p != "" && !perms.Has(rbac.Permission(p)) {
			rep.Checks[i].Items, rep.Checks[i].ItemsHidden = []secscore.Item{}, len(c.Items) > 0
		}
	}
	writeJSON(w, http.StatusOK, rep)
	return nil
}

func (s *Server) securityScoreHistory(w http.ResponseWriter, r *http.Request) error {
	if err := s.secscoreOn(); err != nil {
		return err
	}
	days := 90
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 400 {
			return fieldErrors{"days": "invalid"}.err()
		}
		days = n
	}
	h, err := s.secscore.History(r.Context(), days)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"days": h})
	return nil
}

func (s *Server) resolveSecurityCheck(w http.ResponseWriter, r *http.Request) error {
	if err := s.secscoreOn(); err != nil {
		return err
	}
	id := r.PathValue("id")
	if !secscore.Known(id) {
		return errNotFound
	}
	var in struct {
		Kind   string `json:"kind"`
		Reason string `json:"reason"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	in.Reason = strings.TrimSpace(in.Reason)
	fe := fieldErrors{}
	if in.Kind != secscore.ResolutionAlternate && in.Kind != secscore.ResolutionAccepted {
		fe["kind"] = "invalid"
	}
	switch n := len([]rune(in.Reason)); {
	case n == 0:
		fe["reason"] = "required"
	case n > 500:
		fe["reason"] = "too_long"
	}
	if len(fe) > 0 {
		return fe.err()
	}
	res, err := s.secscore.Resolve(r.Context(), id, in.Kind, in.Reason)
	if err != nil {
		return secscoreError(err)
	}
	writeJSON(w, http.StatusOK, res)
	return nil
}

func (s *Server) unresolveSecurityCheck(w http.ResponseWriter, r *http.Request) error {
	if err := s.secscoreOn(); err != nil {
		return err
	}
	if err := s.secscore.Unresolve(r.Context(), r.PathValue("id")); err != nil {
		return secscoreError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func secscoreError(err error) error {
	switch {
	case errors.Is(err, secscore.ErrUnknownCheck):
		return errNotFound
	case errors.Is(err, secscore.ErrInvalid):
		return errorf(http.StatusUnprocessableEntity, "validation_failed", "%s", err.Error())
	}
	return err
}
