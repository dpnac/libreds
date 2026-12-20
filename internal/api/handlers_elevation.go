package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/dpnac/libreds/internal/elevation"
	"github.com/dpnac/libreds/internal/rbac"
)

func elevationError(err error) error {
	var fe elevation.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	switch {
	case errors.Is(err, elevation.ErrNotFound):
		return errNotFound
	case errors.Is(err, elevation.ErrNameTaken):
		return errorf(http.StatusConflict, "name_taken", "a rule with this name exists")
	case errors.Is(err, elevation.ErrNotEligible):
		return errorf(http.StatusForbidden, "not_eligible", "the account may not ask for this elevation")
	case errors.Is(err, elevation.ErrLogin):
		return errorf(http.StatusConflict, "unsupported_login", "this account name cannot be given an elevation")
	case errors.Is(err, elevation.ErrOpen):
		return errorf(http.StatusConflict, "elevation_open", "a request for this rule is already pending or active")
	case errors.Is(err, elevation.ErrState):
		return errorf(http.StatusConflict, "elevation_state", "the request was already decided or has ended")
	case errors.Is(err, elevation.ErrSelfApproval):
		return errorf(http.StatusForbidden, "self_approval", "nobody approves their own request")
	}
	return dirError(err)
}

// ------------------------------------------------------------ rules

func (s *Server) listElevationRules(w http.ResponseWriter, r *http.Request) error {
	rs, err := s.elevation.Rules(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rs})
	return nil
}

func (s *Server) createElevationRule(w http.ResponseWriter, r *http.Request) error {
	var in elevation.RuleInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rule, err := s.elevation.CreateRule(r.Context(), in)
	if err != nil {
		return elevationError(err)
	}
	writeJSON(w, http.StatusCreated, rule)
	return nil
}

func (s *Server) updateElevationRule(w http.ResponseWriter, r *http.Request) error {
	var in elevation.RuleInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rule, err := s.elevation.UpdateRule(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return elevationError(err)
	}
	writeJSON(w, http.StatusOK, rule)
	return nil
}

func (s *Server) deleteElevationRule(w http.ResponseWriter, r *http.Request) error {
	if err := s.elevation.DeleteRule(r.Context(), r.PathValue("id")); err != nil {
		return elevationError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ------------------------------------------------------------ requests

func (s *Server) listElevations(w http.ResponseWriter, r *http.Request) error {
	rs, err := s.elevation.Requests(r.Context(), elevation.Filter{Status: r.URL.Query().Get("status")})
	if err != nil {
		return elevationError(err)
	}
	pending, err := s.elevation.PendingCount(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	p := principalFrom(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"requests": rs, "pending": pending,
		"can_approve": p != nil && p.perms.Has(rbac.ElevationApprove)})
	return nil
}

type elevationDecision struct {
	Note string `json:"note"`
}

type decideFunc func(ctx context.Context, id string, a elevation.Approver, note string) (elevation.Request, error)

// decideElevation approves, refuses or ends a request as the caller.
func (s *Server) decideElevation(w http.ResponseWriter, r *http.Request, decide decideFunc) error {
	var in elevationDecision
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &in); err != nil {
			return err
		}
	}
	p := principalFrom(r.Context())
	req, err := decide(r.Context(), r.PathValue("id"), elevation.Approver{ID: p.account.ID, Name: p.account.Username}, in.Note)
	if err != nil {
		return elevationError(err)
	}
	writeJSON(w, http.StatusOK, req)
	return nil
}

func (s *Server) approveElevation(w http.ResponseWriter, r *http.Request) error {
	return s.decideElevation(w, r, s.elevation.Approve)
}

func (s *Server) denyElevation(w http.ResponseWriter, r *http.Request) error {
	return s.decideElevation(w, r, s.elevation.Deny)
}

func (s *Server) revokeElevation(w http.ResponseWriter, r *http.Request) error {
	return s.decideElevation(w, r, s.elevation.Revoke)
}

// ------------------------------------------------------------ Mon espace

func (s *Server) accountElevations(w http.ResponseWriter, r *http.Request) error {
	u, _, err := s.sessionUser(r)
	if err != nil {
		return err
	}
	rules, err := s.elevation.Eligible(r.Context(), u)
	if err != nil {
		return elevationError(err)
	}
	rs, err := s.elevation.Requests(r.Context(), elevation.Filter{UserID: u.GUID})
	if err != nil {
		return elevationError(err)
	}
	type eligible struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Description string `json:"description"`
		AllHosts    bool   `json:"all_hosts"`
		Hosts       int    `json:"hosts"`
		MaxHours    int    `json:"max_hours"`
	}
	out := make([]eligible, 0, len(rules))
	for _, x := range rules {
		out = append(out, eligible{ID: x.ID, Name: x.Name, Description: x.Description, AllHosts: x.AllHosts, Hosts: len(x.Hosts), MaxHours: x.MaxHours})
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": out, "requests": rs, "supported": elevation.SafeLogin(u.Login)})
	return nil
}

func (s *Server) accountAskElevation(w http.ResponseWriter, r *http.Request) error {
	u, _, err := s.sessionUser(r)
	if err != nil {
		return err
	}
	var in elevation.NewRequest
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	req, err := s.elevation.Ask(r.Context(), u, in)
	if err != nil {
		return elevationError(err)
	}
	writeJSON(w, http.StatusCreated, req)
	return nil
}

func (s *Server) accountCancelElevation(w http.ResponseWriter, r *http.Request) error {
	req, err := s.elevation.Cancel(r.Context(), userSessionFrom(r.Context()).UserID, r.PathValue("id"))
	if err != nil {
		return elevationError(err)
	}
	writeJSON(w, http.StatusOK, req)
	return nil
}
