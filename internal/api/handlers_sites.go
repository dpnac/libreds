package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/dirsvc"
)

// Sites and replication: Active Directory sites, subnets, site links, and
// actions on the replication between controllers.

func siteError(err error) error {
	var ue *dirsvc.UnlinkedError
	switch {
	case errors.As(err, &ue):
		e := errorf(http.StatusConflict, "site_unlinked", "the change leaves sites with controllers without a site link")
		e.Details = map[string]any{"sites": ue.Sites}
		return e
	case errors.Is(err, directory.ErrSiteNotEmpty):
		return errorf(http.StatusConflict, "site_not_empty", "move the controllers and subnets of the site first")
	}
	return dirError(err)
}

func topologyError(err error) error {
	switch {
	case errors.Is(err, dc.ErrCompanionOutdated):
		return errorf(http.StatusConflict, "companion_outdated", "update libreds-dc on this controller first")
	case errors.Is(err, dc.ErrJobPending):
		return errorf(http.StatusConflict, "job_pending", "the same action is already queued")
	case errors.Is(err, dc.ErrUnknownPartner):
		return errorf(http.StatusConflict, "unknown_partner", "the controller does not replicate from this partner")
	case errors.Is(err, dc.ErrHoldsRoles):
		return errorf(http.StatusConflict, "holds_roles", "the controller already holds the FSMO roles")
	}
	return dcError(err)
}

func (s *Server) getSites(w http.ResponseWriter, r *http.Request) error {
	t, err := s.dir.Topology(r.Context())
	if err != nil {
		return siteError(err)
	}
	writeJSON(w, http.StatusOK, t)
	return nil
}

func (s *Server) createSite(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.SiteInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	site, err := s.dir.CreateSite(r.Context(), in)
	if err != nil {
		return siteError(err)
	}
	writeJSON(w, http.StatusCreated, site)
	return nil
}

func (s *Server) updateSite(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.SiteInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	site, err := s.dir.UpdateSite(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return siteError(err)
	}
	writeJSON(w, http.StatusOK, site)
	return nil
}

func (s *Server) deleteSite(w http.ResponseWriter, r *http.Request) error {
	if err := s.dir.DeleteSite(r.Context(), r.PathValue("id")); err != nil {
		return siteError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) moveSiteController(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		DNSHostName string `json:"dns_host_name"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if err := s.dir.MoveController(r.Context(), in.DNSHostName, r.PathValue("id")); err != nil {
		return siteError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) createSubnet(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.SubnetInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	n, err := s.dir.CreateSubnet(r.Context(), in)
	if err != nil {
		return siteError(err)
	}
	writeJSON(w, http.StatusCreated, n)
	return nil
}

func (s *Server) updateSubnet(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.SubnetInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	n, err := s.dir.UpdateSubnet(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return siteError(err)
	}
	writeJSON(w, http.StatusOK, n)
	return nil
}

func (s *Server) deleteSubnet(w http.ResponseWriter, r *http.Request) error {
	if err := s.dir.DeleteSubnet(r.Context(), r.PathValue("id")); err != nil {
		return siteError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) createSiteLink(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.SiteLinkInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	l, err := s.dir.CreateSiteLink(r.Context(), in)
	if err != nil {
		return siteError(err)
	}
	writeJSON(w, http.StatusCreated, l)
	return nil
}

func (s *Server) updateSiteLink(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.SiteLinkInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	l, err := s.dir.UpdateSiteLink(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return siteError(err)
	}
	writeJSON(w, http.StatusOK, l)
	return nil
}

func (s *Server) deleteSiteLink(w http.ResponseWriter, r *http.Request) error {
	if err := s.dir.DeleteSiteLink(r.Context(), r.PathValue("id")); err != nil {
		return siteError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// replicateController asks a controller to pull its partitions from a
// partner now; the companion runs it within seconds.
func (s *Server) replicateController(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Source string `json:"source"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if in.Source == "" {
		return fieldErrors(map[string]string{"source": "required"}).err()
	}
	if err := s.dc.Replicate(r.Context(), r.PathValue("id"), in.Source); err != nil {
		return topologyError(err)
	}
	w.WriteHeader(http.StatusAccepted)
	return nil
}

// transferFSMO moves the FSMO roles to a controller, after a code of the
// caller's second factor.
func (s *Server) transferFSMO(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		CurrentCode string `json:"current_code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if err := s.requireInteractive(r); err != nil {
		return err
	}
	if _, err := s.dc.Get(r.Context(), r.PathValue("id")); err != nil {
		return dcError(err)
	}
	if err := s.confirmCode(w, r, req.CurrentCode); err != nil {
		return err
	}
	if err := s.dc.TransferFSMO(r.Context(), r.PathValue("id")); err != nil {
		return topologyError(err)
	}
	w.WriteHeader(http.StatusAccepted)
	return nil
}

// requireInteractive refuses service accounts and administrators without
// a second factor: the action is confirmed with a code.
func (s *Server) requireInteractive(r *http.Request) error {
	p := principalFrom(r.Context())
	if p.service {
		return errorf(http.StatusForbidden, "interactive_only", "an administrator must confirm this action")
	}
	if !p.account.TOTPEnabled {
		return errorf(http.StatusConflict, "totp_not_enabled", "enroll a TOTP authenticator first")
	}
	return nil
}

// confirmCode checks a code of the administrator's second factor; too many
// wrong codes end the session.
func (s *Server) confirmCode(w http.ResponseWriter, r *http.Request, code string) error {
	p := principalFrom(r.Context())
	_, err := s.auth.VerifyAccountCode(r.Context(), p.account.ID, code)
	switch {
	case errors.Is(err, auth.ErrInvalidCode):
		return errInvalidCurrentCode
	case errors.Is(err, auth.ErrTooManyCodes):
		if lerr := s.auth.Logout(context.WithoutCancel(r.Context()), p.session, p.account); lerr != nil {
			s.log.Warn("end session after too many codes", "err", lerr)
		}
		clearSessionCookie(w, s.cfg.SecureCookies())
		return errTooManyCodes
	}
	return err //nolint:wrapcheck // auth errors.
}
