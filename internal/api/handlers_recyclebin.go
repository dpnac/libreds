package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/dirsvc"
	"github.com/dpnac/libreds/internal/rbac"
)

func (s *Server) listRecycleBin(w http.ResponseWriter, r *http.Request) error {
	bin, err := s.dir.RecycleBin(r.Context())
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, bin)
	return nil
}

// restoreError maps the errors of a restore.
func restoreError(err error) error {
	var pm *dirsvc.ParentMissingError
	switch {
	case errors.As(err, &pm):
		e := errorf(http.StatusConflict, "parent_missing", "the organisational unit of the object no longer exists")
		if pm.Parent != nil {
			e.Details = map[string]any{"parent": map[string]string{"id": pm.Parent.GUID, "name": pm.Parent.Name, "kind": pm.Parent.Kind}}
		}
		return e
	case errors.Is(err, directory.ErrLoginTaken):
		return errorf(http.StatusConflict, "login_taken", "another object uses the account name")
	case errors.Is(err, directory.ErrExists):
		return errorf(http.StatusConflict, "name_taken", "an object with this name already exists in the organisational unit")
	}
	return dirError(err)
}

// restoreDeleted restores a deleted object: users and OUs need
// users.write, groups groups.write, and an object that was in an
// administration group admins.write.
func (s *Server) restoreDeleted(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.RestoreInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	o, err := s.dir.DeletedObject(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	perms := principalFrom(r.Context()).perms
	need := rbac.UsersWrite
	if o.Kind == directory.KindGroup {
		need = rbac.GroupsWrite
	}
	if !perms.Has(need) {
		return forbidden(string(need))
	}
	if o.Privileged && !perms.Has(rbac.AdminsWrite) {
		return errorf(http.StatusForbidden, "privilege_escalation", "privileged account")
	}
	res, err := s.dir.Restore(r.Context(), o.GUID, in)
	if err != nil {
		return restoreError(err)
	}
	writeJSON(w, http.StatusOK, res)
	return nil
}

// forgetDeleted removes an object from the recycle bin for good, after a
// code of the caller's second factor.
func (s *Server) forgetDeleted(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		CurrentCode string `json:"current_code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	p := principalFrom(r.Context())
	if !p.account.TOTPEnabled {
		return errorf(http.StatusConflict, "totp_not_enabled", "enroll a TOTP authenticator first")
	}
	if _, err := s.dir.DeletedObject(r.Context(), r.PathValue("id")); err != nil {
		return dirError(err)
	}
	_, err := s.auth.VerifyAccountCode(r.Context(), p.account.ID, req.CurrentCode)
	switch {
	case errors.Is(err, auth.ErrInvalidCode):
		return errInvalidCurrentCode
	case errors.Is(err, auth.ErrTooManyCodes):
		if lerr := s.auth.Logout(context.WithoutCancel(r.Context()), p.session, p.account); lerr != nil {
			s.log.Warn("end session after too many codes", "err", lerr)
		}
		clearSessionCookie(w, s.cfg.SecureCookies())
		return errTooManyCodes
	case err != nil:
		return err
	}
	if err := s.dir.Forget(r.Context(), r.PathValue("id")); err != nil {
		return dirError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
