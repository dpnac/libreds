package api

import (
	"errors"
	"net/http"

	"github.com/dpnac/libreds/internal/sshkeys"
)

func sshKeyError(err error) error {
	var fe sshkeys.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	switch {
	case errors.Is(err, sshkeys.ErrNotFound):
		return errNotFound
	case errors.Is(err, sshkeys.ErrExists):
		return errorf(http.StatusConflict, "key_exists", "this key is already registered for this account")
	case errors.Is(err, sshkeys.ErrTooMany):
		return errorf(http.StatusConflict, "too_many_keys", "this account has too many SSH keys")
	}
	return dirError(err)
}

// ------------------------------------------------------------ administration

func (s *Server) listUserSSHKeys(w http.ResponseWriter, r *http.Request) error {
	u, err := s.dir.User(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	ks, err := s.sshkeys.List(r.Context(), u.GUID)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"ssh_keys": ks})
	return nil
}

// addUserSSHKey registers a key: a way into the servers, so an
// administrator's account is kept to whoever manages administrators.
func (s *Server) addUserSSHKey(w http.ResponseWriter, r *http.Request) error {
	var in sshkeys.NewKey
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	u, err := s.dir.User(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	if u.Builtin {
		return errorf(http.StatusConflict, "protected", "built-in directory object")
	}
	if err := s.guardPrivileged(r, u.GUID); err != nil {
		return err
	}
	k, err := s.sshkeys.Add(r.Context(), u, in)
	if err != nil {
		return sshKeyError(err)
	}
	writeJSON(w, http.StatusCreated, k)
	return nil
}

func (s *Server) updateUserSSHKey(w http.ResponseWriter, r *http.Request) error {
	var in sshkeys.KeyUpdate
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if err := s.guardPrivileged(r, r.PathValue("id")); err != nil {
		return err
	}
	k, err := s.sshkeys.Update(r.Context(), r.PathValue("id"), r.PathValue("kid"), in)
	if err != nil {
		return sshKeyError(err)
	}
	writeJSON(w, http.StatusOK, k)
	return nil
}

// deleteUserSSHKey works without the directory: the key of an account
// deleted outside LibreDS must still be removable, and removing access
// needs no guard.
func (s *Server) deleteUserSSHKey(w http.ResponseWriter, r *http.Request) error {
	if err := s.sshkeys.Delete(r.Context(), r.PathValue("id"), r.PathValue("kid")); err != nil {
		return sshKeyError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ------------------------------------------------------------ Mon espace

func (s *Server) accountSSHKeys(w http.ResponseWriter, r *http.Request) error {
	ks, err := s.sshkeys.List(r.Context(), userSessionFrom(r.Context()).UserID)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"ssh_keys": ks})
	return nil
}

func (s *Server) accountAddSSHKey(w http.ResponseWriter, r *http.Request) error {
	u, _, err := s.sessionUser(r)
	if err != nil {
		return err
	}
	var in sshkeys.NewKey
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	k, err := s.sshkeys.Add(r.Context(), u, in)
	if err != nil {
		return sshKeyError(err)
	}
	writeJSON(w, http.StatusCreated, k)
	return nil
}

func (s *Server) accountUpdateSSHKey(w http.ResponseWriter, r *http.Request) error {
	var in sshkeys.KeyUpdate
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	k, err := s.sshkeys.Update(r.Context(), userSessionFrom(r.Context()).UserID, r.PathValue("id"), in)
	if err != nil {
		return sshKeyError(err)
	}
	writeJSON(w, http.StatusOK, k)
	return nil
}

func (s *Server) accountDeleteSSHKey(w http.ResponseWriter, r *http.Request) error {
	if err := s.sshkeys.Delete(r.Context(), userSessionFrom(r.Context()).UserID, r.PathValue("id")); err != nil {
		return sshKeyError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
