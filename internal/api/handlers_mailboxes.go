package api

import (
	"net/http"
	"slices"

	"github.com/dpnac/libreds/internal/apppass"
	"github.com/dpnac/libreds/internal/dirsvc"
)

// ------------------------------------------------------- shared mailboxes

func (s *Server) listSharedMailboxes(w http.ResponseWriter, r *http.Request) error {
	ms, err := s.dir.SharedMailboxes(r.Context())
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"shared_mailboxes": ms})
	return nil
}

func (s *Server) getSharedMailbox(w http.ResponseWriter, r *http.Request) error {
	m, err := s.dir.SharedMailbox(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, m)
	return nil
}

func (s *Server) createSharedMailbox(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.NewSharedMailbox
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	m, err := s.dir.CreateSharedMailbox(r.Context(), in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusCreated, m)
	return nil
}

func (s *Server) updateSharedMailbox(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.SharedMailboxUpdate
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	m, err := s.dir.UpdateSharedMailbox(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, m)
	return nil
}

func (s *Server) deleteSharedMailbox(w http.ResponseWriter, r *http.Request) error {
	if err := s.dir.DeleteSharedMailbox(r.Context(), r.PathValue("id")); err != nil {
		return dirError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) setSharedMailboxAccess(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Grants []dirsvc.GrantInput `json:"grants"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	m, err := s.dir.SetMailboxAccess(r.Context(), r.PathValue("id"), in.Grants)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, m)
	return nil
}

// mailSync gives a mail server (an auth client allowed to check IMAP
// logins) the shared mailboxes, their members and the accounts'
// addresses, for libreds mail-sync.
func (s *Server) mailSync(w http.ResponseWriter, r *http.Request) error {
	c := authClientFrom(r.Context())
	if !slices.Contains(c.Usages, apppass.UsageIMAP) {
		return errorf(http.StatusForbidden, "mail_sync_not_allowed", "this auth client does not check IMAP logins")
	}
	data, err := s.dir.MailSyncData(r.Context())
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, data)
	return nil
}
