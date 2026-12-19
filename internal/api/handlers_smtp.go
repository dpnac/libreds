package api

import (
	"errors"
	"net/http"

	"github.com/dpnac/libreds/internal/mail"
)

// Outgoing e-mail: the SMTP server LibreDS sends through (password resets,
// temporary passwords, alerts), and a test message.

func smtpError(err error) error {
	var fe mail.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	if errors.Is(err, mail.ErrNotConfigured) {
		return errorf(http.StatusConflict, "smtp_not_configured", "no SMTP server or sender is set")
	}
	var se *mail.SendError
	if errors.As(err, &se) {
		e := errorf(http.StatusBadGateway, "smtp_"+se.Code, "the SMTP server did not accept the message")
		msg := se.Err.Error()
		if len(msg) > 500 {
			msg = msg[:500]
		}
		e.Details = map[string]string{"message": msg}
		return e
	}
	return err
}

func (s *Server) smtpSettings(w http.ResponseWriter, r *http.Request) error {
	if s.mail == nil {
		return errNotFound
	}
	st, err := s.mail.Settings(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) updateSMTPSettings(w http.ResponseWriter, r *http.Request) error {
	if s.mail == nil {
		return errNotFound
	}
	var in mail.SettingsInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	st, err := s.mail.UpdateSettings(r.Context(), in)
	if err != nil {
		return smtpError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

type smtpTestInput struct {
	To string `json:"to"`
}

// testSMTP sends a test message; the status it leaves is in the settings.
func (s *Server) testSMTP(w http.ResponseWriter, r *http.Request) error {
	if s.mail == nil {
		return errNotFound
	}
	var in smtpTestInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if in.To == "" {
		return fieldErrors{"to": "required"}.err()
	}
	if err := s.mail.Test(r.Context(), in.To); err != nil {
		return smtpError(err)
	}
	return s.smtpSettings(w, r)
}
