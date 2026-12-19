package api

import (
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/org"
)

// General settings: the organisation (its name and the login format of new
// accounts can change; the domain is fixed at the installation) and what
// the configuration file sets.

type settingsView struct {
	Organization org.Organization `json:"organization"`
	LoginFormats []string         `json:"login_formats"`
	PublicURL    string           `json:"public_url"`
	SessionTTL   int              `json:"session_ttl_minutes"`
	IdleTimeout  int              `json:"idle_timeout_minutes"`
	RequireTOTP  bool             `json:"require_totp"`
	Version      string           `json:"version"`
}

func (s *Server) settingsView(o org.Organization) settingsView {
	return settingsView{
		Organization: o, LoginFormats: org.LoginFormats, PublicURL: s.cfg.HTTP.PublicURL,
		SessionTTL: int(s.cfg.Auth.SessionTTL.Minutes()), IdleTimeout: int(s.cfg.Auth.IdleTimeout.Minutes()),
		RequireTOTP: s.cfg.Auth.RequireTOTP, Version: s.version,
	}
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) error {
	o, err := org.Get(r.Context(), s.pool)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, s.settingsView(o))
	return nil
}

type settingsInput struct {
	Name        string `json:"name"`
	LoginFormat string `json:"login_format"`
}

func (s *Server) updateSettings(w http.ResponseWriter, r *http.Request) error {
	var in settingsInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	var after org.Organization
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, a, err := org.Update(ctx, tx, in.Name, in.LoginFormat)
		if err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
		after = a
		if before.Name == after.Name && before.LoginFormat == after.LoginFormat {
			return nil
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "settings.update", TargetType: "organization", TargetName: after.Name,
			Before: before.AuditView(), After: after.AuditView(),
		})
	})
	var fe org.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, s.settingsView(after))
	return nil
}
