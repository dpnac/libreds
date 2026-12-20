package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/org"
)

// General settings: the organisation (its name and the login format of new
// accounts can change; the domain is fixed at the installation), the
// console sessions (lifetime, idle timeout) and what the configuration file
// sets.

type settingsView struct {
	Organization org.Organization `json:"organization"`
	LoginFormats []string         `json:"login_formats"`
	PublicURL    string           `json:"public_url"`
	auth.LimitsView
	RequireTOTP bool   `json:"require_totp"`
	Version     string `json:"version"`
}

func (s *Server) settingsView(o org.Organization, l auth.Limits) settingsView {
	return settingsView{
		Organization: o, LoginFormats: org.LoginFormats, PublicURL: s.cfg.HTTP.PublicURL,
		LimitsView: l.View(), RequireTOTP: s.cfg.Auth.RequireTOTP, Version: s.version,
	}
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) error {
	o, err := org.Get(r.Context(), s.pool)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, s.settingsView(o, s.auth.Limits(r.Context())))
	return nil
}

type settingsInput struct {
	Name        string `json:"name"`
	LoginFormat string `json:"login_format"`
	// Console sessions, in minutes; null: the configuration file's value.
	// Left out: unchanged.
	SessionTTL  optionalInt `json:"session_ttl_minutes"`
	IdleTimeout optionalInt `json:"idle_timeout_minutes"`
}

// optionalInt tells a field left out (Set false) from null (Value nil).
type optionalInt struct {
	Set   bool
	Value *int
}

func (o *optionalInt) UnmarshalJSON(b []byte) error {
	o.Set = true
	return json.Unmarshal(b, &o.Value) //nolint:wrapcheck // decoding error.
}

func (s *Server) updateSettings(w http.ResponseWriter, r *http.Request) error {
	var in settingsInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	var (
		after  org.Organization
		limits = s.auth.Limits(ctx)
	)
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if in.SessionTTL.Set || in.IdleTimeout.Set {
			ttl, idle := in.SessionTTL.Value, in.IdleTimeout.Value
			if !in.SessionTTL.Set && !limits.TTLFromConfig {
				v := int(limits.SessionTTL.Minutes())
				ttl = &v
			}
			if !in.IdleTimeout.Set && !limits.IdleFromConfig {
				v := int(limits.IdleTimeout.Minutes())
				idle = &v
			}
			l, err := s.auth.SetLimits(ctx, tx, ttl, idle)
			if err != nil {
				return err //nolint:wrapcheck // already wrapped.
			}
			limits = l
		}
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
	var le auth.LimitErrors
	if errors.As(err, &le) {
		return fieldErrors(le).err()
	}
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, s.settingsView(after, limits))
	return nil
}
