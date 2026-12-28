package api

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/rbac"
	"github.com/dpnac/libreds/internal/tasks"
)

func (s *Server) system(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	st, err := db.GetStatus(ctx, s.pool)
	if err != nil {
		return err
	}
	stats, err := tasks.Stats(ctx, s.pool)
	if err != nil {
		return err
	}
	var pgVersion string
	if err := s.pool.QueryRow(ctx, `SHOW server_version`).Scan(&pgVersion); err != nil {
		return fmt.Errorf("database version: %w", err)
	}
	pending := make([]int, 0, len(st.Pending))
	for _, m := range st.Pending {
		pending = append(pending, m.Version)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":    s.version,
		"started_at": s.started,
		"database": map[string]any{
			"server_version":     pgVersion,
			"applied_migrations": len(st.Applied),
			"pending_migrations": pending,
		},
		"tasks":       stats,
		"update":      s.updates.Status(),
		"authorities": s.authorities(ctx),
	})
	return nil
}

// authority is the state of a certificate authority built into LibreDS.
type authority struct {
	Active   bool       `json:"active"`
	NotAfter *time.Time `json:"not_after,omitempty"`
}

// authorities describes the authorities LibreDS runs itself (no step-ca):
// the internal CA of the TLS certificates, the SSH authority and the smart
// card authority. A module that is not wired in is left out.
func (s *Server) authorities(ctx context.Context) map[string]authority {
	out := map[string]authority{}
	if s.radius != nil && s.radius.CA != nil {
		a := authority{}
		if pemText, _, err := s.radius.CA(); err == nil {
			if b, _ := pem.Decode([]byte(pemText)); b != nil {
				if c, err := x509.ParseCertificate(b.Bytes); err == nil {
					a.Active, a.NotAfter = true, &c.NotAfter
				}
			}
		}
		out["internal"] = a
	}
	if s.ssh != nil {
		if st, err := s.ssh.Settings(ctx); err == nil {
			out["ssh"] = authority{Active: st.Enabled}
		}
	}
	if s.smartcard != nil {
		if st, err := s.smartcard.Settings(ctx); err == nil {
			out["smartcard"] = authority{Active: st.Enabled, NotAfter: st.CANotAfter}
		}
	}
	return out
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	f := audit.Filter{
		Action:     q.Get("action"),
		ActorID:    q.Get("actor_id"),
		TargetType: q.Get("target_type"),
		TargetID:   q.Get("target_id"),
		Outcome:    audit.Outcome(q.Get("outcome")),
		Query:      q.Get("q"),
	}
	fe := fieldErrors{}
	if f.Outcome != "" && f.Outcome != audit.Success && f.Outcome != audit.Failure {
		fe.add("outcome", "invalid")
	}
	if f.ActorID != "" && !isUUID(f.ActorID) {
		fe.add("actor_id", "invalid")
	}
	parseTime := func(name string, dst *time.Time) {
		if v := q.Get(name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				fe.add(name, "invalid")
				return
			}
			*dst = t
		}
	}
	parseTime("since", &f.Since)
	parseTime("until", &f.Until)
	parseInt := func(name string, dst *int64) {
		if v := q.Get(name); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 1 {
				fe.add(name, "invalid")
				return
			}
			*dst = n
		}
	}
	var limit int64
	parseInt("before", &f.BeforeID)
	parseInt("limit", &limit)
	if limit > 500 {
		fe.add("limit", "too_large")
	}
	if err := fe.err(); err != nil {
		return err
	}
	f.Limit = int(limit)
	if f.Limit == 0 {
		f.Limit = 50
	}
	events, err := audit.List(r.Context(), s.pool, f)
	if err != nil {
		return err
	}
	resp := map[string]any{"events": nonNil(events)}
	if len(events) == f.Limit {
		resp["next_before"] = events[len(events)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) error {
	status := tasks.Status(r.URL.Query().Get("status"))
	switch status {
	case "", tasks.Pending, tasks.Running, tasks.Done, tasks.Failed:
	default:
		return fieldErrors{"status": "invalid"}.err()
	}
	list, err := tasks.List(r.Context(), s.pool, status, 100)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": nonNil(list)})
	return nil
}

// acknowledgeTasks marks failed tasks as looked at: they no longer count
// in the failed tasks of /system.
func (s *Server) acknowledgeTasks(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		IDs []int64 `json:"ids"`
		All bool    `json:"all"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if !in.All && len(in.IDs) == 0 {
		return fieldErrors{"ids": "required"}.err()
	}
	if len(in.IDs) > 500 {
		return fieldErrors{"ids": "too_many"}.err()
	}
	ctx := r.Context()
	var done []int64
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		done, err = tasks.Acknowledge(ctx, tx, in.IDs, in.All, audit.ActorFrom(ctx).Name)
		if err != nil || len(done) == 0 {
			return err //nolint:wrapcheck // already wrapped.
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "tasks.acknowledge", TargetType: "task", TargetName: fmt.Sprintf("%d tâche(s)", len(done)),
			Details: map[string]any{"ids": done},
		})
	})
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": nonNil(done)})
	return nil
}

func (s *Server) listRoles(w http.ResponseWriter, r *http.Request) error {
	roles, err := rbac.ListRoles(r.Context(), s.pool)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": nonNil(roles)})
	return nil
}

func (s *Server) listAdmins(w http.ResponseWriter, r *http.Request) error {
	list, err := auth.ListAccounts(r.Context(), s.pool)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"admins": nonNil(list)})
	return nil
}

func (s *Server) getAdmin(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.loadAdmin(r)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, acc)
	return nil
}

func (s *Server) loadAdmin(r *http.Request) (auth.Account, error) {
	id := r.PathValue("id")
	if !isUUID(id) {
		return auth.Account{}, errNotFound
	}
	acc, err := auth.GetAccount(r.Context(), s.pool, id)
	if errors.Is(err, auth.ErrNotFound) {
		return auth.Account{}, errNotFound
	}
	return acc, err
}

// canManage refuses actions on an account holding permissions the caller
// lacks, so that delegated administrators cannot escalate privileges.
func (s *Server) canManage(ctx context.Context, p *principal, target auth.Account) error {
	perms, err := rbac.AccountPermissions(ctx, s.pool, target.ID)
	if err != nil {
		return err
	}
	for _, perm := range perms.List() {
		if !p.perms.Has(perm) {
			return errorf(http.StatusForbidden, "privilege_escalation", "the target account holds permissions you do not have")
		}
	}
	return nil
}

// canGrant refuses assigning a role with permissions the caller lacks.
func (s *Server) canGrant(ctx context.Context, p *principal, roleIDs []string) error {
	roles, err := rbac.ListRoles(ctx, s.pool)
	if err != nil {
		return err
	}
	for _, id := range roleIDs {
		i := slices.IndexFunc(roles, func(r rbac.Role) bool { return r.ID == id })
		if i < 0 {
			return fieldErrors{"roles": "unknown_role"}.err()
		}
		for _, perm := range roles[i].Permissions {
			if !p.perms.Has(perm) {
				return errorf(http.StatusForbidden, "privilege_escalation", "role %s grants permissions you do not have", id)
			}
		}
	}
	return nil
}

type createAdminRequest struct {
	Username    string   `json:"username"`
	DisplayName string   `json:"display_name"`
	Email       string   `json:"email"`
	Roles       []string `json:"roles"`
}

type createAdminResponse struct {
	Account auth.Account `json:"account"`
	// InitialPassword is shown once; it must be changed at first sign-in.
	InitialPassword string `json:"initial_password"`
}

func (s *Server) createAdmin(w http.ResponseWriter, r *http.Request) error {
	var req createAdminRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	p := principalFrom(ctx)
	if len(req.Roles) > 0 {
		if !p.perms.Has(rbac.RolesAssign) {
			return forbidden(string(rbac.RolesAssign))
		}
		if err := s.canGrant(ctx, p, req.Roles); err != nil {
			return err
		}
	}
	password := auth.RandomPassword()
	var acc auth.Account
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		acc, err = auth.CreateAccount(ctx, tx, auth.NewAccount{
			Username: req.Username, DisplayName: req.DisplayName, Email: req.Email,
			Password: password, MustChangePassword: true,
		}, s.auth.Config().MinPasswordLength)
		if err != nil {
			return err
		}
		if err := rbac.SetAccountRoles(ctx, tx, acc.ID, req.Roles, p.account.ID); err != nil {
			return err
		}
		if acc, err = auth.GetAccount(ctx, tx, acc.ID); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "admin.create", TargetType: "account", TargetID: acc.ID, TargetName: acc.Username,
			After: acc.AuditView(),
		})
	})
	if err != nil {
		return accountError(err)
	}
	writeJSON(w, http.StatusCreated, createAdminResponse{Account: acc, InitialPassword: password})
	return nil
}

type updateAdminRequest struct {
	DisplayName *string `json:"display_name"`
	Email       *string `json:"email"`
	Disabled    *bool   `json:"disabled"`
}

func (s *Server) updateAdmin(w http.ResponseWriter, r *http.Request) error {
	var req updateAdminRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	p := principalFrom(ctx)
	before, err := s.loadAdmin(r)
	if err != nil {
		return err
	}
	if err := s.canManage(ctx, p, before); err != nil {
		return err
	}
	if req.Disabled != nil && *req.Disabled && before.ID == p.account.ID {
		return errorf(http.StatusConflict, "self_disable", "you cannot disable your own account")
	}
	var after auth.Account
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		after, err = auth.UpdateAccount(ctx, tx, before.ID, auth.AccountUpdate{
			DisplayName: req.DisplayName, Email: req.Email, Disabled: req.Disabled,
		})
		if err != nil {
			return err
		}
		if err := s.keepGlobalAdmin(ctx, tx); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "admin.update", TargetType: "account", TargetID: after.ID, TargetName: after.Username,
			Before: before.AuditView(), After: after.AuditView(),
		})
	})
	if err != nil {
		return accountError(err)
	}
	if s.links != nil {
		s.links.ReconcileAsync(ctx, after.ID)
	}
	writeJSON(w, http.StatusOK, after)
	return nil
}

// keepGlobalAdmin refuses a change that leaves no enabled global admin.
func (s *Server) keepGlobalAdmin(ctx context.Context, tx pgx.Tx) error {
	n, err := rbac.CountGlobalAdmins(ctx, tx)
	if err != nil {
		return err
	}
	if n == 0 {
		return errorf(http.StatusConflict, "last_global_admin", "at least one enabled global administrator must remain")
	}
	return nil
}

type setRolesRequest struct {
	Roles []string `json:"roles"`
}

func (s *Server) setAdminRoles(w http.ResponseWriter, r *http.Request) error {
	var req setRolesRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Roles == nil {
		return fieldErrors{"roles": "required"}.err()
	}
	ctx := r.Context()
	p := principalFrom(ctx)
	before, err := s.loadAdmin(r)
	if err != nil {
		return err
	}
	if err := s.canManage(ctx, p, before); err != nil {
		return err
	}
	if err := s.canGrant(ctx, p, req.Roles); err != nil {
		return err
	}
	var after auth.Account
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := rbac.SetAccountRoles(ctx, tx, before.ID, req.Roles, p.account.ID); err != nil {
			return err
		}
		if err := s.keepGlobalAdmin(ctx, tx); err != nil {
			return err
		}
		var err error
		if after, err = auth.GetAccount(ctx, tx, before.ID); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "admin.roles", TargetType: "account", TargetID: after.ID, TargetName: after.Username,
			Before: map[string]any{"roles": before.Roles}, After: map[string]any{"roles": after.Roles},
		})
	})
	if err != nil {
		return accountError(err)
	}
	if s.links != nil {
		s.links.ReconcileAsync(ctx, after.ID)
	}
	writeJSON(w, http.StatusOK, after)
	return nil
}

func (s *Server) resetAdminPassword(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	p := principalFrom(ctx)
	acc, err := s.loadAdmin(r)
	if err != nil {
		return err
	}
	if acc.ID == p.account.ID {
		return errorf(http.StatusConflict, "self_reset", "change your own password from your account page")
	}
	if err := s.canManage(ctx, p, acc); err != nil {
		return err
	}
	password := auth.RandomPassword()
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := auth.SetPassword(ctx, tx, acc.ID, acc.Username, password, true, s.auth.Config().MinPasswordLength); err != nil {
			return err
		}
		if err := auth.RevokeSessions(ctx, tx, acc.ID, ""); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "admin.reset_password", TargetType: "account", TargetID: acc.ID, TargetName: acc.Username,
		})
	})
	if err != nil {
		return accountError(err)
	}
	writeJSON(w, http.StatusOK, map[string]string{"initial_password": password})
	return nil
}

func (s *Server) resetAdminMFA(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	p := principalFrom(ctx)
	acc, err := s.loadAdmin(r)
	if err != nil {
		return err
	}
	if acc.ID == p.account.ID {
		return errorf(http.StatusConflict, "self_reset", "another administrator must reset your MFA")
	}
	if err := s.canManage(ctx, p, acc); err != nil {
		return err
	}
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := auth.ResetMFA(ctx, tx, acc.ID); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "admin.reset_mfa", TargetType: "account", TargetID: acc.ID, TargetName: acc.Username,
			Before: map[string]bool{"totp_enabled": acc.TOTPEnabled}, After: map[string]bool{"totp_enabled": false},
		})
	})
	if err != nil {
		return accountError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !isHex(c) {
				return false
			}
		}
	}
	return true
}

func isHex(c rune) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// nonNil makes empty lists encode as [] instead of null.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
