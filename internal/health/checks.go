package health

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/updates"
)

// Domains.
const (
	domainControllers  = "controllers"
	domainCertificates = "certificates"
	domainBackups      = "backups"
	domainTasks        = "tasks"
	domainMail         = "mail"
	domainWebhooks     = "webhooks"
	domainDevices      = "devices"
	domainNetwork      = "network"
	domainSSO          = "sso"
	domainExport       = "export"
	domainUpdates      = "updates"
	domainCompliance   = "compliance"
)

func (s *Service) controllers(ctx context.Context) ([]Alert, error) {
	if s.Controllers == nil {
		return nil, nil
	}
	cs, err := s.Controllers(ctx)
	if err != nil {
		return nil, fmt.Errorf("controllers: %w", err)
	}
	now := s.now()
	var out []Alert
	active := 0
	for _, c := range cs {
		h := c.Hostname
		if c.Status == dc.StatusFailed {
			out = append(out, newAlert("controller_failed", h, Critical, domainControllers,
				"controller "+h+": installation failed", map[string]any{"error": c.Error}))
			continue
		}
		if c.Status != dc.StatusActive {
			continue
		}
		active++
		if c.LastSeenAt == nil || now.Sub(*c.LastSeenAt) > unreachableAfter {
			d := map[string]any{}
			if c.LastSeenAt != nil {
				d["last_seen_at"] = c.LastSeenAt.UTC()
			}
			out = append(out, newAlert("controller_unreachable", h, Critical, domainControllers,
				"controller "+h+" does not answer", d))
			// Its last report is stale: nothing else is said of it.
			continue
		}
		hl := c.Health
		if hl.CheckedAt.IsZero() {
			continue
		}
		if !hl.SambaRunning {
			out = append(out, newAlert("samba_stopped", h, Critical, domainControllers,
				"controller "+h+": Samba is not running", nil))
		}
		var failing []map[string]any
		for _, l := range hl.Replication {
			if !l.OK && !l.Pending {
				link := map[string]any{"partner": l.Partner, "naming_context": l.NamingContext, "failures": l.Failures, "error": l.Error}
				if l.LastSuccess != nil {
					link["last_success"] = l.LastSuccess.UTC()
				}
				failing = append(failing, link)
			}
		}
		if len(failing) > 0 {
			out = append(out, newAlert("replication_failed", h, Critical, domainControllers,
				fmt.Sprintf("controller %s: %d replication link(s) failing", h, len(failing)), map[string]any{"links": failing}))
		}
		if sv := hl.Sysvol; sv != nil && !sv.OK {
			d := map[string]any{"role": sv.Role, "error": sv.Error}
			if sv.LastSync != nil {
				d["last_sync"] = sv.LastSync.UTC()
			}
			out = append(out, newAlert("sysvol_failed", h, Warning, domainControllers,
				"controller "+h+": SYSVOL synchronisation failing", d))
		}
		if len(hl.Errors) > 0 {
			out = append(out, newAlert("controller_errors", h, Warning, domainControllers,
				"controller "+h+": "+strings.Join(hl.Errors, "; "), map[string]any{"errors": hl.Errors}))
		}
		if outdated(s.Version, c) {
			out = append(out, newAlert("controller_outdated", h, Warning, domainControllers,
				"controller "+h+" runs an older version than the console",
				map[string]any{"console": s.Version, "companion": c.Facts.Companion, "host_console": c.Facts.Console}))
		}
	}
	if active == 1 {
		out = append(out, newAlert("single_controller", "", Info, domainControllers,
			"a single domain controller: no replica", nil))
	}
	return out, nil
}

func outdated(console string, c dc.Controller) bool {
	for _, v := range []string{c.Facts.Companion, c.Facts.Console} {
		if updates.Compare(console, v) == "outdated" {
			return true
		}
	}
	return false
}

func (s *Service) certificates(ctx context.Context) ([]Alert, error) {
	rows, err := s.pool.Query(ctx, `
SELECT hostname, status, last_error, not_after FROM endpoints
WHERE status = 'failed' OR (not_after IS NOT NULL AND not_after < $1)`, s.now().Add(certWarning))
	if err != nil {
		return nil, fmt.Errorf("certificates: %w", err)
	}
	defer rows.Close()
	var out []Alert
	now := s.now()
	for rows.Next() {
		var host, status, lastErr string
		var notAfter *time.Time
		if err := rows.Scan(&host, &status, &lastErr, &notAfter); err != nil {
			return nil, fmt.Errorf("certificates: %w", err)
		}
		if notAfter != nil && notAfter.Before(now.Add(certWarning)) {
			sev, kind, msg := Warning, "certificate_expiring", "certificate of "+host+" expires soon"
			if notAfter.Before(now.Add(certCritical)) {
				sev = Critical
			}
			if notAfter.Before(now) {
				kind, msg = "certificate_expired", "certificate of "+host+" has expired"
			}
			out = append(out, newAlert(kind, host, sev, domainCertificates, msg,
				map[string]any{"not_after": notAfter.UTC(), "error": lastErr}))
			continue
		}
		out = append(out, newAlert("certificate_failed", host, Warning, domainCertificates,
			"certificate of "+host+" could not be issued", map[string]any{"error": lastErr}))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("certificates: %w", err)
	}
	return out, nil
}

func (s *Service) backups(ctx context.Context) ([]Alert, error) {
	var enabled bool
	var since time.Time
	if err := s.pool.QueryRow(ctx, `SELECT enabled, updated_at FROM backup_settings`).Scan(&enabled, &since); err != nil {
		return nil, fmt.Errorf("backups: %w", err)
	}
	if !enabled {
		return nil, nil
	}
	var out []Alert
	var lastStatus, lastErr string
	var lastAt *time.Time
	err := s.pool.QueryRow(ctx, `
SELECT status, error, finished_at FROM backup_runs WHERE status IN ('ok', 'partial', 'failed')
ORDER BY finished_at DESC NULLS LAST, id DESC LIMIT 1`).Scan(&lastStatus, &lastErr, &lastAt)
	if err != nil && !isNoRows(err) {
		return nil, fmt.Errorf("backups: %w", err)
	}
	switch lastStatus {
	case "failed":
		out = append(out, newAlert("backup_failed", "", Warning, domainBackups, "the last backup failed",
			map[string]any{"error": lastErr, "finished_at": lastAt}))
	case "partial":
		out = append(out, newAlert("backup_partial", "", Warning, domainBackups, "the last backup is partial",
			map[string]any{"error": lastErr, "finished_at": lastAt}))
	}
	var lastOK *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT max(finished_at) FROM backup_runs WHERE status = 'ok'`).Scan(&lastOK); err != nil {
		return nil, fmt.Errorf("backups: %w", err)
	}
	now := s.now()
	if (lastOK == nil || now.Sub(*lastOK) > backupMissing) && now.Sub(since) > backupMissing {
		d := map[string]any{}
		if lastOK != nil {
			d["last_ok"] = lastOK.UTC()
		}
		out = append(out, newAlert("backup_missing", "", Warning, domainBackups, "no successful backup for 7 days", d))
	}
	return out, nil
}

func isNoRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

func (s *Service) tasks(ctx context.Context) ([]Alert, error) {
	var n int
	var kinds []string
	err := s.pool.QueryRow(ctx, `
SELECT count(*), COALESCE(array_agg(DISTINCT kind), '{}') FROM tasks WHERE status = 'failed' AND acknowledged_at IS NULL`).
		Scan(&n, &kinds)
	if err != nil {
		return nil, fmt.Errorf("tasks: %w", err)
	}
	if n == 0 {
		return nil, nil
	}
	return []Alert{newAlert("tasks_failed", "", Warning, domainTasks, fmt.Sprintf("%d failed task(s) not acknowledged", n),
		map[string]any{"count": n, "kinds": kinds})}, nil
}

func (s *Service) mail(ctx context.Context) ([]Alert, error) {
	var status, lastErr string
	if err := s.pool.QueryRow(ctx, `SELECT status, last_error FROM smtp_settings`).Scan(&status, &lastErr); err != nil {
		return nil, fmt.Errorf("smtp: %w", err)
	}
	if status != "failed" {
		return nil, nil
	}
	return []Alert{newAlert("smtp_failed", "", Warning, domainMail, "e-mails cannot be sent",
		map[string]any{"error": lastErr})}, nil
}

func (s *Service) webhooks(ctx context.Context) ([]Alert, error) {
	rows, err := s.pool.Query(ctx, `
SELECT id, COALESCE(NULLIF(name, ''), split_part(url, '?', 1)), failures, last_error FROM webhooks
WHERE enabled AND failures >= $1`, webhookFailures)
	if err != nil {
		return nil, fmt.Errorf("webhooks: %w", err)
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		var id, name, lastErr string
		var failures int
		if err := rows.Scan(&id, &name, &failures, &lastErr); err != nil {
			return nil, fmt.Errorf("webhooks: %w", err)
		}
		out = append(out, newAlert("webhook_failing", id, Warning, domainWebhooks, "webhook "+name+" is failing",
			map[string]any{"name": name, "failures": failures, "error": lastErr}))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("webhooks: %w", err)
	}
	return out, nil
}

func (s *Service) devices(ctx context.Context) ([]Alert, error) {
	var out []Alert
	var silent []string
	var n int
	err := s.pool.QueryRow(ctx, `
SELECT count(*), COALESCE((array_agg(name ORDER BY name))[1:$2], '{}') FROM devices
WHERE last_seen_at < $1`, s.now().Add(-deviceSilent), maxNames).Scan(&n, &silent)
	if err != nil {
		return nil, fmt.Errorf("devices: %w", err)
	}
	if n > 0 {
		out = append(out, newAlert("devices_silent", "", Info, domainDevices,
			fmt.Sprintf("%d computer(s) not seen for 3 days", n), map[string]any{"count": n, "names": silent}))
	}
	var failing []string
	err = s.pool.QueryRow(ctx, `
SELECT count(*), COALESCE((array_agg(name ORDER BY name))[1:$2], '{}') FROM devices
WHERE last_error <> '' AND last_seen_at >= $1`, s.now().Add(-deviceSilent), maxNames).Scan(&n, &failing)
	if err != nil {
		return nil, fmt.Errorf("devices: %w", err)
	}
	if n > 0 {
		out = append(out, newAlert("devices_errors", "", Warning, domainDevices,
			fmt.Sprintf("%d computer(s) cannot apply their policy", n), map[string]any{"count": n, "names": failing}))
	}
	// Agent self-updates (0.23.0) that failed and are not retried or
	// fixed yet.
	var updates []string
	err = s.pool.QueryRow(ctx, `
SELECT count(*), COALESCE((array_agg(name ORDER BY name))[1:$1], '{}') FROM devices WHERE update_state = 'failed'`, maxNames).
		Scan(&n, &updates)
	if err != nil {
		return nil, fmt.Errorf("devices: %w", err)
	}
	if n > 0 {
		out = append(out, newAlert("agent_updates_failed", "", Warning, domainDevices,
			fmt.Sprintf("%d agent update(s) failed", n), map[string]any{"count": n, "names": updates}))
	}
	return out, nil
}

func (s *Service) radius(ctx context.Context) ([]Alert, error) {
	rows, err := s.pool.Query(ctx, `
SELECT 'radius', d.hostname, r.running, r.error FROM radius_controllers r
JOIN domain_controllers d ON d.id = r.controller_id
WHERE d.status = 'active' AND (SELECT enabled FROM radius_settings) AND r.installed AND (NOT r.running OR r.error <> '')
UNION ALL
SELECT 'tacacs', d.hostname, t.running, t.error FROM tacacs_controllers t
JOIN domain_controllers d ON d.id = t.controller_id
WHERE d.status = 'active' AND (SELECT enabled FROM tacacs_settings) AND (NOT t.running OR t.error <> '')`)
	if err != nil {
		return nil, fmt.Errorf("radius: %w", err)
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		var proto, host, lastErr string
		var running bool
		if err := rows.Scan(&proto, &host, &running, &lastErr); err != nil {
			return nil, fmt.Errorf("radius: %w", err)
		}
		name := map[string]string{"radius": "RADIUS", "tacacs": "TACACS+"}[proto]
		msg := name + " server on " + host + " is not running"
		if running {
			msg = name + " server on " + host + ": " + lastErr
		}
		a := newAlert(proto+"_failed", host, Warning, domainNetwork, msg, map[string]any{"running": running, "error": lastErr})
		a.after = 3 * time.Minute
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("radius: %w", err)
	}
	return out, nil
}

func (s *Service) singleSignOn(ctx context.Context) ([]Alert, error) {
	if s.SSO == nil {
		return nil, nil
	}
	st, err := s.SSO(ctx)
	if err != nil {
		return nil, fmt.Errorf("sso: %w", err)
	}
	if !st.Enabled {
		return nil, nil
	}
	switch {
	case !st.Installed:
		return []Alert{newAlert("sso_not_installed", "", Critical, domainSSO,
			"single sign-on enabled but Hydra (libreds-hydra) is not installed", nil)}, nil
	case !st.Running:
		a := newAlert("sso_down", "", Critical, domainSSO, "single sign-on (Hydra) does not answer", nil)
		a.after = 2 * time.Minute
		return []Alert{a}, nil
	}
	return nil, nil
}

func (s *Service) export(ctx context.Context) ([]Alert, error) {
	if s.GELF == nil {
		return nil, nil
	}
	st, err := s.GELF.Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("gelf: %w", err)
	}
	var out []Alert
	if st.Status.State == "failing" {
		a := newAlert("gelf_failing", "", Warning, domainExport, "events cannot be sent to the GELF server",
			map[string]any{"error": st.Status.LastError, "pending": st.Status.Pending})
		a.after = 3 * time.Minute
		out = append(out, a)
	}
	if st.Enabled && st.Status.Dropped > 0 && st.Status.DroppedAt != nil && s.now().Sub(*st.Status.DroppedAt) < 24*time.Hour {
		out = append(out, newAlert("gelf_dropped", "", Warning, domainExport,
			fmt.Sprintf("%d event(s) not exported: queue full", st.Status.Dropped),
			map[string]any{"dropped": st.Status.Dropped, "since": st.Status.DroppedAt}))
	}
	return out, nil
}

func (s *Service) updates(context.Context) ([]Alert, error) {
	if s.Updates == nil {
		return nil, nil
	}
	st := s.Updates()
	if !st.Available || st.Latest == "" {
		return nil, nil
	}
	return []Alert{newAlert("update_available", "", Info, domainUpdates, "LibreDS "+st.Latest+" is available",
		map[string]any{"current": st.Current, "latest": st.Latest})}, nil
}

// sealLate: audit events waiting this long for their seal mean the
// sealing stopped.
const sealLate = 15 * time.Minute

// compliance: the last verification of the audit chain, events left
// outside it, requests of the persons near or past their deadline.
func (s *Service) compliance(ctx context.Context) ([]Alert, error) {
	var out []Alert
	var ok *bool
	var problems *int
	var verifiedAt *time.Time
	var late int64
	var open, soon, overdue int
	now := s.now()
	err := s.pool.QueryRow(ctx, `
SELECT (c.verify_result->>'ok')::boolean, (c.verify_result->>'problem_count')::integer, c.verified_at,
    (SELECT count(*) FROM audit_pending p JOIN audit_events e ON e.id = p.event_id WHERE e.occurred_at < $1),
    (SELECT count(*) FROM privacy_requests WHERE status = 'open'),
    (SELECT count(*) FROM privacy_requests WHERE status = 'open' AND due_at >= $2 AND due_at < $3),
    (SELECT count(*) FROM privacy_requests WHERE status = 'open' AND due_at < $2)
FROM audit_chain c`, now.Add(-sealLate), now, now.Add(7*24*time.Hour)).
		Scan(&ok, &problems, &verifiedAt, &late, &open, &soon, &overdue)
	if err != nil {
		return nil, fmt.Errorf("compliance: %w", err)
	}
	if ok != nil && !*ok {
		n := 0
		if problems != nil {
			n = *problems
		}
		out = append(out, newAlert("audit_chain_broken", "", Critical, domainCompliance,
			"the audit trail failed its verification", map[string]any{"problems": n, "verified_at": verifiedAt}))
	}
	if late > 0 {
		out = append(out, newAlert("audit_unsealed", "", Warning, domainCompliance,
			"audit events are waiting to be sealed", map[string]any{"count": late}))
	}
	if overdue > 0 {
		out = append(out, newAlert("privacy_overdue", "", Warning, domainCompliance,
			"requests of persons are past their deadline", map[string]any{"count": overdue}))
	}
	if soon > 0 {
		out = append(out, newAlert("privacy_due_soon", "", Info, domainCompliance,
			"requests of persons are due within a week", map[string]any{"count": soon, "open": open}))
	}
	return out, nil
}
