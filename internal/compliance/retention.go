package compliance

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
)

// Retention is how many days each group of logs is kept.
type Retention struct {
	// AuditDays: audit and sign-ins; closed requests of the persons.
	AuditDays int `json:"audit_days"`
	// NetworkDays: RADIUS and TACACS+ authentications.
	NetworkDays int `json:"network_days"`
	// DeliveryDays: webhook deliveries, GELF queue, resolved health
	// alerts, update and backup history.
	DeliveryDays int             `json:"delivery_days"`
	UpdatedAt    time.Time       `json:"updated_at"`
	UpdatedBy    string          `json:"updated_by,omitempty"`
	LastPurgeAt  *time.Time      `json:"last_purge_at,omitempty"`
	LastPurge    json.RawMessage `json:"last_purge,omitempty"`
}

// Limits of the retention periods (days).
var retentionLimits = map[string][2]int{
	"audit_days":    {90, 3650},
	"network_days":  {7, 3650},
	"delivery_days": {7, 3650},
}

// RetentionInput changes the retention periods; nil keeps one.
type RetentionInput struct {
	AuditDays    *int `json:"audit_days"`
	NetworkDays  *int `json:"network_days"`
	DeliveryDays *int `json:"delivery_days"`
}

// FieldErrors maps a field to an error code.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return "invalid fields" }

// Retention returns the retention periods and the last purge.
func (s *Service) Retention(ctx context.Context) (Retention, error) {
	var r Retention
	err := s.pool.QueryRow(ctx, `
SELECT audit_days, network_days, delivery_days, updated_at, updated_by, last_purge_at, last_purge FROM retention_settings`).
		Scan(&r.AuditDays, &r.NetworkDays, &r.DeliveryDays, &r.UpdatedAt, &r.UpdatedBy, &r.LastPurgeAt, &r.LastPurge)
	if err != nil {
		return r, fmt.Errorf("retention settings: %w", err)
	}
	if string(r.LastPurge) == "{}" {
		r.LastPurge = nil
	}
	return r, nil
}

type retentionView struct {
	AuditDays    int `json:"audit_days"`
	NetworkDays  int `json:"network_days"`
	DeliveryDays int `json:"delivery_days"`
}

// UpdateRetention changes the retention periods (FieldErrors: "range").
// A shorter period applies at the next purge.
func (s *Service) UpdateRetention(ctx context.Context, in RetentionInput) (Retention, error) {
	errs := FieldErrors{}
	for name, v := range map[string]*int{"audit_days": in.AuditDays, "network_days": in.NetworkDays, "delivery_days": in.DeliveryDays} {
		if v != nil && (*v < retentionLimits[name][0] || *v > retentionLimits[name][1]) {
			errs[name] = "range"
		}
	}
	if len(errs) > 0 {
		return Retention{}, errs
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var before retentionView
		if err := tx.QueryRow(ctx, `SELECT audit_days, network_days, delivery_days FROM retention_settings FOR UPDATE`).
			Scan(&before.AuditDays, &before.NetworkDays, &before.DeliveryDays); err != nil {
			return fmt.Errorf("retention settings: %w", err)
		}
		after := before
		for v, dst := range map[*int]*int{in.AuditDays: &after.AuditDays, in.NetworkDays: &after.NetworkDays, in.DeliveryDays: &after.DeliveryDays} {
			if v != nil {
				*dst = *v
			}
		}
		if after == before {
			return nil
		}
		if _, err := tx.Exec(ctx, `
UPDATE retention_settings SET audit_days = $1, network_days = $2, delivery_days = $3, updated_at = now(), updated_by = $4`,
			after.AuditDays, after.NetworkDays, after.DeliveryDays, audit.ActorFrom(ctx).Name); err != nil {
			return fmt.Errorf("update retention: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "retention.update", TargetType: "settings", TargetName: "retention",
			Before: before, After: after})
	})
	if err != nil {
		return Retention{}, err //nolint:wrapcheck // wrapped in the callback.
	}
	return s.Retention(ctx)
}

// PurgeResult is what a purge deleted, per log.
type PurgeResult struct {
	Audit             int64   `json:"audit"`
	Anchor            *Anchor `json:"anchor,omitempty"`
	RADIUS            int64   `json:"radius"`
	TACACS            int64   `json:"tacacs"`
	WebhookDeliveries int64   `json:"webhook_deliveries"`
	GELFQueue         int64   `json:"gelf_queue"`
	HealthAlerts      int64   `json:"health_alerts"`
	UpdateRuns        int64   `json:"update_runs"`
	BackupRuns        int64   `json:"backup_runs"`
	PrivacyRequests   int64   `json:"privacy_requests"`
}

func (p PurgeResult) total() int64 {
	return p.Audit + p.RADIUS + p.TACACS + p.WebhookDeliveries + p.GELFQueue + p.HealthAlerts + p.UpdateRuns +
		p.BackupRuns + p.PrivacyRequests
}

// Purge deletes what is past its retention period, records the result
// (retention.purge in the audit when something went) and returns it.
func (s *Service) Purge(ctx context.Context) (PurgeResult, error) {
	var res PurgeResult
	r, err := s.Retention(ctx)
	if err != nil {
		return res, err
	}
	now := s.now()
	day := func(n int) time.Time { return now.AddDate(0, 0, -n) }
	if res.Audit, res.Anchor, err = s.purgeChain(ctx, day(r.AuditDays)); err != nil {
		return res, err
	}
	for _, d := range []struct {
		dst  *int64
		sql  string
		days int
	}{
		{&res.RADIUS, `DELETE FROM radius_events WHERE at < $1`, r.NetworkDays},
		{&res.TACACS, `DELETE FROM tacacs_events WHERE at < $1`, r.NetworkDays},
		{&res.WebhookDeliveries, `DELETE FROM webhook_deliveries WHERE state <> 'pending' AND finished_at < $1`, r.DeliveryDays},
		{&res.GELFQueue, `DELETE FROM gelf_outbox WHERE created_at < $1`, r.DeliveryDays},
		{&res.HealthAlerts, `DELETE FROM health_alerts WHERE resolved_at < $1`, r.DeliveryDays},
		{&res.UpdateRuns, `DELETE FROM update_runs WHERE status IN ('ok', 'failed') AND coalesce(finished_at, created_at) < $1`, r.DeliveryDays},
		// The archives still on disk stay listed, and so does the last
		// successful backup.
		{&res.BackupRuns, `
DELETE FROM backup_runs WHERE status IN ('ok', 'partial', 'failed') AND NOT local_present
  AND coalesce(finished_at, created_at) < $1
  AND id <> coalesce((SELECT max(id) FROM backup_runs WHERE status = 'ok'), 0)`, r.DeliveryDays},
		// Closed requests, unless pseudonymized events still name them.
		{&res.PrivacyRequests, `
DELETE FROM privacy_requests p WHERE status <> 'open' AND closed_at < $1
  AND NOT EXISTS (SELECT 1 FROM audit_seals s WHERE s.erased_by = p.id)`, r.AuditDays},
	} {
		tag, err := s.pool.Exec(ctx, d.sql, day(d.days))
		if err != nil {
			return res, fmt.Errorf("purge: %w", err)
		}
		*d.dst = tag.RowsAffected()
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE retention_settings SET last_purge_at = $1, last_purge = $2`, now, res); err != nil {
			return fmt.Errorf("record purge: %w", err)
		}
		if res.total() == 0 {
			return nil
		}
		return audit.Record(audit.WithActor(ctx, audit.System), tx, audit.Entry{
			Action: "retention.purge", TargetType: "settings", TargetName: "retention", Details: res,
		})
	})
	return res, err //nolint:wrapcheck // wrapped in the callback.
}
