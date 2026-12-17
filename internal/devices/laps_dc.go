package devices

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/db"
)

// ControllerLAPS is the root password status of a domain controller's
// host, changed by its libreds-dc companion.
type ControllerLAPS struct {
	ID       string     `json:"id"`
	Hostname string     `json:"hostname"`
	Role     string     `json:"role"` // primary or replica
	LAPS     LAPSStatus `json:"laps"`
}

// SyncControllerLAPS handles the LAPS part of a companion's policy request:
// it records whether the companion can change root's password, stores its
// report and tells whether to ask for a new password.
func (s *Service) SyncControllerLAPS(ctx context.Context, id, hostname string, features []string, rep *agentproto.LAPSReport) (*agentproto.LAPSRequest, string, error) {
	supported := slices.Contains(features, agentproto.FeatureLAPS)
	// Written only when it changes (the companion asks every minute).
	if _, err := s.pool.Exec(ctx, `INSERT INTO controller_laps (controller_id, supported) VALUES ($1, $2)
ON CONFLICT (controller_id) DO UPDATE SET supported = EXCLUDED.supported WHERE controller_laps.supported <> EXCLUDED.supported`,
		id, supported); err != nil {
		return nil, "", fmt.Errorf("record LAPS support: %w", err)
	}
	st, err := readSettings(ctx, s.pool)
	if err != nil {
		return nil, "", err
	}
	return s.syncLAPS(ctx, lapsSubject{controllerLAPS, id, hostname}, st.LAPSControllers && supported, rep, st)
}

// ControllersLAPS lists the domain controllers with their root password
// status (never the password).
func (s *Service) ControllersLAPS(ctx context.Context) ([]ControllerLAPS, error) {
	st, err := readSettings(ctx, s.pool)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT dc.id, dc.hostname, dc.role, COALESCE(cl.supported, false),
COALESCE(cl.account, ''), cl.password, cl.set_at, cl.previous, cl.previous_set_at, COALESCE(cl.requested, ''),
COALESCE(cl.requested_reason, ''), cl.requested_at, COALESCE(cl.reported, ''), cl.revealed_at, COALESCE(cl.revealed_by, ''),
COALESCE(cl.last_error, ''), cl.error_at
FROM domain_controllers dc LEFT JOIN controller_laps cl ON cl.controller_id = dc.id ORDER BY dc.role, dc.hostname`)
	if err != nil {
		return nil, fmt.Errorf("list controllers LAPS: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ControllerLAPS, error) {
		var c ControllerLAPS
		var supported bool
		var l lapsRow
		err := r.Scan(&c.ID, &c.Hostname, &c.Role, &supported, &l.account, &l.password, &l.setAt, &l.previous, &l.previousSetAt,
			&l.requested, &l.reason, &l.requestedAt, &l.reported, &l.revealedAt, &l.revealedBy, &l.lastError, &l.errorAt)
		c.LAPS = st.status(l, st.LAPSControllers, supported)
		return c, err //nolint:wrapcheck // wrapped below.
	})
	if err != nil {
		return nil, fmt.Errorf("list controllers LAPS: %w", err)
	}
	return out, nil
}

// controllerSubject reads a controller and whether its companion can
// change root's password.
func controllerSubject(ctx context.Context, tx pgx.Tx, id string) (lapsSubject, bool, error) {
	var hostname string
	var supported bool
	err := tx.QueryRow(ctx, `SELECT dc.hostname, COALESCE(cl.supported, false) FROM domain_controllers dc
LEFT JOIN controller_laps cl ON cl.controller_id = dc.id WHERE dc.id::text = $1`, id).Scan(&hostname, &supported)
	if errors.Is(err, pgx.ErrNoRows) {
		return lapsSubject{}, false, ErrNotFound
	}
	if err != nil {
		return lapsSubject{}, false, fmt.Errorf("read controller: %w", err)
	}
	return lapsSubject{controllerLAPS, id, hostname}, supported, nil
}

// RevealControllerLAPS returns the root password of a controller's host,
// recorded in the audit.
func (s *Service) RevealControllerLAPS(ctx context.Context, id string) (LAPSSecret, error) {
	var out LAPSSecret
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		sub, _, err := controllerSubject(ctx, tx, id)
		if err != nil {
			return err
		}
		st, err := readSettings(ctx, tx)
		if err != nil {
			return err
		}
		out, err = s.reveal(ctx, tx, sub, st, st.LAPSControllers)
		return err
	})
	if err != nil {
		return LAPSSecret{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

// RotateControllerLAPS asks the companion for a new root password.
func (s *Service) RotateControllerLAPS(ctx context.Context, id string) (LAPSStatus, error) {
	var out LAPSStatus
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		sub, supported, err := controllerSubject(ctx, tx, id)
		if err != nil {
			return err
		}
		st, err := readSettings(ctx, tx)
		if err != nil {
			return err
		}
		out, err = s.rotate(ctx, tx, sub, st, st.LAPSControllers, supported)
		return err
	})
	if err != nil {
		return LAPSStatus{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}
