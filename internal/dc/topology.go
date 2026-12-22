package dc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/updates"
)

// Replication actions asked from the console, run by the companions.

var (
	// ErrCompanionOutdated means the companion does not run the job yet.
	ErrCompanionOutdated = errors.New("the companion must be updated first")
	// ErrJobPending means the same action already waits for the companion.
	ErrJobPending = errors.New("the same action is already queued")
	// ErrUnknownPartner means the controller has no inbound link from it.
	ErrUnknownPartner = errors.New("no replication link from this partner")
	// ErrHoldsRoles means the controller already holds the FSMO roles.
	ErrHoldsRoles = errors.New("the controller already holds the FSMO roles")
)

// mainRoles are the five FSMO roles of a domain (as the companion reports
// them).
var mainRoles = []string{"SchemaMaster", "InfrastructureMaster", "RidAllocationMaster", "PdcEmulationMaster", "DomainNamingMaster"}

// HoldsRoles tells whether the controller reported the five roles.
func HoldsRoles(c Controller) bool {
	for _, r := range mainRoles {
		if !slices.Contains(c.Health.FSMO, r) {
			return false
		}
	}
	return true
}

// supports tells whether the companion runs jobs that came with version
// since: a development build (no version) is trusted.
func supports(c Controller, since string) bool {
	return updates.Compare(since, c.Facts.Companion) != "outdated"
}

// queueAction checks the controller and queues a job once; entry, if not
// nil, is recorded in the audit.
func (s *Service) queueAction(ctx context.Context, id, kind, since string, check func(Controller) (any, error), entry func(Controller) audit.Entry) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped in the callback.
		c, err := s.get(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT id FROM domain_controllers WHERE id = $1 FOR UPDATE`, c.ID); err != nil {
			return fmt.Errorf("lock controller: %w", err)
		}
		if c.Status != StatusActive {
			return ErrState
		}
		if !supports(c, since) {
			return ErrCompanionOutdated
		}
		var busy bool
		if err := tx.QueryRow(ctx, `
SELECT EXISTS (SELECT 1 FROM dc_jobs WHERE controller_id = $1 AND kind = $2 AND status IN ('pending', 'running'))`,
			c.ID, kind).Scan(&busy); err != nil {
			return fmt.Errorf("find %s job: %w", kind, err)
		}
		if busy {
			return ErrJobPending
		}
		payload, err := check(c)
		if err != nil {
			return err
		}
		if err := s.enqueueJob(ctx, tx, c.ID, kind, payload); err != nil {
			return err
		}
		if entry == nil {
			return nil
		}
		return audit.Record(ctx, tx, entry(c)) //nolint:wrapcheck // audit wraps.
	})
}

// Replicate makes a controller pull every partition it replicates from
// partner (its inbound links) now.
func (s *Service) Replicate(ctx context.Context, id, partner string) error {
	partner = strings.TrimSpace(partner)
	var ncs []string
	return s.queueAction(ctx, id, dcproto.JobReplicate, dcproto.TopologyJobsVersion,
		func(c Controller) (any, error) {
			for _, l := range c.Health.Replication {
				if strings.EqualFold(l.Partner, partner) && !slices.Contains(ncs, l.NamingContext) {
					ncs = append(ncs, l.NamingContext)
				}
			}
			if len(ncs) == 0 {
				return nil, ErrUnknownPartner
			}
			slices.Sort(ncs)
			return dcproto.ReplicatePayload{Source: partner, NamingContexts: ncs}, nil
		},
		func(c Controller) audit.Entry {
			return audit.Entry{Action: "dc.replicate", TargetType: "domain_controller", TargetID: c.ID, TargetName: c.Hostname,
				Details: map[string]any{"source": partner, "naming_contexts": ncs}}
		})
}

// TransferFSMO moves the FSMO roles to a controller.
func (s *Service) TransferFSMO(ctx context.Context, id string) error {
	var from string
	return s.queueAction(ctx, id, dcproto.JobFSMOTransfer, dcproto.TopologyJobsVersion,
		func(c Controller) (any, error) {
			if HoldsRoles(c) {
				return nil, ErrHoldsRoles
			}
			all, err := s.List(ctx)
			if err != nil {
				return nil, err
			}
			for _, o := range all {
				if o.ID != c.ID && len(o.Health.FSMO) > 0 {
					from = o.Hostname
				}
			}
			return struct{}{}, nil
		},
		func(c Controller) audit.Entry {
			return audit.Entry{Action: "dc.fsmo_transfer", TargetType: "domain_controller", TargetID: c.ID, TargetName: c.Hostname,
				Details: map[string]any{"from": from}}
		})
}

// SupportsUpdates tells whether the controller's companion runs the
// update job.
func SupportsUpdates(c Controller) bool { return supports(c, dcproto.UpdateJobsVersion) }

// QueueUpdate asks the companion to upgrade the LibreDS packages of its
// host (the update service records the audit).
func (s *Service) QueueUpdate(ctx context.Context, id string, run int64, version string) error {
	return s.queueAction(ctx, id, dcproto.JobUpdate, dcproto.UpdateJobsVersion,
		func(Controller) (any, error) { return dcproto.UpdatePayload{RunID: run, Version: version}, nil }, nil)
}
