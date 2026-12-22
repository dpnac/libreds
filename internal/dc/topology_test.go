package dc

import (
	"context"
	"errors"
	"testing"

	"github.com/dpnac/libreds/internal/dcproto"
)

func TestTopologyJobs(t *testing.T) {
	s, ids := newService(t, "10.0.0.10")
	ctx := context.Background()
	dc1 := enroll(t, s, ids["dc1"], "dc1")
	dc2 := enroll(t, s, ids["dc2"], "dc2")
	set := func(id, health, companion string) {
		t.Helper()
		if _, err := s.pool.Exec(ctx, `
UPDATE domain_controllers SET status = 'active', samba_bound = true, health = $2::jsonb,
    facts = jsonb_set(facts, '{companion_version}', to_jsonb($3::text)) WHERE id = $1`, id, health, companion); err != nil {
			t.Fatal(err)
		}
	}
	set(dc1.ID, `{"fsmo": ["SchemaMaster","InfrastructureMaster","RidAllocationMaster","PdcEmulationMaster","DomainNamingMaster"]}`, "0.17.0")
	set(dc2.ID, `{"replication": [
		{"partner": "DC1", "naming_context": "DC=entreprise,DC=lan", "ok": false, "failures": 3},
		{"partner": "DC1", "naming_context": "CN=Configuration,DC=entreprise,DC=lan", "ok": true, "failures": 0}]}`, "0.16.0")

	if err := s.Replicate(ctx, dc2.ID, "DC1"); !errors.Is(err, ErrCompanionOutdated) {
		t.Fatalf("old companion: %v", err)
	}
	set(dc2.ID, `{"replication": [
		{"partner": "DC1", "naming_context": "DC=entreprise,DC=lan", "ok": false, "failures": 3},
		{"partner": "DC1", "naming_context": "CN=Configuration,DC=entreprise,DC=lan", "ok": true, "failures": 0}]}`, "0.17.0")
	if err := s.Replicate(ctx, dc2.ID, "DC9"); !errors.Is(err, ErrUnknownPartner) {
		t.Fatalf("unknown partner: %v", err)
	}
	if err := s.Replicate(ctx, dc2.ID, "dc1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Replicate(ctx, dc2.ID, "DC1"); !errors.Is(err, ErrJobPending) {
		t.Fatalf("second request: %v", err)
	}
	var sealed []byte
	if err := s.pool.QueryRow(ctx, `SELECT payload FROM dc_jobs WHERE controller_id = $1 AND kind = $2`, dc2.ID, dcproto.JobReplicate).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	body, err := s.box.Open(sealed, jobAD(dc2.ID, dcproto.JobReplicate))
	if err != nil || string(body) != `{"source":"dc1","naming_contexts":["CN=Configuration,DC=entreprise,DC=lan","DC=entreprise,DC=lan"]}` {
		t.Fatalf("payload = %s, %v", body, err)
	}

	if err := s.TransferFSMO(ctx, dc1.ID); !errors.Is(err, ErrHoldsRoles) {
		t.Fatalf("transfer to the holder: %v", err)
	}
	if err := s.TransferFSMO(ctx, dc2.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.TransferFSMO(ctx, dc2.ID); !errors.Is(err, ErrJobPending) {
		t.Fatalf("second transfer: %v", err)
	}
	var details string
	if err := s.pool.QueryRow(ctx, `SELECT details::text FROM audit_events WHERE action = 'dc.fsmo_transfer'`).Scan(&details); err != nil || details != `{"from": "dc1"}` {
		t.Fatalf("audit = %s, %v", details, err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE domain_controllers SET status = 'failed' WHERE id = $1`, dc1.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Replicate(ctx, dc1.ID, "DC2"); !errors.Is(err, ErrState) {
		t.Fatalf("inactive controller: %v", err)
	}
}

func TestQueueUpdate(t *testing.T) {
	s, ids := newService(t, "10.0.0.10")
	ctx := context.Background()
	dc2 := enroll(t, s, ids["dc2"], "dc2")
	set := func(companion string) {
		t.Helper()
		if _, err := s.pool.Exec(ctx, `
UPDATE domain_controllers SET status = 'active', samba_bound = true,
    facts = jsonb_set(facts, '{companion_version}', to_jsonb($2::text)) WHERE id = $1`, dc2.ID, companion); err != nil {
			t.Fatal(err)
		}
	}
	set("0.17.0")
	if err := s.QueueUpdate(ctx, dc2.ID, 4, "0.18.0"); !errors.Is(err, ErrCompanionOutdated) {
		t.Fatalf("old companion: %v", err)
	}
	set("0.18.0")
	c, _ := s.Get(ctx, dc2.ID)
	if !SupportsUpdates(c) {
		t.Error("SupportsUpdates")
	}
	if err := s.QueueUpdate(ctx, dc2.ID, 4, "0.18.1"); err != nil {
		t.Fatal(err)
	}
	if err := s.QueueUpdate(ctx, dc2.ID, 5, "0.18.1"); !errors.Is(err, ErrJobPending) {
		t.Fatalf("second: %v", err)
	}
	var sealed []byte
	if err := s.pool.QueryRow(ctx, `SELECT payload FROM dc_jobs WHERE controller_id = $1 AND kind = $2`, dc2.ID, dcproto.JobUpdate).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	body, err := s.box.Open(sealed, jobAD(dc2.ID, dcproto.JobUpdate))
	if err != nil || string(body) != `{"run_id":4,"version":"0.18.1"}` {
		t.Fatalf("payload = %s, %v", body, err)
	}
}
