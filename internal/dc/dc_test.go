package dc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/tasks"
	"github.com/dpnac/libreds/internal/testdb"
)

func newService(t *testing.T, address string) (*Service, map[string]string) {
	t.Helper()
	pool := testdb.New(t)
	box, err := secretbox.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	o := org.Organization{Name: "Entreprise", ADDomain: "entreprise.lan", MailDomain: "entreprise.fr", LoginFormat: "p.nom"}
	o.Normalize()
	if err := org.Create(ctx, pool, o, []org.DomainController{
		{Role: org.RolePrimary, Hostname: "dc1", Address: address},
		{Role: org.RoleReplica, Hostname: "dc2", Address: "10.0.0.11"},
	}); err != nil {
		t.Fatal(err)
	}
	s := NewService(pool, box, tasks.New(pool, slog.New(slog.NewTextHandler(io.Discard, nil))))
	cs, err := s.List(ctx)
	if err != nil || len(cs) != 2 {
		t.Fatalf("List = %v, %v", cs, err)
	}
	return s, map[string]string{cs[0].Hostname: cs[0].ID, cs[1].Hostname: cs[1].ID}
}

func enroll(t *testing.T, s *Service, id, hostname string) Controller {
	t.Helper()
	ctx := context.Background()
	tok, _, err := s.CreateEnrollToken(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := s.Enroll(ctx, dcproto.EnrollRequest{Token: tok, Hostname: hostname, Facts: dcproto.Facts{OS: "Debian GNU/Linux 13 (trixie)", BindRevision: dcproto.BindRevision}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.ControllerID != id || resp.Secret == "" {
		t.Fatalf("enroll = %+v", resp)
	}
	if _, err := s.Enroll(ctx, dcproto.EnrollRequest{Token: tok, Hostname: hostname}); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("token reused: %v", err)
	}
	c, err := s.Authenticate(ctx, resp.Secret)
	if err != nil || c.ID != id {
		t.Fatalf("Authenticate = %+v, %v", c, err)
	}
	return c
}

func TestEnrollmentAndJobs(t *testing.T) {
	s, ids := newService(t, "10.0.0.10")
	ctx := context.Background()

	// Wrong host name: refused, token kept, failure audited.
	tok, _, err := s.CreateEnrollToken(ctx, ids["dc1"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enroll(ctx, dcproto.EnrollRequest{Token: tok, Hostname: "srv-autre"}); !errors.Is(err, ErrHostnameMismatch) {
		t.Fatalf("mismatch = %v", err)
	}
	var failures int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'dc.enroll' AND outcome = 'failure'`).Scan(&failures); err != nil || failures != 1 {
		t.Fatalf("audited failures = %d, %v", failures, err)
	}
	if _, err := s.Authenticate(ctx, "nope"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Authenticate(bad) = %v", err)
	}

	dc1 := enroll(t, s, ids["dc1"], "DC1.entreprise.lan")
	if dc1.Status != StatusEnrolled {
		t.Fatalf("status = %s", dc1.Status)
	}
	// The replica cannot install before the primary.
	dc2 := enroll(t, s, ids["dc2"], "dc2")
	if err := s.Install(ctx, dc2.ID); !errors.Is(err, ErrPrimaryNotReady) {
		t.Fatalf("replica first = %v", err)
	}
	if job, err := s.Poll(ctx, dc1); err != nil || job != nil {
		t.Fatalf("idle poll = %v, %v", job, err)
	}
	if err := s.Install(ctx, dc1.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Install(ctx, dc1.ID); !errors.Is(err, ErrState) {
		t.Fatalf("second install = %v", err)
	}
	job, err := s.Poll(ctx, dc1)
	if err != nil || job == nil || job.Kind != dcproto.JobProvision {
		t.Fatalf("poll = %+v, %v", job, err)
	}
	var p dcproto.ProvisionPayload
	if err := json.Unmarshal(job.Payload, &p); err != nil || p.Realm != "ENTREPRISE.LAN" || p.Domain != "ENTREPRISE" || len(p.AdminPassword) < 20 {
		t.Fatalf("payload = %+v, %v", p, err)
	}
	// The payload is sealed at rest.
	var raw []byte
	if err := s.pool.QueryRow(ctx, `SELECT payload FROM dc_jobs WHERE id = $1`, job.ID).Scan(&raw); err != nil || bytes.Contains(raw, []byte(p.AdminPassword)) {
		t.Fatalf("payload stored in clear (%v)", err)
	}
	// Another controller cannot report on this job.
	if err := s.Result(ctx, dc2, job.ID, dcproto.JobResult{OK: true}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign result = %v", err)
	}
	if err := s.Result(ctx, dc1, job.ID, dcproto.JobResult{OK: false, Error: "samba-tool: échec", Output: "log"}); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.Get(ctx, dc1.ID); c.Status != StatusFailed || c.Error != "samba-tool: échec" || c.Jobs[0].Status != "failed" {
		t.Fatalf("after failure = %+v", c)
	}
	if err := s.Result(ctx, dc1, job.ID, dcproto.JobResult{OK: true}); !errors.Is(err, ErrState) {
		t.Fatalf("double result = %v", err)
	}
	// Retry after a failure.
	if err := s.Install(ctx, dc1.ID); err != nil {
		t.Fatal(err)
	}
	if job, err = s.Poll(ctx, dc1); err != nil || job == nil {
		t.Fatal(err)
	}
	if err := s.Result(ctx, dc1, job.ID, dcproto.JobResult{OK: true, CACert: "pas un certificat"}); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.Get(ctx, dc1.ID); c.Status != StatusFailed {
		t.Fatalf("bad CA accepted: %+v", c)
	}
	if err := s.Heartbeat(ctx, dc1, dcproto.Health{SambaRunning: true, FSMO: []string{"PDC"}}); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.Get(ctx, dc1.ID); !c.Health.SambaRunning || c.LastSeenAt == nil {
		t.Fatalf("health = %+v", c.Health)
	}
	// Facts sent with the health replace the enrollment ones; a health
	// without facts keeps them.
	if err := s.Heartbeat(ctx, dc1, dcproto.Health{SambaRunning: true, Facts: &dcproto.Facts{Companion: "0.2.0", OS: "Debian GNU/Linux 13 (trixie)", BindRevision: dcproto.BindRevision}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Heartbeat(ctx, dc1, dcproto.Health{SambaRunning: true}); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.Get(ctx, dc1.ID); c.Facts.Companion != "0.2.0" || c.Health.Facts != nil {
		t.Fatalf("facts = %+v, health = %+v", c.Facts, c.Health)
	}
	if _, err := s.Directory(ctx); !errors.Is(err, ErrNotReady) {
		t.Fatalf("Directory before install = %v", err)
	}
	if _, err := s.TakeAdminPassword(ctx); !errors.Is(err, ErrNotReady) {
		t.Fatalf("TakeAdminPassword before install = %v", err)
	}
}

// TestInstallAgainstSamba runs provision → bootstrap → join → SYSVOL jobs,
// with the test DC (scripts/samba-testdc.sh) standing in for the primary.
func TestInstallAgainstSamba(t *testing.T) {
	addr := os.Getenv("LIBREDS_TEST_SAMBA_ADDRESS")
	if addr == "" {
		t.Skip("LIBREDS_TEST_SAMBA_ADDRESS not set")
	}
	ca, err := os.ReadFile(os.Getenv("LIBREDS_TEST_SAMBA_CA"))
	if err != nil {
		t.Fatal(err)
	}
	s, ids := newService(t, addr)
	ctx := context.Background()
	dc1 := enroll(t, s, ids["dc1"], "dc1")
	if err := s.Install(ctx, dc1.ID); err != nil {
		t.Fatal(err)
	}
	job, err := s.Poll(ctx, dc1)
	if err != nil || job == nil {
		t.Fatal(err)
	}
	// The test DC already exists: use its Administrator password.
	if err := s.storeSecret(ctx, s.pool, "admin_password", os.Getenv("LIBREDS_TEST_SAMBA_PASSWORD")); err != nil {
		t.Fatal(err)
	}
	if err := s.Result(ctx, dc1, job.ID, dcproto.JobResult{OK: true, CACert: string(ca)}); err != nil {
		t.Fatal(err)
	}
	var queued int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE kind = $1`, TaskBootstrap).Scan(&queued); err != nil || queued != 1 {
		t.Fatalf("bootstrap queued = %d, %v", queued, err)
	}
	if err := s.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	d, err := s.Directory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Ping(ctx); err != nil {
		t.Fatalf("bind as the service account: %v", err)
	}
	ous, err := d.OUs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var found int
	for _, o := range ous {
		if o.DN == d.UsersOU() || o.DN == d.GroupsOU() {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("OU layout missing: %+v", ous)
	}
	// Bootstrap again (task retried): still fine.
	if err := s.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}

	// The Administrator password is shown once.
	if ok, _ := s.AdminPasswordAvailable(ctx); !ok {
		t.Fatal("admin password not available")
	}
	pw, err := s.TakeAdminPassword(ctx)
	if err != nil || pw != os.Getenv("LIBREDS_TEST_SAMBA_PASSWORD") {
		t.Fatalf("TakeAdminPassword = %v", err)
	}
	if _, err := s.TakeAdminPassword(ctx); !errors.Is(err, ErrNoAdminPassword) {
		t.Fatalf("second TakeAdminPassword = %v", err)
	}

	// A new Administrator password, shown once; then the test DC's own
	// password is put back.
	rotated, err := s.RotateAdminPassword(ctx)
	if err != nil || rotated == "" || rotated == pw {
		t.Fatalf("RotateAdminPassword = %v", err)
	}
	asAdmin, err := s.connector(ctx, AdminAccount, rotated)
	if err != nil {
		t.Fatal(err)
	}
	if err := asAdmin.Ping(ctx); err != nil {
		t.Fatalf("bind with the new Administrator password: %v", err)
	}
	if err := d.SetPasswordByLogin(ctx, AdminAccount, pw); err != nil {
		t.Fatalf("restore the test DC password: %v", err)
	}
	var rotations int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'directory.admin_password_rotate' AND outcome = 'success'`).Scan(&rotations); err != nil || rotations != 1 {
		t.Fatalf("rotation audited %d times, %v", rotations, err)
	}
	if err := d.SetPasswordByLogin(ctx, "no-such-account", pw); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("unknown account = %v", err)
	}

	// Replica: join with the service account, then SYSVOL jobs on both.
	dc2 := enroll(t, s, ids["dc2"], "dc2")
	if err := s.Install(ctx, dc2.ID); err != nil {
		t.Fatal(err)
	}
	job, err = s.Poll(ctx, dc2)
	if err != nil || job == nil || job.Kind != dcproto.JobJoin {
		t.Fatalf("join job = %+v, %v", job, err)
	}
	var jp dcproto.JoinPayload
	if err := json.Unmarshal(job.Payload, &jp); err != nil || jp.User != ServiceAccount || jp.PrimaryAddress != addr || jp.Password == "" {
		t.Fatalf("join payload = %+v, %v", jp, err)
	}
	if err := s.Result(ctx, dc2, job.ID, dcproto.JobResult{OK: true, CACert: string(ca)}); err != nil {
		t.Fatal(err)
	}
	src, err := s.Poll(ctx, dc1)
	if err != nil || src == nil || src.Kind != dcproto.JobSysvolSource {
		t.Fatalf("sysvol source = %+v, %v", src, err)
	}
	tgt, err := s.Poll(ctx, dc2)
	if err != nil || tgt == nil || tgt.Kind != dcproto.JobSysvolTarget {
		t.Fatalf("sysvol target = %+v, %v", tgt, err)
	}
	var sp dcproto.SysvolSourcePayload
	var tp dcproto.SysvolTargetPayload
	_ = json.Unmarshal(src.Payload, &sp)
	_ = json.Unmarshal(tgt.Payload, &tp)
	if len(sp.Replicas) != 1 || sp.Replicas[0] != "10.0.0.11" || sp.Secret == "" || sp.Secret != tp.Secret || tp.PrimaryAddress != addr {
		t.Fatalf("sysvol payloads = %+v / %+v", sp, tp)
	}

	// Active controllers get their Samba limited to their address, once.
	bindJob := func(id string) (Controller, *dcproto.Job) {
		t.Helper()
		c, err := s.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		j, err := s.Poll(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		return c, j
	}
	dc1, job = bindJob(dc1.ID)
	var bp dcproto.BindPayload
	if job == nil || job.Kind != dcproto.JobBindAddress || json.Unmarshal(job.Payload, &bp) != nil ||
		bp.Address != addr || bp.Hostname != "dc1" || bp.DNSDomain != "entreprise.lan" {
		t.Fatalf("bind job = %+v (%+v)", job, bp)
	}
	if err := s.Result(ctx, dc1, job.ID, dcproto.JobResult{OK: true}); err != nil {
		t.Fatal(err)
	}
	if dc1, job = bindJob(dc1.ID); job != nil || !dc1.sambaBound || dc1.Status != StatusActive {
		t.Fatalf("after bind: job %+v, controller %+v", job, dc1)
	}
	// Bound again after an upgrade (migration resetting samba_bound): at
	// once, a job that succeeded does not count.
	if _, err := s.pool.Exec(ctx, `UPDATE domain_controllers SET samba_bound = false WHERE id = $1`, dc1.ID); err != nil {
		t.Fatal(err)
	}
	// Not before the companion is upgraded: an older one would run the
	// job without the new repairs and the controller would count as bound.
	if err := s.Heartbeat(ctx, dc1, dcproto.Health{Facts: &dcproto.Facts{Companion: "0.1.0", BindRevision: dcproto.BindRevision - 1}}); err != nil {
		t.Fatal(err)
	}
	if dc1, job = bindJob(dc1.ID); job != nil {
		t.Fatalf("bind job for an older companion: %+v", job)
	}
	if err := s.Heartbeat(ctx, dc1, dcproto.Health{Facts: &dcproto.Facts{Companion: "0.2.0", BindRevision: dcproto.BindRevision}}); err != nil {
		t.Fatal(err)
	}
	if dc1, job = bindJob(dc1.ID); job == nil || job.Kind != dcproto.JobBindAddress {
		t.Fatalf("rebind job = %+v", job)
	}
	if err := s.Result(ctx, dc1, job.ID, dcproto.JobResult{OK: true}); err != nil {
		t.Fatal(err)
	}
	// A failure (older companion) is retried an hour later, not at once.
	dc2, job = bindJob(dc2.ID)
	if job == nil || job.Kind != dcproto.JobBindAddress {
		t.Fatalf("dc2 bind job = %+v", job)
	}
	if err := s.Result(ctx, dc2, job.ID, dcproto.JobResult{Error: "type de tâche inconnu"}); err != nil {
		t.Fatal(err)
	}
	if dc2, job = bindJob(dc2.ID); job != nil || dc2.sambaBound || dc2.Status != StatusActive {
		t.Fatalf("after a failed bind: job %+v, controller %+v", job, dc2)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE dc_jobs SET created_at = now() - interval '2 hours' WHERE kind = 'bind_address'`); err != nil {
		t.Fatal(err)
	}
	if _, job = bindJob(dc2.ID); job == nil || job.Kind != dcproto.JobBindAddress {
		t.Fatalf("bind not retried: %+v", job)
	}

	// dc2 sits behind a NAT: the primary also serves SYSVOL to the address
	// it reaches the console from, once.
	dc2, _ = s.Get(ctx, dc2.ID)
	if err := s.NoteAddress(ctx, dc2, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := s.NoteAddress(ctx, dc2, "198.51.100.20"); err != nil {
		t.Fatal(err)
	}
	if dc2, _ = s.Get(ctx, dc2.ID); dc2.SeenAddress != "198.51.100.20" {
		t.Fatalf("seen address = %q", dc2.SeenAddress)
	}
	if err := s.NoteAddress(ctx, dc2, "198.51.100.20"); err != nil {
		t.Fatal(err)
	}
	dc1, _ = s.Get(ctx, dc1.ID)
	src, err = s.Poll(ctx, dc1)
	if err != nil || src == nil || src.Kind != dcproto.JobSysvolSource {
		t.Fatalf("sysvol source after NAT = %+v, %v", src, err)
	}
	sp = dcproto.SysvolSourcePayload{}
	_ = json.Unmarshal(src.Payload, &sp)
	if len(sp.Replicas) != 2 || sp.Replicas[0] != "10.0.0.11" || sp.Replicas[1] != "198.51.100.20" {
		t.Fatalf("sysvol replicas = %v", sp.Replicas)
	}
	if again, _ := s.Poll(ctx, dc1); again != nil {
		t.Fatalf("SYSVOL reconfigured twice: %+v", again)
	}
	if sp.TLS {
		t.Fatal("SYSVOL through TLS before the companions can")
	}

	// Every companion can copy SYSVOL through TLS (upgraded): the
	// replication moves to TLS once (audit item 11).
	for {
		if j, _ := s.Poll(ctx, dc2); j == nil {
			break
		}
	}
	if _, err := s.pool.Exec(ctx, `UPDATE domain_controllers SET facts = facts || '{"sysvol_tls": true}'`); err != nil {
		t.Fatal(err)
	}
	dc1, _ = s.Get(ctx, dc1.ID)
	src, err = s.Poll(ctx, dc1)
	sp = dcproto.SysvolSourcePayload{}
	if err != nil || src == nil || src.Kind != dcproto.JobSysvolSource || json.Unmarshal(src.Payload, &sp) != nil || !sp.TLS {
		t.Fatalf("sysvol source through TLS = %+v, %v", src, err)
	}
	dc2, _ = s.Get(ctx, dc2.ID)
	tgt, err = s.Poll(ctx, dc2)
	tp = dcproto.SysvolTargetPayload{}
	if err != nil || tgt == nil || tgt.Kind != dcproto.JobSysvolTarget || json.Unmarshal(tgt.Payload, &tp) != nil || !tp.TLS {
		t.Fatalf("sysvol target through TLS = %+v, %v", tgt, err)
	}
	if again, _ := s.Poll(ctx, dc1); again != nil {
		t.Fatalf("SYSVOL moved to TLS twice: %+v", again)
	}
	if again, _ := s.Poll(ctx, dc2); again != nil {
		t.Fatalf("SYSVOL moved to TLS twice (replica): %+v", again)
	}
	var seen int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'dc.seen_address'`).Scan(&seen); err != nil || seen != 1 {
		t.Fatalf("seen address audited %d times, %v", seen, err)
	}
	// Seen at its declared address: nothing to show.
	if err := s.NoteAddress(ctx, dc1, addr); err != nil {
		t.Fatal(err)
	}
	if dc1, _ = s.Get(ctx, dc1.ID); dc1.SeenAddress != "" {
		t.Fatalf("primary seen address = %q", dc1.SeenAddress)
	}
}

func TestConsoleCertsJob(t *testing.T) {
	s, ids := newService(t, "10.0.0.10")
	ctx := context.Background()
	c := enroll(t, s, ids["dc1"], "dc1")
	if _, err := s.pool.Exec(ctx, `UPDATE domain_controllers SET status = 'active', samba_bound = true WHERE id = $1`, c.ID); err != nil {
		t.Fatal(err)
	}
	poll := func() (Controller, *dcproto.Job) {
		t.Helper()
		c, err := s.Get(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		j, err := s.Poll(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		return c, j
	}
	if _, j := poll(); j != nil {
		t.Fatalf("job without certificates: %+v", j)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE acme_settings SET generation = 2`); err != nil {
		t.Fatal(err)
	}
	c, j := poll()
	if j == nil || j.Kind != dcproto.JobConsoleCerts {
		t.Fatalf("job = %+v", j)
	}
	var p dcproto.ConsoleCertsPayload
	if err := json.Unmarshal(j.Payload, &p); err != nil || p.Generation != 2 || p.Certs == nil {
		t.Fatalf("payload = %s, %v", j.Payload, err)
	}
	// A failure is retried an hour later only.
	if err := s.Result(ctx, c, j.ID, dcproto.JobResult{Error: "disque plein"}); err != nil {
		t.Fatal(err)
	}
	if _, j := poll(); j != nil {
		t.Fatalf("failed job handed out again at once: %+v", j)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE dc_jobs SET created_at = now() - interval '2 hours'`); err != nil {
		t.Fatal(err)
	}
	c, j = poll()
	if j == nil || j.Kind != dcproto.JobConsoleCerts {
		t.Fatalf("job after an hour = %+v", j)
	}
	if err := s.Result(ctx, c, j.ID, dcproto.JobResult{OK: true}); err != nil {
		t.Fatal(err)
	}
	c, j = poll()
	if j != nil || c.TLSGeneration != 2 {
		t.Fatalf("after install: generation %d, job %+v", c.TLSGeneration, j)
	}
}

func TestAllowedConsoleNames(t *testing.T) {
	c := Controller{Hostname: "DC2", Address: "10.0.0.11", Facts: dcproto.Facts{
		Addresses: []string{"192.0.2.20"},
		ConsoleNames: []string{
			"dc2", "DC2.entreprise.lan.", "console2.entreprise.fr", "localhost", "127.0.0.1", "::1",
			"10.0.0.11", "192.0.2.20", "dc2.entreprise.lan", // kept once
			"dc1", "dc1.entreprise.lan", "dc1.entreprise.fr", "10.0.0.10", // another controller's
			"www.example.test", "198.51.100.7", "", "intranet", // not its own
			"*.entreprise.fr", "*.entreprise.lan", "dc2.*.entreprise.lan", "a_b.entreprise.lan", // wildcards, not host names
			"www.entreprise.fr", "mail.entreprise.fr", "autodiscover.entreprise.fr", // public services
			"sso.entreprise.lan", "console.entreprise.fr", // an endpoint, the primary console
		},
	}}
	others := map[string]bool{"dc1": true, "dc1.entreprise.lan": true, "10.0.0.10": true, "sso.entreprise.lan": true, "console.entreprise.fr": true}
	got := allowedConsoleNames(c, "entreprise.lan", "entreprise.fr", others)
	want := []string{"dc2", "dc2.entreprise.lan", "console2.entreprise.fr", "localhost", "127.0.0.1", "::1", "10.0.0.11", "192.0.2.20"}
	if !slices.Equal(got, want) {
		t.Fatalf("allowed = %v\nwant      %v", got, want)
	}
}

func TestConsoleCertIssued(t *testing.T) {
	s, ids := newService(t, "10.0.0.10")
	ctx := context.Background()
	var issued [][]string
	s.SetConsoleIssuer(func(names []string) (dcproto.IssuedConsoleCert, error) {
		issued = append(issued, names)
		return dcproto.IssuedConsoleCert{CertPEM: "cert", KeyPEM: "key"}, nil
	}, "Console.entreprise.fr.", "localhost", "127.0.0.1")
	if _, err := s.pool.Exec(ctx, `INSERT INTO endpoints (hostname, service) VALUES ('sso.entreprise.fr', 'sso')`); err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	s.now = func() time.Time { return clock }
	c := enroll(t, s, ids["dc2"], "dc2")
	if _, err := s.pool.Exec(ctx, `UPDATE domain_controllers SET status = 'active', samba_bound = true WHERE id = $1`, c.ID); err != nil {
		t.Fatal(err)
	}
	poll := func() (Controller, *dcproto.Job) {
		t.Helper()
		c, err := s.Get(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		j, err := s.Poll(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		return c, j
	}
	install := func(names ...string) {
		t.Helper()
		if err := s.Heartbeat(ctx, c, dcproto.Health{Facts: &dcproto.Facts{BindRevision: dcproto.BindRevision, ConsoleNames: names}}); err != nil {
			t.Fatal(err)
		}
	}
	// No console on the host (old companion): nothing to send.
	if _, j := poll(); j != nil {
		t.Fatalf("job without console: %+v", j)
	}
	// Not another controller's name, an endpoint's, the primary console's
	// or a wildcard (audit item 7).
	install("dc2", "dc2.entreprise.lan", "dc1.entreprise.lan", "10.0.0.11", "sso.entreprise.fr", "console.entreprise.fr", "*.entreprise.fr", "localhost")
	c, j := poll()
	if j == nil || j.Kind != dcproto.JobConsoleCerts {
		t.Fatalf("job = %+v", j)
	}
	var p dcproto.ConsoleCertsPayload
	if err := json.Unmarshal(j.Payload, &p); err != nil || p.Console == nil || p.Console.CertPEM != "cert" ||
		!slices.Equal(p.Console.Names, []string{"dc2", "dc2.entreprise.lan", "10.0.0.11", "localhost"}) {
		t.Fatalf("payload = %s, %v", j.Payload, err)
	}
	if err := s.Result(ctx, c, j.ID, dcproto.JobResult{OK: true}); err != nil {
		t.Fatal(err)
	}
	if _, j := poll(); j != nil {
		t.Fatalf("installed certificate sent again: %+v", j)
	}
	// New names, then renewal.
	install("dc2", "console2.entreprise.fr")
	c, j = poll()
	if j == nil || j.Kind != dcproto.JobConsoleCerts {
		t.Fatalf("job for new names = %+v", j)
	}
	if err := s.Result(ctx, c, j.ID, dcproto.JobResult{OK: true}); err != nil {
		t.Fatal(err)
	}
	if _, j := poll(); j != nil {
		t.Fatalf("sent again: %+v", j)
	}
	clock = clock.Add(consoleCertRenewal + time.Hour)
	if _, j := poll(); j == nil {
		t.Fatal("certificate not renewed")
	}
	if len(issued) != 3 {
		t.Fatalf("issued %d certificates", len(issued))
	}
}
