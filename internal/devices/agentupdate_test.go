package devices

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/testdb"
)

func TestUpdateWindow(t *testing.T) {
	h := func(v int) *int { return &v }
	for _, tt := range []struct {
		a, b *int
		in   []int
		out  []int
	}{
		{nil, nil, []int{0, 12, 23}, nil},
		{h(9), h(17), []int{9, 12, 16}, []int{8, 17, 23}},
		{h(22), h(6), []int{22, 23, 0, 5}, []int{6, 12, 21}},
	} {
		st := AgentUpdateSettings{WindowStart: tt.a, WindowEnd: tt.b}
		for _, x := range tt.in {
			if !st.inWindow(x) {
				t.Errorf("%v-%v: %d outside", tt.a, tt.b, x)
			}
		}
		for _, x := range tt.out {
			if st.inWindow(x) {
				t.Errorf("%v-%v: %d inside", tt.a, tt.b, x)
			}
		}
	}
	if got := clip("abc", 10); got != "abc" {
		t.Errorf("clip = %q", got)
	}
	if got := clip("ligne 1\nligne 2\nligne 3", 10); got != "…\nligne 3" {
		t.Errorf("clip = %q", got)
	}
}

// TestAgentUpdates drives the self-update of two agents through Sync:
// mode, pilot wave, platform, installer, parallel updates, reports,
// timeouts, retries.
func TestAgentUpdates(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	s := New(pool, nil, func(context.Context) (agentproto.Domain, error) {
		return agentproto.Domain{Name: "example.test"}, nil
	})
	s.Version = "0.23.0"
	clock := time.Date(2026, 12, 28, 10, 0, 0, 0, time.Local)
	s.now = func() time.Time { return clock }
	for _, d := range []struct{ id, name string }{{"dev1", "srv1"}, {"dev2", "pc2"}} {
		if _, err := pool.Exec(ctx, `INSERT INTO devices (id, name, secret_hash, applied_revision) VALUES ($1, $2, '\x00', 'r1')`, d.id, d.name); err != nil {
			t.Fatal(err)
		}
	}
	linux := agentproto.Facts{Platform: agentproto.PlatformLinux, AgentVersion: "0.22.0", Features: []string{agentproto.FeatureSelfUpdate}}
	windows := agentproto.Facts{Platform: agentproto.PlatformWindows, AgentVersion: "0.22.0", Features: []string{agentproto.FeatureSelfUpdate}}
	sync := func(id string, f agentproto.Facts, rep *agentproto.UpdateReport) SyncResult {
		t.Helper()
		r, err := s.Sync(ctx, Device{ID: id, Name: id}, agentproto.SyncRequest{Facts: f, AppliedRevision: "r1", Update: rep}, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	set := func(st AgentUpdateSettings) {
		t.Helper()
		if _, err := s.SetAgentUpdateSettings(ctx, st); err != nil {
			t.Fatal(err)
		}
	}
	state := func(id string) DeviceUpdate {
		t.Helper()
		var u DeviceUpdate
		if err := pool.QueryRow(ctx, `SELECT `+updateCols+` FROM devices WHERE id = $1`, id).Scan(u.dest()...); err != nil {
			t.Fatal(err)
		}
		return u
	}

	// Off by default.
	if st, _ := s.AgentUpdateSettings(ctx); st.Mode != UpdateOff || st.MaxParallel != 20 || !st.Windows || !st.Linux {
		t.Fatalf("settings = %+v", st)
	}
	if r := sync("dev1", linux, nil); r.Update != nil {
		t.Fatalf("update while off: %+v", r.Update)
	}
	// Validation.
	h := func(v int) *int { return &v }
	var fe FieldErrors
	_, err := s.SetAgentUpdateSettings(ctx, AgentUpdateSettings{Mode: "x", MaxParallel: 0, WindowStart: h(3), WindowEnd: h(3)})
	if !errors.As(err, &fe) || fe["mode"] != "invalid" || fe["max_parallel"] != "out_of_range" || fe["window_end"] != "same_hour" {
		t.Fatalf("validation = %v", err)
	}
	if _, err := s.SetAgentUpdateSettings(ctx, AgentUpdateSettings{Mode: UpdateAll, MaxParallel: 1, WindowStart: h(25), WindowEnd: nil}); !errors.As(err, &fe) || fe["window_start"] != "out_of_range" || fe["window_end"] != "required" {
		t.Fatalf("validation = %v", err)
	}

	// Pilot wave: only the pilot computers.
	set(AgentUpdateSettings{Mode: UpdatePilot, Windows: true, Linux: true, MaxParallel: 1})
	if r := sync("dev1", linux, nil); r.Update != nil {
		t.Fatalf("update outside the pilot wave: %+v", r.Update)
	}
	if err := s.SetUpdatePilot(ctx, "dev1", true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUpdatePilot(ctx, "nope", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pilot of a missing device: %v", err)
	}
	// An agent older than 0.23.0 is not asked; a development build either.
	if r := sync("dev1", agentproto.Facts{AgentVersion: "0.22.0"}, nil); r.Update != nil {
		t.Fatal("old agent asked")
	}
	if r := sync("dev1", agentproto.Facts{AgentVersion: "dev", Features: linux.Features}, nil); r.Update != nil {
		t.Fatal("development build asked")
	}
	r := sync("dev1", linux, nil)
	if r.Update == nil || r.Update.Version != "0.23.0" || r.Update.SHA256 != "" || len(r.Update.ID) != 16 {
		t.Fatalf("order = %+v", r.Update)
	}
	id := r.Update.ID
	if u := state("dev1"); u.State != UpdateSent || u.From != "0.22.0" || u.Version != "0.23.0" {
		t.Fatalf("state = %+v", u)
	}
	// Asked again with the same ID until the agent starts.
	if r := sync("dev1", linux, nil); r.Update == nil || r.Update.ID != id {
		t.Fatalf("order again = %+v", r.Update)
	}
	// Windows: no installer, no order; one update at a time.
	set(AgentUpdateSettings{Mode: UpdateAll, Windows: true, Linux: true, MaxParallel: 1})
	if r := sync("dev2", windows, nil); r.Update != nil {
		t.Fatal("Windows order without installer")
	}
	s.Installer = func() (string, int64, error) { return "ab12", 1234, nil }
	if r := sync("dev2", windows, nil); r.Update != nil {
		t.Fatal("two updates at once with max_parallel 1")
	}

	// Running, then failed: acknowledged, retried after the delay.
	if r := sync("dev1", linux, &agentproto.UpdateReport{ID: id, Version: "0.23.0", State: agentproto.UpdateRunning}); r.Update != nil || r.UpdateAck != id {
		t.Fatalf("running: %+v %q", r.Update, r.UpdateAck)
	}
	if u := state("dev1"); u.State != UpdateRunning {
		t.Fatalf("state = %+v", u)
	}
	r = sync("dev1", linux, &agentproto.UpdateReport{ID: id, Version: "0.23.0", State: agentproto.UpdateFailed, Error: "apt-get install a échoué", Output: "E: paquet introuvable"})
	if r.Update != nil || r.UpdateAck != id {
		t.Fatalf("failed: %+v %q", r.Update, r.UpdateAck)
	}
	if u := state("dev1"); u.State != UpdateFailed || u.Failures != 1 || u.Error != "apt-get install a échoué" || u.Output != "E: paquet introuvable" {
		t.Fatalf("state = %+v", u)
	}
	// Now the Windows computer gets its turn, with the installer.
	r2 := sync("dev2", windows, nil)
	if r2.Update == nil || r2.Update.SHA256 != "ab12" || r2.Update.Size != 1234 {
		t.Fatalf("Windows order = %+v", r2.Update)
	}
	// Its agent comes back in the new version before its report: done.
	if r := sync("dev2", agentproto.Facts{Platform: agentproto.PlatformWindows, AgentVersion: "0.23.0", Features: windows.Features}, nil); r.Update != nil {
		t.Fatal("order to a current agent")
	}
	if u := state("dev2"); u.State != UpdateOK || u.Failures != 0 {
		t.Fatalf("Windows state = %+v", u)
	}
	// The failed one waits an hour.
	if r := sync("dev1", linux, nil); r.Update != nil {
		t.Fatal("retried at once")
	}
	clock = clock.Add(61 * time.Minute)
	r = sync("dev1", linux, nil)
	if r.Update == nil || r.Update.ID == id {
		t.Fatalf("retry = %+v", r.Update)
	}
	// Not started within 30 minutes: failed, then 6 h.
	clock = clock.Add(31 * time.Minute)
	if r := sync("dev1", linux, nil); r.Update != nil {
		t.Fatal("order after a timeout")
	}
	if u := state("dev1"); u.State != UpdateFailed || u.Failures != 2 {
		t.Fatalf("state = %+v", u)
	}
	clock = clock.Add(5 * time.Hour)
	if r := sync("dev1", linux, nil); r.Update != nil {
		t.Fatal("retried before 6 h")
	}
	clock = clock.Add(61 * time.Minute)
	r = sync("dev1", linux, nil)
	if r.Update == nil {
		t.Fatal("no third try")
	}
	sync("dev1", linux, &agentproto.UpdateReport{ID: r.Update.ID, State: agentproto.UpdateFailed})
	if u := state("dev1"); u.Failures != 3 || u.Error == "" {
		t.Fatalf("state = %+v", u)
	}
	// Three failures: the console waits for an administrator.
	clock = clock.Add(24 * time.Hour)
	if r := sync("dev1", linux, nil); r.Update != nil {
		t.Fatal("order after three failures")
	}
	if err := s.RetryUpdate(ctx, "dev2"); !errors.Is(err, ErrUpdateNotFailed) {
		t.Fatalf("retry of a done update: %v", err)
	}
	if err := s.RetryUpdate(ctx, "dev1"); err != nil {
		t.Fatal(err)
	}
	// Outside the window: nothing.
	hour := clock.Hour()
	set(AgentUpdateSettings{Mode: UpdateAll, Linux: true, MaxParallel: 5, WindowStart: h((hour + 1) % 24), WindowEnd: h((hour + 3) % 24)})
	if r := sync("dev1", linux, nil); r.Update != nil {
		t.Fatal("order outside the window")
	}
	// Linux off: nothing either.
	set(AgentUpdateSettings{Mode: UpdateAll, Windows: true, MaxParallel: 5})
	if r := sync("dev1", linux, nil); r.Update != nil {
		t.Fatal("order with Linux off")
	}
	set(AgentUpdateSettings{Mode: UpdateAll, Linux: true, MaxParallel: 5, WindowStart: h(hour), WindowEnd: h((hour + 1) % 24)})
	r = sync("dev1", linux, nil)
	if r.Update == nil {
		t.Fatal("no order after the retry")
	}
	// An unknown report is acknowledged, without effect.
	if r := sync("dev1", linux, &agentproto.UpdateReport{ID: "0123456789abcdef", State: agentproto.UpdateOK}); r.UpdateAck != "0123456789abcdef" {
		t.Fatalf("ack = %q", r.UpdateAck)
	}
	if u := state("dev1"); u.State != UpdateSent {
		t.Fatalf("state = %+v", u)
	}
	// Reported done while the old agent still runs: no new order, then
	// a failure after 30 minutes.
	if r := sync("dev1", linux, &agentproto.UpdateReport{ID: r.Update.ID, State: agentproto.UpdateOK}); r.Update != nil {
		t.Fatalf("order after a success: %+v", r.Update)
	}
	if u := state("dev1"); u.State != UpdateOK || u.Failures != 0 || u.Error != "" {
		t.Fatalf("state = %+v", u)
	}
	clock = clock.Add(31 * time.Minute)
	if r := sync("dev1", linux, nil); r.Update != nil {
		t.Fatal("order right after the stale success")
	}
	if u := state("dev1"); u.State != UpdateFailed || u.Failures != 1 || u.Error != "l'agent annonce toujours la version 0.22.0 après la mise à jour" {
		t.Fatalf("state = %+v", u)
	}
	clock = clock.Add(61 * time.Minute)
	set(AgentUpdateSettings{Mode: UpdateAll, Linux: true, MaxParallel: 5})
	r = sync("dev1", linux, nil)
	if r.Update == nil {
		t.Fatal("no order after the stale success")
	}
	sync("dev1", agentproto.Facts{Platform: agentproto.PlatformLinux, AgentVersion: "0.23.0", Features: linux.Features},
		&agentproto.UpdateReport{ID: r.Update.ID, State: agentproto.UpdateOK})
	if u := state("dev1"); u.State != UpdateOK || u.Failures != 0 || u.Error != "" {
		t.Fatalf("state = %+v", u)
	}

	// Overview and list.
	sync("dev1", agentproto.Facts{Platform: agentproto.PlatformLinux, AgentVersion: "0.23.0", Features: linux.Features}, nil)
	o, err := s.AgentUpdateOverview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !o.Updatable || !o.Installer || o.Counts["total"] != 2 || o.Counts["current"] != 2 || o.Counts["ok"] != 2 || o.Counts["pilot"] != 1 {
		t.Fatalf("overview = %+v", o)
	}
	ds, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range ds {
		if !d.Update.Supported || d.Update.VersionState != "current" || d.Update.State != UpdateOK {
			t.Errorf("%s update = %+v", d.ID, d.Update)
		}
	}
	// Audit.
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action IN ('device.update_start', 'device.update_finish',
'device.update_pilot', 'device.update_retry', 'agent_update.settings')`).Scan(&n); err != nil || n < 12 {
		t.Fatalf("audit events = %d %v", n, err)
	}
	var failures int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'device.update_finish' AND outcome = 'failure'`).Scan(&failures); err != nil || failures != 4 {
		t.Fatalf("failed updates in the audit = %d %v", failures, err)
	}
}
