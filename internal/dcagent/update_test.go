package dcagent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/pkgupdate"
)

func TestUpdateJob(t *testing.T) {
	a, f := testAgent(t, "dc2", "ENTREPRISE.LAN")
	a.Paths.UpdateStatus = filepath.Join(t.TempDir(), "update.json")
	ctx := context.Background()
	l := &log{}
	if a.updateChanged() {
		t.Error("changed without status")
	}
	if err := a.startUpdate(ctx, l, dcproto.UpdatePayload{RunID: 12, Version: "0.18.0"}); err != nil {
		t.Fatal(err)
	}
	last := f.calls[len(f.calls)-1]
	if !strings.HasPrefix(last, "systemd-run --unit libreds-dc-update-12 --collect") ||
		!strings.HasSuffix(last, "update-run --id 12 --version 0.18.0 --status "+a.Paths.UpdateStatus) {
		t.Fatalf("calls = %v", f.calls)
	}
	st, err := pkgupdate.ReadStatus(a.Paths.UpdateStatus)
	if err != nil || st.State != pkgupdate.StateRunning || st.ID != "12" {
		t.Fatalf("status = %+v, %v", st, err)
	}
	// The first status seen is not a change; its end is.
	if a.updateChanged() {
		t.Error("first status taken for a change")
	}
	// Asked again (the job came back): nothing more started.
	n := len(f.calls)
	if err := a.startUpdate(ctx, l, dcproto.UpdatePayload{RunID: 12, Version: "0.18.0"}); err != nil || len(f.calls) != n {
		t.Fatalf("again: %v %v", err, f.calls[n:])
	}
	// Another one while it runs: refused.
	if err := a.startUpdate(ctx, l, dcproto.UpdatePayload{RunID: 13, Version: "0.18.0"}); err == nil {
		t.Error("second update started")
	}
	now := time.Now()
	st.State, st.FinishedAt = pkgupdate.StateOK, &now
	must(t, pkgupdate.WriteStatus(a.Paths.UpdateStatus, st))
	if !a.updateChanged() || a.updateChanged() {
		t.Error("end of the update not seen once")
	}
	// Invalid payloads never reach systemd-run.
	n = len(f.calls)
	for _, p := range []dcproto.UpdatePayload{{RunID: 14, Version: "--help"}, {RunID: -1, Version: "0.18.0"}} {
		if err := a.startUpdate(ctx, l, p); err == nil {
			t.Errorf("%+v accepted", p)
		}
	}
	if len(f.calls) != n {
		t.Errorf("ran %v", f.calls[n:])
	}
	// systemd-run fails: the status says so.
	f.fail["systemd-run"] = "Failed to start transient service unit"
	if err := a.startUpdate(ctx, l, dcproto.UpdatePayload{RunID: 15, Version: "0.18.0"}); err == nil {
		t.Fatal("no error")
	}
	if st, _ := pkgupdate.ReadStatus(a.Paths.UpdateStatus); st.State != pkgupdate.StateFailed || !strings.Contains(st.Error, "Failed to start") {
		t.Errorf("status = %+v", st)
	}
}
