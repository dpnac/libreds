package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/dpnac/libreds/internal/updates"
)

func TestTasksAcknowledge(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	ctx := context.Background()
	var ids []float64
	for range 2 {
		var id int64
		if err := env.pool.QueryRow(ctx, `INSERT INTO tasks (kind, status, attempts, last_error, finished_at)
VALUES ('test.fail', 'failed', 10, 'boom', now()) RETURNING id`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, float64(id))
	}
	failed := func() float64 {
		t.Helper()
		return admin.must(200, "GET", "/system", nil)["tasks"].(map[string]any)["failed"].(float64)
	}
	base := failed()
	if base < 2 {
		t.Fatalf("failed = %v", base)
	}

	admin.expectErr(422, "validation_failed", "POST", "/tasks/acknowledge", map[string]any{})
	if b := admin.must(200, "POST", "/tasks/acknowledge", map[string]any{"ids": []float64{ids[0]}}); len(b["acknowledged"].([]any)) != 1 {
		t.Fatalf("acknowledged = %v", b)
	}
	if n := failed(); n != base-1 {
		t.Fatalf("failed after acknowledge = %v, want %v", n, base-1)
	}
	// Still listed, with who acknowledged it.
	list := admin.must(200, "GET", "/tasks?status=failed", nil)["tasks"].([]any)
	i := slices.IndexFunc(list, func(v any) bool { return v.(map[string]any)["id"] == ids[0] })
	if i < 0 || list[i].(map[string]any)["acknowledged_by"] != adminUser || list[i].(map[string]any)["acknowledged_at"] == nil {
		t.Fatalf("listed = %v", list)
	}
	// Again: nothing to do, no audit entry.
	if b := admin.must(200, "POST", "/tasks/acknowledge", map[string]any{"ids": []float64{ids[0]}}); len(b["acknowledged"].([]any)) != 0 {
		t.Fatalf("acknowledged twice = %v", b)
	}
	admin.must(200, "POST", "/tasks/acknowledge", map[string]any{"all": true})
	if n := failed(); n != 0 {
		t.Fatalf("failed after all = %v", n)
	}
	if ev := admin.must(200, "GET", "/audit?action=tasks.acknowledge", nil)["events"].([]any); len(ev) != 2 {
		t.Errorf("audit entries = %d", len(ev))
	}

	// Read-only administrators see the tasks but do not acknowledge them.
	ro := env.client()
	pass := admin.must(201, "POST", "/admins", map[string]any{"username": "lecture1", "roles": []string{"read_only"}})["initial_password"].(string)
	ro.must(200, "POST", "/auth/login", map[string]string{"username": "lecture1", "password": pass})
	ro.enroll()
	ro.must(200, "POST", "/me/password", map[string]string{"current_password": pass, "new_password": "Lecture-passw0rd"})
	ro.must(200, "GET", "/tasks", nil)
	ro.expectErr(403, "forbidden", "POST", "/tasks/acknowledge", map[string]any{"all": true})
}

func TestSystemUpdate(t *testing.T) {
	env := newTestEnv(t)
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	if u := admin.must(200, "GET", "/system", nil)["update"].(map[string]any); u["disabled"] != true {
		t.Fatalf("update without checker = %v", u)
	}
	repo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("Package: libreds\nVersion: 9.9.9\n"))
	}))
	defer repo.Close()
	c := &updates.Checker{Repository: repo.URL, Suite: "trixie", Arch: "amd64", Version: "0.4.7", Client: repo.Client()}
	c.Check(context.Background())
	env.server.updates = c
	u := admin.must(200, "GET", "/system", nil)["update"].(map[string]any)
	if u["available"] != true || u["latest"] != "9.9.9" || u["current"] != "0.4.7" {
		t.Fatalf("update = %v", u)
	}
}
