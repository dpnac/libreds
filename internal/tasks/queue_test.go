package tasks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/testdb"
)

func TestBackoff(t *testing.T) {
	tests := []struct {
		attempt int
		want    time.Duration
	}{
		{1, 10 * time.Second}, {2, 20 * time.Second}, {3, 40 * time.Second}, {20, time.Hour},
	}
	for _, tt := range tests {
		if got := Backoff(tt.attempt); got != tt.want {
			t.Errorf("Backoff(%d) = %v, want %v", tt.attempt, got, tt.want)
		}
	}
}

func newQueue(t *testing.T) (*Queue, context.Context) {
	pool := testdb.New(t)
	return New(pool, slog.New(slog.NewTextHandler(io.Discard, nil))), context.Background()
}

func status(t *testing.T, q *Queue, id int64) (Status, int, string) {
	t.Helper()
	var st string
	var attempts int
	var lastErr *string
	err := q.pool.QueryRow(context.Background(), `SELECT status, attempts, last_error FROM tasks WHERE id = $1`, id).Scan(&st, &attempts, &lastErr)
	if err != nil {
		t.Fatal(err)
	}
	le := ""
	if lastErr != nil {
		le = *lastErr
	}
	return Status(st), attempts, le
}

func TestQueueLifecycle(t *testing.T) {
	q, ctx := newQueue(t)
	var got []string
	q.Handle("echo", func(_ context.Context, tk Task) error {
		got = append(got, string(tk.Payload))
		return nil
	})
	id, err := q.Enqueue(ctx, q.pool, "echo", map[string]int{"n": 1}, Options{})
	if err != nil || id == 0 {
		t.Fatalf("Enqueue = %d, %v", id, err)
	}
	ran, err := q.RunOnce(ctx)
	if err != nil || !ran {
		t.Fatalf("RunOnce = %v, %v", ran, err)
	}
	if len(got) != 1 || got[0] != `{"n": 1}` {
		t.Fatalf("handler saw %v", got)
	}
	if st, attempts, _ := status(t, q, id); st != Done || attempts != 1 {
		t.Fatalf("status = %s/%d", st, attempts)
	}
	if ran, _ := q.RunOnce(ctx); ran {
		t.Fatal("queue should be empty")
	}
}

func TestQueueRetryAndFailure(t *testing.T) {
	q, ctx := newQueue(t)
	q.Handle("flaky", func(context.Context, Task) error { return errors.New("boom") })
	q.Handle("fatal", func(context.Context, Task) error { return fmt.Errorf("bad input: %w", ErrPermanent) })
	q.Handle("panics", func(context.Context, Task) error { panic("oops") })

	flaky, _ := q.Enqueue(ctx, q.pool, "flaky", nil, Options{MaxAttempts: 2})
	if _, err := q.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if st, n, le := status(t, q, flaky); st != Pending || n != 1 || le != "boom" {
		t.Fatalf("after first failure: %s/%d/%q", st, n, le)
	}
	// Not due yet (backoff).
	if ran, _ := q.RunOnce(ctx); ran {
		t.Fatal("retry ran before its backoff")
	}
	if _, err := q.pool.Exec(ctx, `UPDATE tasks SET run_at = now() WHERE id = $1`, flaky); err != nil {
		t.Fatal(err)
	}
	if _, err := q.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if st, n, _ := status(t, q, flaky); st != Failed || n != 2 {
		t.Fatalf("after max attempts: %s/%d", st, n)
	}

	for _, kind := range []string{"fatal", "panics", "unknown"} {
		id, _ := q.Enqueue(ctx, q.pool, kind, nil, Options{})
		if _, err := q.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if st, n, le := status(t, q, id); st != Failed || n != 1 || le == "" {
			t.Errorf("%s: %s/%d/%q, want failed after one attempt", kind, st, n, le)
		}
	}
}

func TestQueueUniqueAndReap(t *testing.T) {
	q, ctx := newQueue(t)
	a, _ := q.Enqueue(ctx, q.pool, "sync", nil, Options{UniqueKey: "sync:1"})
	b, err := q.Enqueue(ctx, q.pool, "sync", nil, Options{UniqueKey: "sync:1"})
	if err != nil || a == 0 || b != 0 {
		t.Fatalf("unique enqueue = %d, %d, %v", a, b, err)
	}

	// A task stuck in running (worker died) goes back to pending.
	if _, err := q.pool.Exec(ctx, `UPDATE tasks SET status = 'running', locked_at = now() - interval '1 hour' WHERE id = $1`, a); err != nil {
		t.Fatal(err)
	}
	n, err := q.Reap(ctx, 15*time.Minute)
	if err != nil || n != 1 {
		t.Fatalf("Reap = %d, %v", n, err)
	}
	if st, _, _ := status(t, q, a); st != Pending {
		t.Fatalf("reaped task status = %s", st)
	}

	q.Every("tick", time.Hour)
	for range 2 {
		if err := q.SchedulePeriodic(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := q.pool.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE kind = 'tick'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("periodic task queued %d times", count)
	}
	stats, err := Stats(ctx, q.pool)
	if err != nil || stats[Pending] != 2 {
		t.Fatalf("Stats = %v, %v", stats, err)
	}
}
