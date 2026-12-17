// Package tasks is a durable job queue stored in PostgreSQL. Workers claim
// jobs with SELECT ... FOR UPDATE SKIP LOCKED, so several LibreDS processes
// can share one queue without an external broker.
package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/db"
)

// Status of a task.
type Status string

// Task statuses.
const (
	Pending Status = "pending"
	Running Status = "running"
	Done    Status = "done"
	Failed  Status = "failed"
)

// Task is a queued unit of work.
type Task struct {
	ID          int64           `json:"id"`
	Kind        string          `json:"kind"`
	Payload     json.RawMessage `json:"payload"`
	Status      Status          `json:"status"`
	Attempts    int             `json:"attempts"`
	MaxAttempts int             `json:"max_attempts"`
	RunAt       time.Time       `json:"run_at"`
	LastError   string          `json:"last_error,omitempty"`
	UniqueKey   string          `json:"unique_key,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	FinishedAt  *time.Time      `json:"finished_at,omitempty"`
	// AcknowledgedAt: a failed task an administrator has looked at; it no
	// longer counts as failed in Stats.
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
	AcknowledgedBy string     `json:"acknowledged_by,omitempty"`
}

// Options tune Enqueue.
type Options struct {
	RunAt       time.Time
	MaxAttempts int
	// UniqueKey makes Enqueue a no-op while a pending or running task with
	// the same key exists.
	UniqueKey string
}

// Handler processes one task. Returning an error schedules a retry with
// exponential backoff until MaxAttempts is reached. Returning an error
// wrapping ErrPermanent fails the task immediately.
type Handler func(ctx context.Context, t Task) error

// ErrPermanent marks an error that retrying cannot fix.
var ErrPermanent = errors.New("permanent failure")

// Queue enqueues and runs tasks.
type Queue struct {
	pool     *pgxpool.Pool
	log      *slog.Logger
	workerID string

	mu       sync.RWMutex
	handlers map[string]Handler
	periodic []periodic

	wake chan struct{}
}

type periodic struct {
	kind  string
	every time.Duration
}

// New returns a queue bound to pool.
func New(pool *pgxpool.Pool, log *slog.Logger) *Queue {
	host, _ := os.Hostname()
	return &Queue{
		pool:     pool,
		log:      log,
		workerID: fmt.Sprintf("%s/%d", host, os.Getpid()),
		handlers: map[string]Handler{},
		wake:     make(chan struct{}, 1),
	}
}

// Handle registers the handler for a task kind.
func (q *Queue) Handle(kind string, h Handler) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.handlers[kind] = h
}

// Every schedules kind to run at the given interval (deduplicated across
// processes through its unique key).
func (q *Queue) Every(kind string, every time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.periodic = append(q.periodic, periodic{kind: kind, every: every})
}

// Enqueue adds a task. Pass a transaction so the task is created only if
// the change that requires it commits. It returns 0 when a task with the
// same unique key is already queued.
func (q *Queue) Enqueue(ctx context.Context, tx db.Querier, kind string, payload any, opts Options) (int64, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("marshal %s payload: %w", kind, err)
	}
	if payload == nil {
		body = []byte("{}")
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = 10
	}
	runAt := opts.RunAt
	if runAt.IsZero() {
		runAt = time.Now()
	}
	var unique any
	if opts.UniqueKey != "" {
		unique = opts.UniqueKey
	}
	var id int64
	err = tx.QueryRow(ctx, `
INSERT INTO tasks (kind, payload, max_attempts, run_at, unique_key)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (unique_key) WHERE unique_key IS NOT NULL AND status IN ('pending', 'running') DO NOTHING
RETURNING id`, kind, body, opts.MaxAttempts, runAt, unique).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("enqueue %s: %w", kind, err)
	}
	q.Notify()
	return id, nil
}

// Notify wakes an idle worker in this process (for tasks enqueued in a
// transaction that just committed).
func (q *Queue) Notify() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// Run starts concurrency workers plus the scheduler and reaper, and blocks
// until ctx is cancelled and in-flight tasks finish.
func (q *Queue) Run(ctx context.Context, concurrency int, poll, taskTimeout time.Duration) {
	var wg sync.WaitGroup
	for i := range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q.worker(ctx, i, poll)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		q.maintain(ctx, taskTimeout)
	}()
	wg.Wait()
}

func (q *Queue) worker(ctx context.Context, n int, poll time.Duration) {
	log := q.log.With("worker", n)
	for {
		worked, err := q.RunOnce(ctx)
		if err != nil && ctx.Err() == nil {
			log.Error("task queue", "err", err)
		}
		if worked {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-q.wake:
		case <-time.After(poll + rand.N(poll/4+1)): //nolint:gosec // jitter, not security.
		}
	}
}

// RunOnce claims and runs one ready task. It reports whether a task ran.
func (q *Queue) RunOnce(ctx context.Context) (bool, error) {
	t, err := q.claim(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	q.mu.RLock()
	h := q.handlers[t.Kind]
	q.mu.RUnlock()

	var runErr error
	if h == nil {
		runErr = fmt.Errorf("%w: no handler for task kind %q", ErrPermanent, t.Kind)
	} else {
		runErr = safeRun(ctx, h, t)
	}
	// Record the outcome even if ctx is being cancelled.
	finishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := q.finish(finishCtx, t, runErr); err != nil {
		return true, err
	}
	if runErr != nil {
		q.log.Warn("task failed", "task_id", t.ID, "kind", t.Kind, "attempt", t.Attempts, "err", runErr)
	} else {
		q.log.Debug("task done", "task_id", t.ID, "kind", t.Kind)
	}
	return true, nil
}

func safeRun(ctx context.Context, h Handler, t Task) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: panic: %v", ErrPermanent, r)
		}
	}()
	return h(ctx, t)
}

func (q *Queue) claim(ctx context.Context) (Task, error) {
	row := q.pool.QueryRow(ctx, `
UPDATE tasks SET status = 'running', attempts = attempts + 1,
    locked_at = now(), locked_by = $1, updated_at = now()
WHERE id = (
    SELECT id FROM tasks
    WHERE status = 'pending' AND run_at <= now()
    ORDER BY run_at, id
    FOR UPDATE SKIP LOCKED
    LIMIT 1)
RETURNING id, kind, payload, status, attempts, max_attempts, run_at, coalesce(unique_key, ''), created_at`, q.workerID)
	var t Task
	var st string
	if err := row.Scan(&t.ID, &t.Kind, &t.Payload, &st, &t.Attempts, &t.MaxAttempts, &t.RunAt, &t.UniqueKey, &t.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Task{}, pgx.ErrNoRows
		}
		return Task{}, fmt.Errorf("claim task: %w", err)
	}
	t.Status = Status(st)
	return t, nil
}

// Backoff returns the delay before retry number attempt (1-based):
// 10s, 20s, 40s… capped at one hour.
func Backoff(attempt int) time.Duration {
	d := 10 * time.Second
	for i := 1; i < attempt && d < time.Hour; i++ {
		d *= 2
	}
	return min(d, time.Hour)
}

func (q *Queue) finish(ctx context.Context, t Task, runErr error) error {
	var tag pgconn.CommandTag
	var err error
	switch {
	case runErr == nil:
		tag, err = q.pool.Exec(ctx, `
UPDATE tasks SET status = 'done', finished_at = now(), updated_at = now(),
    locked_at = NULL, locked_by = NULL, last_error = NULL
WHERE id = $1 AND status = 'running'`, t.ID)
	case errors.Is(runErr, ErrPermanent) || t.Attempts >= t.MaxAttempts:
		tag, err = q.pool.Exec(ctx, `
UPDATE tasks SET status = 'failed', finished_at = now(), updated_at = now(),
    locked_at = NULL, locked_by = NULL, last_error = $2
WHERE id = $1 AND status = 'running'`, t.ID, runErr.Error())
	default:
		tag, err = q.pool.Exec(ctx, `
UPDATE tasks SET status = 'pending', run_at = now() + make_interval(secs => $3), updated_at = now(),
    locked_at = NULL, locked_by = NULL, last_error = $2
WHERE id = $1 AND status = 'running'`, t.ID, runErr.Error(), Backoff(t.Attempts).Seconds())
	}
	if err != nil {
		return fmt.Errorf("finish task %d: %w", t.ID, err)
	}
	if tag.RowsAffected() == 0 {
		q.log.Warn("task was reclaimed before it finished", "task_id", t.ID, "kind", t.Kind)
	}
	return nil
}

// maintain schedules periodic tasks and hands stuck tasks back to the queue.
func (q *Queue) maintain(ctx context.Context, taskTimeout time.Duration) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		if err := q.SchedulePeriodic(ctx); err != nil && ctx.Err() == nil {
			q.log.Error("schedule periodic tasks", "err", err)
		}
		if n, err := q.Reap(ctx, taskTimeout); err != nil && ctx.Err() == nil {
			q.log.Error("reap stuck tasks", "err", err)
		} else if n > 0 {
			q.log.Warn("stuck tasks handed back to the queue", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// SchedulePeriodic makes sure each periodic kind has its next run queued.
func (q *Queue) SchedulePeriodic(ctx context.Context) error {
	q.mu.RLock()
	jobs := append([]periodic(nil), q.periodic...)
	q.mu.RUnlock()
	for _, p := range jobs {
		// Next run is one interval after the last finished run (or now).
		var last *time.Time
		err := q.pool.QueryRow(ctx, `
SELECT max(finished_at) FROM tasks WHERE unique_key = $1 AND status IN ('done', 'failed')`,
			"periodic:"+p.kind).Scan(&last)
		if err != nil {
			return fmt.Errorf("last run of %s: %w", p.kind, err)
		}
		runAt := time.Now()
		if last != nil {
			runAt = last.Add(p.every)
		}
		if _, err := q.Enqueue(ctx, q.pool, p.kind, nil, Options{RunAt: runAt, UniqueKey: "periodic:" + p.kind, MaxAttempts: 3}); err != nil {
			return err
		}
	}
	return nil
}

// Reap returns running tasks locked for longer than timeout to pending.
func (q *Queue) Reap(ctx context.Context, timeout time.Duration) (int64, error) {
	tag, err := q.pool.Exec(ctx, `
UPDATE tasks SET status = 'pending', locked_at = NULL, locked_by = NULL, updated_at = now(),
    last_error = 'worker lost (timeout)'
WHERE status = 'running' AND locked_at < now() - make_interval(secs => $1)`, timeout.Seconds())
	if err != nil {
		return 0, fmt.Errorf("reap tasks: %w", err)
	}
	return tag.RowsAffected(), nil
}

// Stats counts tasks by status.
func Stats(ctx context.Context, q db.Querier) (map[Status]int, error) {
	// Acknowledged failures are not counted.
	rows, err := q.Query(ctx, `SELECT status, count(*) FROM tasks WHERE status <> 'failed' OR acknowledged_at IS NULL GROUP BY status`)
	if err != nil {
		return nil, fmt.Errorf("task stats: %w", err)
	}
	defer rows.Close()
	out := map[Status]int{Pending: 0, Running: 0, Done: 0, Failed: 0}
	for rows.Next() {
		var s string
		var n int
		if err := rows.Scan(&s, &n); err != nil {
			return nil, fmt.Errorf("task stats: %w", err)
		}
		out[Status(s)] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("task stats: %w", err)
	}
	return out, nil
}

// Acknowledge marks failed tasks as looked at by an administrator: the
// given ones, or every failed task with all. It returns the IDs changed
// (tasks already acknowledged or not failed are left alone).
func Acknowledge(ctx context.Context, q db.Querier, ids []int64, all bool, by string) ([]int64, error) {
	rows, err := q.Query(ctx, `
UPDATE tasks SET acknowledged_at = now(), acknowledged_by = $3, updated_at = now()
WHERE status = 'failed' AND acknowledged_at IS NULL AND ($2 OR id = ANY($1))
RETURNING id`, ids, all, by)
	if err != nil {
		return nil, fmt.Errorf("acknowledge tasks: %w", err)
	}
	done, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return nil, fmt.Errorf("acknowledge tasks: %w", err)
	}
	slices.Sort(done)
	return done, nil
}

// List returns recent tasks, newest first, optionally filtered by status.
func List(ctx context.Context, q db.Querier, status Status, limit int) ([]Task, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := q.Query(ctx, `
SELECT id, kind, payload, status, attempts, max_attempts, run_at, coalesce(last_error, ''),
       coalesce(unique_key, ''), created_at, finished_at, acknowledged_at, coalesce(acknowledged_by, '')
FROM tasks WHERE ($1 = '' OR status = $1)
ORDER BY id DESC LIMIT $2`, string(status), limit)
	if err != nil {
		return nil, fmt.Errorf("list tasks: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Task, error) {
		var t Task
		var st string
		err := row.Scan(&t.ID, &t.Kind, &t.Payload, &st, &t.Attempts, &t.MaxAttempts, &t.RunAt, &t.LastError,
			&t.UniqueKey, &t.CreatedAt, &t.FinishedAt, &t.AcknowledgedAt, &t.AcknowledgedBy)
		t.Status = Status(st)
		return t, err //nolint:wrapcheck // wrapped by the caller below.
	})
	if err != nil {
		return nil, fmt.Errorf("list tasks: %w", err)
	}
	return list, nil
}
