package gelf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
)

const (
	// sendBatch: queued events sent at each round.
	sendBatch = 500
	// MaxQueue is the number of events kept while the server cannot be reached; the
	// oldest are dropped (and counted) beyond.
	MaxQueue = 100_000
	// cacheFor: how long Emit trusts the settings it read.
	cacheFor = 10 * time.Second
	// rateWindow and rateLimit: at most rateLimit events of a stream from
	// one address per window; the rest is counted in _suppressed.
	rateWindow = time.Minute
	rateLimit  = 60
	// maxRateKeys bounds the memory of the limiter.
	maxRateKeys = 10_000
	// idleFor: an unused connection is not reused after this.
	idleFor = 20 * time.Second
)

// backoff after successive failures.
var backoff = []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute}

// Service holds the export settings, queues the events and sends them.
type Service struct {
	pool *pgxpool.Pool
	// CAFile is the console's internal CA (PEM), trusted for tls.
	CAFile string
	// Timeout of a connection or a write.
	Timeout time.Duration
	// Warn logs a problem (nil: nothing).
	Warn func(msg string, args ...any)
	now  func() time.Time

	mu      sync.Mutex
	cached  *Settings
	readAt  time.Time
	limits  map[string]*window
	limitAt time.Time

	// Sender state (one goroutine).
	conn     conn
	connFor  target
	usedAt   time.Time
	failures int
	nextTry  time.Time
}

type window struct {
	n, suppressed int
}

// New returns a service.
func New(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool, Timeout: 10 * time.Second, now: time.Now, limits: map[string]*window{}}
}

func (s *Service) warn(msg string, args ...any) {
	if s.Warn != nil {
		s.Warn(msg, args...)
	}
}

// forget drops the cached settings.
func (s *Service) forget() {
	s.mu.Lock()
	s.cached = nil
	s.mu.Unlock()
}

// settings returns the cached settings.
func (s *Service) settings(ctx context.Context) (Settings, error) {
	s.mu.Lock()
	if s.cached != nil && s.now().Sub(s.readAt) < cacheFor {
		c := *s.cached
		s.mu.Unlock()
		return c, nil
	}
	s.mu.Unlock()
	st, err := s.Get(ctx)
	if err != nil {
		return st, err
	}
	s.mu.Lock()
	s.cached, s.readAt = &st, s.now()
	s.mu.Unlock()
	return st, nil
}

// Wants reports whether events of the stream are exported now.
func (s *Service) Wants(ctx context.Context, stream string) bool {
	if s == nil {
		return false
	}
	st, err := s.settings(ctx)
	return err == nil && st.Enabled && slices.Contains(st.Streams, stream)
}

// Emit queues an event of a stream built by the server (attempts, tokens,
// health). key limits a flood (usually the source address; empty: no
// limit). It never fails the caller: problems are logged. A nil Service
// does nothing.
func (s *Service) Emit(ctx context.Context, stream, key string, m Message) {
	if s == nil || !s.Wants(ctx, stream) {
		return
	}
	if key != "" {
		suppressed, ok := s.allow(stream + "|" + key)
		if !ok {
			return
		}
		if suppressed > 0 {
			if m.Fields == nil {
				m.Fields = map[string]any{}
			}
			m.Fields["suppressed"] = suppressed
		}
	}
	if m.Time.IsZero() {
		m.Time = s.now()
	}
	m.Time = m.Time.UTC()
	b, err := json.Marshal(m)
	if err != nil {
		s.warn("gelf event not queued", "stream", stream, "err", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := s.pool.Exec(ctx, `
INSERT INTO gelf_outbox (stream, payload) SELECT $1, $2 FROM gelf_settings WHERE enabled AND $1 = ANY (streams)`,
		stream, b); err != nil {
		s.warn("gelf event not queued", "stream", stream, "err", err)
	}
}

// allow counts an event of key in the current window. It returns the
// number suppressed in the previous windows of that key, to be reported
// once, and whether the event is kept.
func (s *Service) allow(key string) (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if now.Sub(s.limitAt) >= rateWindow {
		// New window: keep only the keys with something to report.
		next := map[string]*window{}
		for k, w := range s.limits {
			if w.suppressed > 0 && len(next) < maxRateKeys {
				next[k] = &window{suppressed: w.suppressed}
			}
		}
		s.limits, s.limitAt = next, now
	}
	w := s.limits[key]
	if w == nil {
		if len(s.limits) >= maxRateKeys {
			return 0, false
		}
		w = &window{}
		s.limits[key] = w
	}
	if w.n >= rateLimit {
		w.suppressed++
		return 0, false
	}
	w.n++
	n := w.suppressed
	w.suppressed = 0
	return n, true
}

// queued is an event taken from the queue.
type queued struct {
	id      int64
	stream  string
	ref     string
	refID   *int64
	payload []byte
}

// SendDue sends the queued events and returns how many were sent. A
// failure keeps them for the next round, after a growing wait.
func (s *Service) SendDue(ctx context.Context) (int, error) {
	if s.now().Before(s.nextTry) {
		return 0, nil
	}
	st, err := s.Get(ctx)
	if err != nil {
		return 0, err
	}
	if !st.Enabled {
		s.closeConn()
		return 0, nil
	}
	if err := s.trim(ctx); err != nil {
		return 0, err
	}
	sent := 0
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
SELECT id, stream, ref, ref_id, payload FROM gelf_outbox ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED`, sendBatch)
		if err != nil {
			return fmt.Errorf("read gelf queue: %w", err)
		}
		qs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (queued, error) {
			var q queued
			err := r.Scan(&q.id, &q.stream, &q.ref, &q.refID, &q.payload)
			return q, err //nolint:wrapcheck // wrapped by the caller.
		})
		if err != nil {
			return fmt.Errorf("read gelf queue: %w", err)
		}
		if len(qs) == 0 {
			return nil
		}
		host := st.Source
		if host == "" {
			host, _ = os.Hostname()
		}
		done := make([]int64, 0, len(qs))
		var sendErr error
		c, err := s.connect(ctx, st)
		if err != nil {
			sendErr = err
		} else {
			for _, q := range qs {
				m, ok, err := s.message(ctx, tx, q)
				if err != nil {
					return err
				}
				if ok {
					doc, err := Encode(m, host, q.stream)
					if err != nil {
						return err
					}
					if err := c.send(doc); err != nil {
						if errors.Is(err, errTooLarge) {
							s.warn("gelf event too large, dropped", "stream", q.stream)
						} else {
							sendErr = err
							break
						}
					}
				}
				done = append(done, q.id)
			}
			if sendErr == nil {
				sendErr = c.flush()
			}
		}
		if sendErr != nil {
			// Written to a buffer that failed: sent again (the server can
			// get some twice).
			s.closeConn()
			done = nil
		}
		if len(done) > 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM gelf_outbox WHERE id = ANY($1)`, done); err != nil {
				return fmt.Errorf("delete sent gelf events: %w", err)
			}
			if _, err := tx.Exec(ctx, `UPDATE gelf_settings SET last_sent_at = now()`); err != nil {
				return fmt.Errorf("record gelf delivery: %w", err)
			}
			sent = len(done)
		}
		if sendErr != nil {
			s.failed()
			if _, err := tx.Exec(ctx, `UPDATE gelf_settings SET last_error = $1, last_error_at = now()`, Classify(sendErr)); err != nil {
				return fmt.Errorf("record gelf error: %w", err)
			}
			return nil
		}
		s.failures = 0
		return nil
	})
	return sent, err //nolint:wrapcheck // wrapped inside.
}

func (s *Service) failed() {
	s.failures++
	s.nextTry = s.now().Add(backoff[min(s.failures-1, len(backoff)-1)])
}

// connect returns the open connection, or opens one.
func (s *Service) connect(ctx context.Context, st Settings) (conn, error) {
	t := st.target(s.CAFile, s.Timeout)
	// A server closes idle connections: a write to one can succeed and
	// be lost, so an idle one is opened again.
	if s.conn != nil && s.connFor == t && s.now().Sub(s.usedAt) < idleFor {
		s.usedAt = s.now()
		return s.conn, nil
	}
	s.closeConn()
	c, err := dial(ctx, t)
	if err != nil {
		return nil, err
	}
	s.conn, s.connFor, s.usedAt = c, t, s.now()
	return c, nil
}

func (s *Service) closeConn() {
	if s.conn != nil {
		s.conn.close()
		s.conn = nil
	}
}

// trim drops the oldest events beyond MaxQueue.
func (s *Service) trim(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `
WITH extra AS (
    SELECT id FROM gelf_outbox ORDER BY id DESC OFFSET $1),
gone AS (
    DELETE FROM gelf_outbox o USING extra WHERE o.id = extra.id RETURNING 1)
UPDATE gelf_settings SET dropped = dropped + n, dropped_at = now()
FROM (SELECT count(*) AS n FROM gone) c WHERE c.n > 0`, MaxQueue)
	if err != nil {
		return fmt.Errorf("trim gelf queue: %w", err)
	}
	return nil
}

// Run sends the queue every interval until ctx ends.
func (s *Service) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	defer s.closeConn()
	for {
		for {
			n, err := s.SendDue(ctx)
			if err != nil {
				s.warn("gelf events not sent", "err", err)
				break
			}
			if n < sendBatch || ctx.Err() != nil {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// TestResult is the outcome of a test message.
type TestResult struct {
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	DurationMS int    `json:"duration_ms"`
}

// Test sends a message now with the saved settings, enabled or not, and
// records it in the audit.
func (s *Service) Test(ctx context.Context) (TestResult, error) {
	by := audit.ActorFrom(ctx).Name
	st, err := s.Get(ctx)
	if err != nil {
		return TestResult{}, err
	}
	if st.Host == "" {
		return TestResult{}, ErrNotConfigured
	}
	host := st.Source
	if host == "" {
		host, _ = os.Hostname()
	}
	start := time.Now()
	doc, err := Encode(Message{
		Short: "LibreDS GELF test message", Time: s.now().UTC(), Level: LevelInfo,
		Fields: map[string]any{"event": "gelf.test", "actor_name": by},
	}, host, "test")
	if err != nil {
		return TestResult{}, err
	}
	c, err := dial(ctx, st.target(s.CAFile, s.Timeout))
	if err == nil {
		defer c.close()
		if err = c.send(doc); err == nil {
			err = c.flush()
		}
	}
	res := TestResult{OK: err == nil, Error: Classify(err), DurationMS: int(time.Since(start) / time.Millisecond)}
	outcome := audit.Success
	if !res.OK {
		outcome = audit.Failure
	}
	err = audit.Record(context.WithoutCancel(ctx), s.pool, audit.Entry{
		Action: "gelf.test", TargetType: "settings", TargetName: "gelf", Outcome: outcome,
		Details: map[string]any{"host": st.Host, "port": st.Port, "transport": st.Transport, "error": res.Error, "duration_ms": res.DurationMS},
	})
	return res, err //nolint:wrapcheck // wrapped by audit.
}

// ErrNotConfigured is returned by Test when no server is set.
var ErrNotConfigured = errors.New("gelf server not configured")
