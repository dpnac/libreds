package compliance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
)

const (
	chainDomain  = "libreds-audit-chain-v1"
	piiDomain    = "libreds-audit-pii-v1"
	anchorDomain = "libreds-audit-anchor-v1"
	saltSize     = 16
	// sealBatch: events sealed per transaction by Run.
	sealBatch = 500
	// readBatch: links read at once by the verification.
	readBatch = 2000
	// maxProblems listed by a verification (all are counted).
	maxProblems = 50
	// keepPurgeAnchors: purge anchors kept (the last one is where the
	// verification starts).
	keepPurgeAnchors = 20
)

// link is an audit event as hashed.
type link struct {
	ID         int64
	OccurredAt time.Time
	ActorID    string
	ActorName  string
	ActorIP    string
	UserAgent  string
	RequestID  string
	Action     string
	TargetType string
	TargetID   string
	TargetName string
	Outcome    string
	// JSON as PostgreSQL writes it (jsonb::text); nil for NULL.
	Before, After, Details *string
}

const linkColumns = `e.id, e.occurred_at, coalesce(e.actor_id::text, ''), e.actor_name, e.actor_ip, e.user_agent, e.request_id,
    e.action, e.target_type, e.target_id, e.target_name, e.outcome, e.before::text, e.after::text, e.details::text`

func (l *link) scanArgs() []any {
	return []any{&l.ID, &l.OccurredAt, &l.ActorID, &l.ActorName, &l.ActorIP, &l.UserAgent, &l.RequestID,
		&l.Action, &l.TargetType, &l.TargetID, &l.TargetName, &l.Outcome, &l.Before, &l.After, &l.Details}
}

// encoder writes unambiguous fields into a hash.
type encoder struct{ h hash.Hash }

func (e encoder) bytes(b []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b))) //nolint:gosec // lengths of database fields.
	e.h.Write(n[:])
	e.h.Write(b)
}

func (e encoder) str(s string) { e.bytes([]byte(s)) }

func (e encoder) opt(s *string) {
	if s == nil {
		e.h.Write([]byte{0})
		return
	}
	e.h.Write([]byte{1})
	e.str(*s)
}

func (e encoder) int(v int64) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(v)) //nolint:gosec // two's complement on purpose.
	e.h.Write(n[:])
}

// piiHash covers the personal fields of an event with its salt.
func piiHash(salt []byte, l *link) []byte {
	e := encoder{sha256.New()}
	e.str(piiDomain)
	e.bytes(salt)
	e.str(l.ActorName)
	e.str(l.ActorIP)
	e.str(l.UserAgent)
	e.str(l.TargetName)
	e.opt(l.Before)
	e.opt(l.After)
	e.opt(l.Details)
	return e.h.Sum(nil)
}

// linkHash covers the previous link, the place in the chain, the other
// fields of the event and the hash of its personal fields.
func linkHash(prev []byte, seq int64, l *link, pii []byte) []byte {
	e := encoder{sha256.New()}
	e.str(chainDomain)
	e.bytes(prev)
	e.int(seq)
	e.int(l.ID)
	e.int(l.OccurredAt.UnixMicro())
	e.str(l.ActorID)
	e.str(l.RequestID)
	e.str(l.Action)
	e.str(l.TargetType)
	e.str(l.TargetID)
	e.str(l.Outcome)
	e.bytes(pii)
	return e.h.Sum(nil)
}

// head is the last link of the chain.
type head struct {
	Seq  int64
	Hash []byte
}

// Seal adds the audit events written since the last call to the chain
// and returns how many.
func (s *Service) Seal(ctx context.Context) (int, error) {
	total := 0
	for {
		var n int
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			var err error
			n, _, err = sealIn(ctx, tx, sealBatch)
			return err
		})
		total += n
		if err != nil || n < sealBatch {
			return total, err //nolint:wrapcheck // wrapped in the callback.
		}
	}
}

// sealAll seals every pending event in tx, which then holds the chain
// locked, and returns the head.
func sealAll(ctx context.Context, tx pgx.Tx) (head, error) {
	for {
		n, h, err := sealIn(ctx, tx, 5000)
		if err != nil || n == 0 {
			return h, err
		}
	}
}

func sealIn(ctx context.Context, tx pgx.Tx, limit int) (int, head, error) {
	var h head
	if err := tx.QueryRow(ctx, `SELECT head_seq, head_hash FROM audit_chain FOR UPDATE`).Scan(&h.Seq, &h.Hash); err != nil {
		return 0, h, fmt.Errorf("lock audit chain: %w", err)
	}
	rows, err := tx.Query(ctx, `SELECT `+linkColumns+`
FROM audit_pending p JOIN audit_events e ON e.id = p.event_id ORDER BY p.event_id LIMIT $1`, limit)
	if err != nil {
		return 0, h, fmt.Errorf("pending audit events: %w", err)
	}
	links, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*link, error) {
		l := &link{}
		return l, r.Scan(l.scanArgs()...) //nolint:wrapcheck // wrapped below.
	})
	if err != nil {
		return 0, h, fmt.Errorf("pending audit events: %w", err)
	}
	if len(links) == 0 {
		return 0, h, nil
	}
	n := len(links)
	ids, seqs := make([]int64, n), make([]int64, n)
	salts, piis, hashes := make([][]byte, n), make([][]byte, n), make([][]byte, n)
	for i, l := range links {
		salt := make([]byte, saltSize)
		if _, err := rand.Read(salt); err != nil {
			return 0, h, fmt.Errorf("salt: %w", err)
		}
		pii := piiHash(salt, l)
		h.Seq++
		h.Hash = linkHash(h.Hash, h.Seq, l, pii)
		ids[i], seqs[i], salts[i], piis[i], hashes[i] = l.ID, h.Seq, salt, pii, h.Hash
	}
	if _, err := tx.Exec(ctx, `
INSERT INTO audit_seals (event_id, seq, salt, pii_hash, hash)
SELECT * FROM unnest($1::bigint[], $2::bigint[], $3::bytea[], $4::bytea[], $5::bytea[])`,
		ids, seqs, salts, piis, hashes); err != nil {
		return 0, h, fmt.Errorf("seal audit events: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM audit_pending WHERE event_id = ANY($1)`, ids); err != nil {
		return 0, h, fmt.Errorf("seal audit events: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE audit_chain SET head_seq = $1, head_hash = $2`, h.Seq, h.Hash); err != nil {
		return 0, h, fmt.Errorf("seal audit events: %w", err)
	}
	return n, h, nil
}

// Anchor is a signed link of the chain.
type Anchor struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"`
	Seq       int64     `json:"seq"`
	Hash      string    `json:"hash"`
	SignedAt  time.Time `json:"signed_at"`
	Signature []byte    `json:"signature"`
	Purged    int64     `json:"purged,omitempty"`
}

// AnchorMessage is what an anchor's signature covers.
func AnchorMessage(kind string, seq int64, hashHex string, at time.Time) []byte {
	return fmt.Appendf(nil, "%s\n%s\n%d\n%s\n%s\n", anchorDomain, kind, seq, hashHex, at.UTC().Format(time.RFC3339))
}

// signAnchor writes an anchor at h in tx (the chain locked).
func (s *Service) signAnchor(ctx context.Context, tx pgx.Tx, kind string, h head, purged int64) (Anchor, error) {
	a := Anchor{Kind: kind, Seq: h.Seq, Hash: hex.EncodeToString(h.Hash), SignedAt: s.now().UTC().Truncate(time.Second), Purged: purged}
	a.Signature = ed25519.Sign(s.anchorKey, AnchorMessage(a.Kind, a.Seq, a.Hash, a.SignedAt))
	if err := tx.QueryRow(ctx, `
INSERT INTO audit_anchors (kind, seq, hash, signed_at, signature, purged) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		a.Kind, a.Seq, h.Hash, a.SignedAt, a.Signature, a.Purged).Scan(&a.ID); err != nil {
		return a, fmt.Errorf("store anchor: %w", err)
	}
	return a, nil
}

// Anchor signs the head of the chain now (the daily anchor) and records
// it as an audit.anchor event, sent to the GELF server and the webhooks.
// ok is false when the chain is still empty.
func (s *Service) Anchor(ctx context.Context) (a Anchor, err error) {
	if err := s.ensureKeys(ctx); err != nil {
		return a, err
	}
	pub := s.anchorKey.Public().(ed25519.PublicKey)
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		h, err := sealAll(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE audit_chain SET last_anchor_at = now()`); err != nil {
			return fmt.Errorf("anchor: %w", err)
		}
		if h.Seq == 0 {
			return nil
		}
		if a, err = s.signAnchor(ctx, tx, "daily", h, 0); err != nil {
			return err
		}
		return audit.Record(audit.WithActor(ctx, audit.System), tx, audit.Entry{
			Action: "audit.anchor", TargetType: "audit_chain", TargetID: fmt.Sprint(a.Seq),
			Details: anchorDetails(a, pub),
		})
	})
	return a, err //nolint:wrapcheck // wrapped in the callback.
}

func anchorDetails(a Anchor, pub ed25519.PublicKey) map[string]any {
	return map[string]any{
		"kind": a.Kind, "seq": a.Seq, "hash": a.Hash, "signed_at": a.SignedAt.Format(time.RFC3339),
		"signature": a.Signature, "key": keyFingerprint(pub), "purged": a.Purged,
	}
}

// Anchors lists the latest anchors, newest first.
func (s *Service) Anchors(ctx context.Context, limit int) ([]Anchor, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return listAnchors(ctx, s.pool, `ORDER BY id DESC LIMIT $1`, limit)
}

func listAnchors(ctx context.Context, q db.Querier, where string, args ...any) ([]Anchor, error) {
	rows, err := q.Query(ctx, `SELECT id, kind, seq, hash, signed_at, signature, purged FROM audit_anchors `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("list anchors: %w", err)
	}
	as, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Anchor, error) {
		var a Anchor
		var h []byte
		err := r.Scan(&a.ID, &a.Kind, &a.Seq, &h, &a.SignedAt, &a.Signature, &a.Purged)
		a.Hash = hex.EncodeToString(h)
		return a, err //nolint:wrapcheck // wrapped below.
	})
	if err != nil {
		return nil, fmt.Errorf("list anchors: %w", err)
	}
	return as, nil
}

// Problem is something wrong found by a verification.
type Problem struct {
	// Kind: altered (personal fields changed), broken (an event or its
	// link changed), gap (links missing: events deleted), anchor_mismatch,
	// anchor_signature, head_mismatch (the last events deleted), unsealed
	// (events outside the chain), unexplained_erasure (pseudonymized
	// without a request).
	Kind    string `json:"kind"`
	Seq     int64  `json:"seq,omitempty"`
	EventID int64  `json:"event_id,omitempty"`
	Count   int64  `json:"count,omitempty"`
}

// Verification is the result of a check of the whole chain.
type Verification struct {
	OK bool `json:"ok"`
	// Links checked, from FromSeq to ToSeq; the ones before were purged
	// (the start anchor).
	Checked       int64     `json:"checked"`
	FromSeq       int64     `json:"from_seq"`
	ToSeq         int64     `json:"to_seq"`
	Pseudonymized int64     `json:"pseudonymized"`
	Anchors       int       `json:"anchors"`
	Problems      []Problem `json:"problems"`
	ProblemCount  int       `json:"problem_count"`
	StartedAt     time.Time `json:"started_at"`
	FinishedAt    time.Time `json:"finished_at"`
}

func (v *Verification) add(p Problem) {
	v.ProblemCount++
	if len(v.Problems) < maxProblems {
		v.Problems = append(v.Problems, p)
	}
}

// StartVerify verifies the chain in the background and keeps the result.
func (s *Service) StartVerify(ctx context.Context) error {
	s.verifyMu.Lock()
	if s.verifying {
		s.verifyMu.Unlock()
		return ErrVerifying
	}
	s.verifying = true
	s.verifyMu.Unlock()
	go func() {
		defer func() {
			s.verifyMu.Lock()
			s.verifying = false
			s.verifyMu.Unlock()
		}()
		_, _ = s.VerifyAndStore(context.WithoutCancel(ctx))
	}()
	return nil
}

// Verifying reports whether a verification is under way.
func (s *Service) Verifying() bool {
	s.verifyMu.Lock()
	defer s.verifyMu.Unlock()
	return s.verifying
}

// VerifyAndStore verifies the chain and keeps the result.
func (s *Service) VerifyAndStore(ctx context.Context) (Verification, error) {
	v, err := s.Verify(ctx)
	if err != nil {
		return v, err
	}
	if _, err := s.pool.Exec(ctx, `UPDATE audit_chain SET verified_at = $1, verify_result = $2`, v.FinishedAt, v); err != nil {
		return v, fmt.Errorf("store verification: %w", err)
	}
	return v, nil
}

// Verify checks the chain from its start (the last purge anchor) to its
// head: every link, every anchor, the events outside the chain and the
// erasures.
func (s *Service) Verify(ctx context.Context) (Verification, error) {
	v := Verification{StartedAt: s.now().UTC(), Problems: []Problem{}}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var h head
		var pub []byte
		if err := tx.QueryRow(ctx, `SELECT head_seq, head_hash, anchor_public FROM audit_chain`).Scan(&h.Seq, &h.Hash, &pub); err != nil {
			return fmt.Errorf("audit chain: %w", err)
		}
		anchors, err := listAnchors(ctx, tx, `ORDER BY seq, id`)
		if err != nil {
			return err
		}
		// The start: the last purge anchor.
		start := head{}
		for _, a := range anchors {
			if !anchorSigned(pub, a) {
				v.add(Problem{Kind: "anchor_signature", Seq: a.Seq})
				continue
			}
			if a.Kind == "purge" && a.Seq >= start.Seq {
				start.Seq = a.Seq
				start.Hash, _ = hex.DecodeString(a.Hash)
			}
		}
		daily := map[int64][]string{}
		for _, a := range anchors {
			if a.Kind == "daily" && a.Seq > start.Seq {
				daily[a.Seq] = append(daily[a.Seq], a.Hash)
			}
		}
		v.FromSeq = start.Seq + 1
		prev, expected, known := start.Hash, start.Seq+1, true
		last := start
		erasures := map[string]int64{}
		for {
			rows, err := tx.Query(ctx, `
SELECT s.seq, s.salt, s.pii_hash, s.hash, coalesce(s.erased_by::text, ''), `+linkColumns+`
FROM audit_seals s JOIN audit_events e ON e.id = s.event_id
WHERE s.seq >= $1 ORDER BY s.seq LIMIT $2`, expected, readBatch)
			if err != nil {
				return fmt.Errorf("read audit chain: %w", err)
			}
			n := 0
			for rows.Next() {
				n++
				var seq int64
				var salt, pii, stored []byte
				var erasedBy string
				l := &link{}
				if err := rows.Scan(append([]any{&seq, &salt, &pii, &stored, &erasedBy}, l.scanArgs()...)...); err != nil {
					rows.Close()
					return fmt.Errorf("read audit chain: %w", err)
				}
				v.Checked++
				if seq != expected {
					v.add(Problem{Kind: "gap", Seq: expected, Count: seq - expected})
					known = false
				}
				if salt != nil {
					if !bytes.Equal(piiHash(salt, l), pii) {
						v.add(Problem{Kind: "altered", Seq: seq, EventID: l.ID})
					}
				} else {
					v.Pseudonymized++
					erasures[erasedBy]++
				}
				if known && !bytes.Equal(linkHash(prev, seq, l, pii), stored) {
					v.add(Problem{Kind: "broken", Seq: seq, EventID: l.ID})
				}
				for _, a := range daily[seq] {
					v.Anchors++
					if a != hex.EncodeToString(stored) {
						v.add(Problem{Kind: "anchor_mismatch", Seq: seq})
					}
				}
				delete(daily, seq)
				prev, expected, known = stored, seq+1, true
				last = head{Seq: seq, Hash: stored}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return fmt.Errorf("read audit chain: %w", err)
			}
			if n < readBatch {
				break
			}
		}
		v.ToSeq = last.Seq
		// Anchors on links that are not there any more.
		for seq := range daily {
			if seq <= h.Seq {
				v.add(Problem{Kind: "anchor_mismatch", Seq: seq})
			}
		}
		if last.Seq != h.Seq || !bytes.Equal(last.Hash, h.Hash) {
			if h.Seq != 0 || last.Seq != 0 {
				v.add(Problem{Kind: "head_mismatch", Seq: h.Seq})
			}
		}
		var unsealed, first int64
		if err := tx.QueryRow(ctx, `
SELECT count(*), coalesce(min(e.id), 0) FROM audit_events e
WHERE NOT EXISTS (SELECT 1 FROM audit_seals s WHERE s.event_id = e.id)
  AND NOT EXISTS (SELECT 1 FROM audit_pending p WHERE p.event_id = e.id)`).Scan(&unsealed, &first); err != nil {
			return fmt.Errorf("unsealed audit events: %w", err)
		}
		if unsealed > 0 {
			v.add(Problem{Kind: "unsealed", EventID: first, Count: unsealed})
		}
		return s.checkErasures(ctx, tx, erasures, &v)
	})
	v.FinishedAt = s.now().UTC()
	v.OK = err == nil && v.ProblemCount == 0
	return v, err //nolint:wrapcheck // wrapped in the callback.
}

func anchorSigned(pub []byte, a Anchor) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, AnchorMessage(a.Kind, a.Seq, a.Hash, a.SignedAt), a.Signature)
}

// checkErasures: every pseudonymized event names an erasure that was
// done.
func (s *Service) checkErasures(ctx context.Context, tx pgx.Tx, erasures map[string]int64, v *Verification) error {
	if len(erasures) == 0 {
		return nil
	}
	ids := make([]string, 0, len(erasures))
	for id := range erasures {
		if id != "" {
			ids = append(ids, id)
		}
	}
	rows, err := tx.Query(ctx, `SELECT id::text FROM privacy_requests WHERE id = ANY($1::uuid[]) AND kind = 'erase' AND status = 'done'`, ids)
	if err != nil {
		return fmt.Errorf("erasures: %w", err)
	}
	done, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("erasures: %w", err)
	}
	for id, n := range erasures {
		if !slices.Contains(done, id) {
			v.add(Problem{Kind: "unexplained_erasure", Count: n})
		}
	}
	return nil
}

// purgeChain deletes the sealed audit events older than cutoff, from the
// start of the chain, after a purge anchor on the last of them. It
// returns how many and the anchor (nil: nothing to delete).
func (s *Service) purgeChain(ctx context.Context, cutoff time.Time) (int64, *Anchor, error) {
	if err := s.ensureKeys(ctx); err != nil {
		return 0, nil, err
	}
	var anchor *Anchor
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := sealAll(ctx, tx); err != nil {
			return err
		}
		// The first link to keep: the first one of an event within the
		// retention (the chain follows the order of the commits).
		var keep *int64
		if err := tx.QueryRow(ctx, `
SELECT min(s.seq) FROM audit_seals s JOIN audit_events e ON e.id = s.event_id WHERE e.occurred_at >= $1`, cutoff).Scan(&keep); err != nil {
			return fmt.Errorf("purge audit: %w", err)
		}
		var last head
		var count int64
		q := `SELECT seq, hash, (SELECT count(*) FROM audit_seals WHERE seq <= s.seq) FROM audit_seals s`
		args := []any{}
		if keep != nil {
			q += ` WHERE seq < $1`
			args = append(args, *keep)
		}
		err := tx.QueryRow(ctx, q+` ORDER BY seq DESC LIMIT 1`, args...).Scan(&last.Seq, &last.Hash, &count)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("purge audit: %w", err)
		}
		a, err := s.signAnchor(ctx, tx, "purge", last, count)
		if err != nil {
			return err
		}
		anchor = &a
		return nil
	})
	if err != nil || anchor == nil {
		return 0, nil, err //nolint:wrapcheck // wrapped in the callback.
	}
	var total int64
	for {
		var n int64
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT set_config('libreds.audit_purge', 'on', true)`); err != nil {
				return fmt.Errorf("purge audit: %w", err)
			}
			tag, err := tx.Exec(ctx, `
DELETE FROM audit_events WHERE id IN (SELECT event_id FROM audit_seals WHERE seq <= $1 LIMIT 5000)`, anchor.Seq)
			if err != nil {
				return fmt.Errorf("purge audit: %w", err)
			}
			n = tag.RowsAffected()
			return nil
		})
		total += n
		if err != nil {
			return total, anchor, err //nolint:wrapcheck // wrapped in the callback.
		}
		if n == 0 {
			break
		}
	}
	// Anchors before the start are of no use any more.
	if _, err := s.pool.Exec(ctx, `
DELETE FROM audit_anchors WHERE (kind = 'daily' AND seq <= $1)
   OR (kind = 'purge' AND id NOT IN (SELECT id FROM audit_anchors WHERE kind = 'purge' ORDER BY id DESC LIMIT $2))`,
		anchor.Seq, keepPurgeAnchors); err != nil {
		return total, anchor, fmt.Errorf("purge anchors: %w", err)
	}
	return total, anchor, nil
}
