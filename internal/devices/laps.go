package devices

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
)

// LAPS errors.
var (
	// ErrLAPSDisabled: the password of this kind of computer is not
	// managed (device settings).
	ErrLAPSDisabled = errors.New("devices: local administrator password not managed")
	// ErrLAPSUnsupported: the agent is older than 0.5.0.
	ErrLAPSUnsupported = errors.New("devices: the agent cannot change the local administrator password")
	// ErrLAPSNotSet: no password was reported yet.
	ErrLAPSNotSet = errors.New("devices: no local administrator password yet")
)

// Reasons for a password change.
const (
	LAPSInitial = "initial" // none stored yet
	LAPSAge     = "age"     // older than the maximum age
	LAPSRead    = "read"    // shown in the console
	LAPSManual  = "manual"  // asked in the console
)

const (
	maxLAPSPassword = 256
	maxLAPSAccount  = 64
	maxLAPSNonce    = 64
	// lapsRetry is how long after a failure the change is asked again.
	lapsRetry = time.Hour
)

// LAPSStatus describes the local administrator password of a device
// (never the password itself).
type LAPSStatus struct {
	// Enabled: the password of this kind of computer is managed.
	Enabled bool `json:"enabled"`
	// Supported: the agent can change it (0.5.0 and later).
	Supported   bool       `json:"supported"`
	Account     string     `json:"account,omitempty"`
	SetAt       *time.Time `json:"set_at,omitempty"`
	HasPrevious bool       `json:"has_previous"`
	// Pending: a change was asked and the agent has not reported it yet.
	Pending       bool       `json:"pending"`
	PendingReason string     `json:"pending_reason,omitempty"`
	RequestedAt   *time.Time `json:"requested_at,omitempty"`
	RevealedAt    *time.Time `json:"revealed_at,omitempty"`
	RevealedBy    string     `json:"revealed_by,omitempty"`
	// NextChange is when the next change will be asked.
	NextChange *time.Time `json:"next_change,omitempty"`
	Error      string     `json:"error,omitempty"`
}

// LAPSSecret is a password shown in the console.
type LAPSSecret struct {
	Account  string    `json:"account"`
	Password string    `json:"password"`
	SetAt    time.Time `json:"set_at"`
	// Previous is the password before, if any.
	Previous *LAPSPrevious `json:"previous,omitempty"`
	// ChangesAt: the password changes then, because it was shown.
	ChangesAt *time.Time `json:"changes_at,omitempty"`
}

// LAPSPrevious is the password before the current one.
type LAPSPrevious struct {
	Password string    `json:"password"`
	SetAt    time.Time `json:"set_at"`
}

type lapsRow struct {
	account               string
	password, previous    []byte
	setAt, previousSetAt  *time.Time
	requested, reason     string
	requestedAt           *time.Time
	reported              string
	revealedAt            *time.Time
	revealedBy, lastError string
	errorAt               *time.Time
}

const lapsCols = `account, password, set_at, previous, previous_set_at, requested, requested_reason, requested_at,
reported, revealed_at, revealed_by, last_error, error_at`

func scanLAPS(row pgx.Row) (lapsRow, error) {
	var l lapsRow
	err := row.Scan(&l.account, &l.password, &l.setAt, &l.previous, &l.previousSetAt, &l.requested, &l.reason, &l.requestedAt,
		&l.reported, &l.revealedAt, &l.revealedBy, &l.lastError, &l.errorAt)
	return l, err //nolint:wrapcheck // wrapped by callers.
}

// lapsKind is where the passwords of a kind of machine are kept: devices
// (libreds-agent) or domain controllers (libreds-dc, root only).
type lapsKind struct {
	table, key string // table and its key column
	target     string // audit target type
	action     string // audit action prefix
	ad         string // prefix of the sealing additional data
}

var (
	deviceLAPS     = lapsKind{table: "device_laps", key: "device_id", target: TargetDevice, action: "device", ad: "laps:"}
	controllerLAPS = lapsKind{table: "controller_laps", key: "controller_id", target: "domain_controller", action: "dc", ad: "laps:dc:"}
)

func (k lapsKind) sealAD(id string) []byte { return []byte(k.ad + id) }

// lapsSubject is a machine whose password is managed.
type lapsSubject struct {
	kind     lapsKind
	id, name string
}

func platformOf(f agentproto.Facts) string {
	if f.Platform == agentproto.PlatformWindows {
		return agentproto.PlatformWindows
	}
	return agentproto.PlatformLinux
}

func (st Settings) lapsEnabled(f agentproto.Facts) bool {
	if platformOf(f) == agentproto.PlatformWindows {
		return st.LAPSWindows
	}
	return st.LAPSLinux
}

func lapsSupported(f agentproto.Facts) bool {
	return slices.Contains(f.Features, agentproto.FeatureLAPS)
}

// readChange is when a password shown in the console changes, if it does.
func (st Settings) readChange(l lapsRow) *time.Time {
	if st.LAPSAfterReadHours <= 0 || l.revealedAt == nil || (l.setAt != nil && !l.revealedAt.After(*l.setAt)) {
		return nil
	}
	t := l.revealedAt.Add(time.Duration(st.LAPSAfterReadHours) * time.Hour)
	return &t
}

// due tells why a change must be asked now, or "".
func (st Settings) due(l lapsRow, now time.Time) string {
	if l.errorAt != nil && now.Sub(*l.errorAt) < lapsRetry {
		return ""
	}
	switch {
	case l.password == nil:
		return LAPSInitial
	case l.setAt == nil || !now.Before(l.setAt.AddDate(0, 0, st.LAPSMaxAgeDays)):
		return LAPSAge
	}
	if t := st.readChange(l); t != nil && !now.Before(*t) {
		return LAPSRead
	}
	return ""
}

func (st Settings) status(l lapsRow, enabled, supported bool) LAPSStatus {
	s := LAPSStatus{Enabled: enabled, Supported: supported, Account: l.account, SetAt: l.setAt,
		HasPrevious: l.previous != nil, Pending: l.requested != "", RevealedAt: l.revealedAt, RevealedBy: l.revealedBy, Error: l.lastError}
	if s.Pending {
		s.PendingReason, s.RequestedAt = l.reason, l.requestedAt
	}
	if s.Enabled && !s.Pending && l.setAt != nil {
		next := l.setAt.AddDate(0, 0, st.LAPSMaxAgeDays)
		if t := st.readChange(l); t != nil && t.Before(next) {
			next = *t
		}
		s.NextChange = &next
	}
	return s
}

// lapsStatuses returns the status of every device that has one.
func (s *Service) lapsStatuses(ctx context.Context) (map[string]lapsRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT device_id, `+lapsCols+` FROM device_laps`)
	if err != nil {
		return nil, fmt.Errorf("list LAPS: %w", err)
	}
	defer rows.Close()
	out := map[string]lapsRow{}
	for rows.Next() {
		var id string
		var l lapsRow
		if err := rows.Scan(&id, &l.account, &l.password, &l.setAt, &l.previous, &l.previousSetAt, &l.requested, &l.reason,
			&l.requestedAt, &l.reported, &l.revealedAt, &l.revealedBy, &l.lastError, &l.errorAt); err != nil {
			return nil, fmt.Errorf("list LAPS: %w", err)
		}
		out[id] = l
	}
	return out, rows.Err() //nolint:wrapcheck // pgx rows error.
}

// lockLAPS returns the LAPS row of a machine, locked, creating it.
func lockLAPS(ctx context.Context, tx pgx.Tx, k lapsKind, id string) (lapsRow, error) {
	if _, err := tx.Exec(ctx, `INSERT INTO `+k.table+` (`+k.key+`) VALUES ($1) ON CONFLICT DO NOTHING`, id); err != nil {
		return lapsRow{}, fmt.Errorf("create LAPS: %w", err)
	}
	l, err := scanLAPS(tx.QueryRow(ctx, `SELECT `+lapsCols+` FROM `+k.table+` WHERE `+k.key+` = $1 FOR UPDATE`, id))
	if err != nil {
		return l, fmt.Errorf("read LAPS: %w", err)
	}
	return l, nil
}

// syncLAPS stores what the agent reports and tells whether to ask for a
// new password (enabled: managed and supported).
func (s *Service) syncLAPS(ctx context.Context, sub lapsSubject, enabled bool, rep *agentproto.LAPSReport, st Settings) (*agentproto.LAPSRequest, string, error) {
	if rep == nil && !enabled {
		return nil, "", nil
	}
	if s.Box == nil {
		return nil, "", errors.New("devices: no key to seal passwords")
	}
	var req *agentproto.LAPSRequest
	var ack string
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		l, err := lockLAPS(ctx, tx, sub.kind, sub.id)
		if err != nil {
			return err
		}
		now := s.now().UTC()
		if rep != nil && rep.Nonce != "" && len(rep.Nonce) <= maxLAPSNonce {
			if err := s.storeReport(ctx, tx, sub, &l, rep, now); err != nil {
				return err
			}
			ack = rep.Nonce
		}
		if enabled && l.requested == "" {
			if reason := st.due(l, now); reason != "" {
				nonce, err := randomString(16, base62)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE `+sub.kind.table+` SET requested = $2, requested_reason = $3, requested_at = $4 WHERE `+sub.kind.key+` = $1`,
					sub.id, nonce, reason, now); err != nil {
					return fmt.Errorf("ask for a LAPS change: %w", err)
				}
				l.requested = nonce
			}
		}
		if enabled && l.requested != "" {
			req = &agentproto.LAPSRequest{Nonce: l.requested}
		}
		return nil
	})
	if err != nil {
		return nil, "", err //nolint:wrapcheck // wrapped inside.
	}
	return req, ack, nil
}

func (s *Service) storeReport(ctx context.Context, tx pgx.Tx, sub lapsSubject, l *lapsRow, rep *agentproto.LAPSReport, now time.Time) error {
	if rep.Password == "" {
		msg := strings.ToValidUTF8(rep.Error, "?")
		if msg == "" {
			msg = "échec sans détail"
		}
		if len(msg) > maxErrorLen {
			msg = msg[:maxErrorLen]
		}
		// The request is dropped and asked again after lapsRetry.
		if _, err := tx.Exec(ctx, `UPDATE `+sub.kind.table+` SET last_error = $2, error_at = $3, requested = '' WHERE `+sub.kind.key+` = $1`, sub.id, msg, now); err != nil {
			return fmt.Errorf("record LAPS failure: %w", err)
		}
		l.requested, l.lastError, l.errorAt = "", msg, &now
		return nil
	}
	if rep.Nonce == l.reported {
		return nil // sent again: the acknowledgement was lost
	}
	if len(rep.Password) > maxLAPSPassword || !utf8.ValidString(rep.Password) || len(rep.Account) > maxLAPSAccount || !utf8.ValidString(rep.Account) {
		return nil // ignored, but acknowledged: the agent would send it forever
	}
	sealed, err := s.Box.Seal([]byte(rep.Password), sub.kind.sealAD(sub.id))
	if err != nil {
		return fmt.Errorf("seal password: %w", err)
	}
	setAt := now
	if t, err := time.Parse(time.RFC3339, rep.SetAt); err == nil && t.Before(now) && now.Sub(t) < 30*24*time.Hour {
		setAt = t.UTC()
	}
	reason := l.reason
	if l.requested == "" {
		reason = ""
	}
	// Any new password answers the pending request.
	if _, err := tx.Exec(ctx, `UPDATE `+sub.kind.table+` SET previous = password, previous_set_at = set_at, password = $2, set_at = $3,
account = $4, reported = $5, requested = '', requested_reason = '', requested_at = NULL, last_error = '', error_at = NULL
WHERE `+sub.kind.key+` = $1`, sub.id, sealed, setAt, rep.Account, rep.Nonce); err != nil {
		return fmt.Errorf("store LAPS password: %w", err)
	}
	*l = lapsRow{account: rep.Account, password: sealed, setAt: &setAt, previous: l.password, previousSetAt: l.setAt,
		reported: rep.Nonce, revealedAt: l.revealedAt, revealedBy: l.revealedBy}
	return s.record(ctx, tx, audit.Entry{Action: sub.kind.action + ".laps_change", TargetType: sub.kind.target, TargetID: sub.id, TargetName: sub.name,
		Details: map[string]any{"account": rep.Account, "reason": reason}})
}

// RevealLAPS returns the local administrator password of a device. It is
// recorded in the audit (without the password), and the password then
// changes after LAPSAfterReadHours.
func (s *Service) RevealLAPS(ctx context.Context, id string) (LAPSSecret, error) {
	var out LAPSSecret
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		d, err := scanDevice(tx.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE id = $1`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read device: %w", err)
		}
		st, err := readSettings(ctx, tx)
		if err != nil {
			return err
		}
		out, err = s.reveal(ctx, tx, lapsSubject{deviceLAPS, d.ID, d.Name}, st, st.lapsEnabled(d.Facts))
		return err
	})
	if err != nil {
		return LAPSSecret{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

// RotateLAPS asks the agent for a new password at its next sync.
func (s *Service) RotateLAPS(ctx context.Context, id string) (LAPSStatus, error) {
	var out LAPSStatus
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		d, err := scanDevice(tx.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE id = $1`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read device: %w", err)
		}
		st, err := readSettings(ctx, tx)
		if err != nil {
			return err
		}
		out, err = s.rotate(ctx, tx, lapsSubject{deviceLAPS, d.ID, d.Name}, st, st.lapsEnabled(d.Facts), lapsSupported(d.Facts))
		return err
	})
	if err != nil {
		return LAPSStatus{}, err //nolint:wrapcheck // wrapped inside.
	}
	return out, nil
}

// reveal opens the password of a machine and records that it was shown.
func (s *Service) reveal(ctx context.Context, tx pgx.Tx, sub lapsSubject, st Settings, enabled bool) (LAPSSecret, error) {
	if s.Box == nil {
		return LAPSSecret{}, errors.New("devices: no key to open passwords")
	}
	k := sub.kind
	l, err := scanLAPS(tx.QueryRow(ctx, `SELECT `+lapsCols+` FROM `+k.table+` WHERE `+k.key+` = $1 FOR UPDATE`, sub.id))
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && l.password == nil) {
		return LAPSSecret{}, ErrLAPSNotSet
	}
	if err != nil {
		return LAPSSecret{}, fmt.Errorf("read LAPS: %w", err)
	}
	pw, err := s.Box.Open(l.password, k.sealAD(sub.id))
	if err != nil {
		return LAPSSecret{}, fmt.Errorf("open password: %w", err)
	}
	out := LAPSSecret{Account: l.account, Password: string(pw), SetAt: *l.setAt}
	if l.previous != nil && l.previousSetAt != nil {
		if prev, err := s.Box.Open(l.previous, k.sealAD(sub.id)); err == nil {
			out.Previous = &LAPSPrevious{Password: string(prev), SetAt: *l.previousSetAt}
		}
	}
	// Only the first reveal of a password starts the delay before it
	// changes: showing it again must not postpone the change. Every reveal
	// is in the audit.
	if l.revealedAt == nil || !l.revealedAt.After(*l.setAt) {
		now := s.now().UTC().Truncate(time.Microsecond) // as stored
		by := audit.ActorFrom(ctx).Name
		if _, err := tx.Exec(ctx, `UPDATE `+k.table+` SET revealed_at = $2, revealed_by = $3 WHERE `+k.key+` = $1`, sub.id, now, by); err != nil {
			return LAPSSecret{}, fmt.Errorf("record reveal: %w", err)
		}
		l.revealedAt = &now
	}
	if enabled {
		out.ChangesAt = st.readChange(l)
	}
	return out, s.record(ctx, tx, audit.Entry{Action: k.action + ".laps_reveal", TargetType: k.target, TargetID: sub.id, TargetName: sub.name,
		Details: map[string]any{"account": l.account, "previous": out.Previous != nil}})
}

// rotate asks for a new password at the machine's next request.
func (s *Service) rotate(ctx context.Context, tx pgx.Tx, sub lapsSubject, st Settings, enabled, supported bool) (LAPSStatus, error) {
	switch {
	case !enabled:
		return LAPSStatus{}, ErrLAPSDisabled
	case !supported:
		return LAPSStatus{}, ErrLAPSUnsupported
	}
	k := sub.kind
	l, err := lockLAPS(ctx, tx, k, sub.id)
	if err != nil {
		return LAPSStatus{}, err
	}
	if l.requested == "" || l.reason != LAPSManual {
		nonce, err := randomString(16, base62)
		if err != nil {
			return LAPSStatus{}, err
		}
		now := s.now().UTC()
		if _, err := tx.Exec(ctx, `UPDATE `+k.table+` SET requested = $2, requested_reason = $3, requested_at = $4,
last_error = '', error_at = NULL WHERE `+k.key+` = $1`, sub.id, nonce, LAPSManual, now); err != nil {
			return LAPSStatus{}, fmt.Errorf("ask for a LAPS change: %w", err)
		}
		l.requested, l.reason, l.requestedAt, l.lastError, l.errorAt = nonce, LAPSManual, &now, "", nil
	}
	return st.status(l, enabled, supported), s.record(ctx, tx, audit.Entry{Action: k.action + ".laps_rotate", TargetType: k.target,
		TargetID: sub.id, TargetName: sub.name, Details: map[string]any{"account": l.account}})
}
