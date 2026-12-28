package devices

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/updates"
)

// Self-update of the agents (0.23.0): when the setting allows it, the
// console asks each outdated agent announcing agentproto.FeatureSelfUpdate
// to install the console's own version, a few at a time, pilot computers
// first. The agent reports how it went.

// Modes of the agent updates.
const (
	UpdateOff   = "off"
	UpdatePilot = "pilot"
	UpdateAll   = "all"
)

// States of a computer's update.
const (
	UpdateSent    = "sent"
	UpdateRunning = "running"
	UpdateOK      = "ok"
	UpdateFailed  = "failed"
)

// Delays of the agent updates.
const (
	// sentTimeout: an agent asked that has not started the update by then
	// failed (it could not download the installer, or it was stopped).
	sentTimeout = 30 * time.Minute
	// runningTimeout: an update not finished by then failed.
	runningTimeout = 90 * time.Minute
	// MaxUpdateFailures: after this many failures in a row, the console
	// waits for an administrator (RetryUpdate).
	MaxUpdateFailures = 3
	maxUpdateOutput   = 8 << 10
)

// updateBackoff is the wait after the nth failure in a row.
func updateBackoff(failures int) time.Duration {
	if failures <= 1 {
		return time.Hour
	}
	return 6 * time.Hour
}

// Errors of the agent updates.
var (
	ErrUpdateNotFailed = errors.New("devices: the update of this computer did not fail")
)

// InstallerInfo describes the Windows installer the console serves.
type InstallerInfo func() (sha256 string, size int64, err error)

// AgentUpdateSettings say which agents update themselves, and when.
type AgentUpdateSettings struct {
	Mode    string `json:"mode"`
	Windows bool   `json:"windows"`
	Linux   bool   `json:"linux"`
	// WindowStart and WindowEnd are hours of the console's time zone;
	// both nil: at any time.
	WindowStart *int `json:"window_start"`
	WindowEnd   *int `json:"window_end"`
	// MaxParallel bounds the updates in progress at once.
	MaxParallel int `json:"max_parallel"`
}

// inWindow tells whether hour h lies in the window.
func (st AgentUpdateSettings) inWindow(h int) bool {
	if st.WindowStart == nil || st.WindowEnd == nil {
		return true
	}
	a, b := *st.WindowStart, *st.WindowEnd
	if a < b {
		return h >= a && h < b
	}
	return h >= a || h < b
}

func (st AgentUpdateSettings) platform(f agentproto.Facts) bool {
	if f.Platform == agentproto.PlatformWindows {
		return st.Windows
	}
	return st.Linux
}

// DeviceUpdate is where a computer's agent update stands.
type DeviceUpdate struct {
	// Pilot: the computer is updated first (mode pilot).
	Pilot bool `json:"pilot"`
	// State is "", sent, running, ok or failed.
	State    string     `json:"state"`
	Version  string     `json:"version,omitempty"`
	From     string     `json:"from,omitempty"`
	Error    string     `json:"error,omitempty"`
	Output   string     `json:"output,omitempty"`
	At       *time.Time `json:"at,omitempty"`
	Failures int        `json:"failures"`
	// Supported: the agent updates itself (0.23.0 and later).
	Supported bool `json:"supported"`
	// VersionState compares the agent to the console: current,
	// outdated, ahead; empty when unknown (a development build).
	VersionState string `json:"version_state"`

	id string
}

const updateCols = `update_pilot, update_id, update_state, update_version, update_from, update_error, update_output, update_at, update_failures`

func (u *DeviceUpdate) dest() []any {
	return []any{&u.Pilot, &u.id, &u.State, &u.Version, &u.From, &u.Error, &u.Output, &u.At, &u.Failures}
}

// describe fills what is computed from the facts.
func (s *Service) describeUpdate(u *DeviceUpdate, f agentproto.Facts) {
	u.Supported = slices.Contains(f.Features, agentproto.FeatureSelfUpdate)
	u.VersionState = updates.Compare(s.Version, f.AgentVersion)
}

func readAgentUpdateSettings(ctx context.Context, q db.Querier, lock bool) (AgentUpdateSettings, error) {
	var st AgentUpdateSettings
	var a, b *int16
	sql := `SELECT mode, windows, linux, window_start, window_end, max_parallel FROM agent_update_settings`
	if lock {
		sql += ` FOR UPDATE`
	}
	if err := q.QueryRow(ctx, sql).Scan(&st.Mode, &st.Windows, &st.Linux, &a, &b, &st.MaxParallel); err != nil {
		return st, fmt.Errorf("read agent update settings: %w", err)
	}
	if a != nil && b != nil {
		x, y := int(*a), int(*b)
		st.WindowStart, st.WindowEnd = &x, &y
	}
	return st, nil
}

// AgentUpdateSettings returns the settings of the agent updates.
func (s *Service) AgentUpdateSettings(ctx context.Context) (AgentUpdateSettings, error) {
	return readAgentUpdateSettings(ctx, s.pool, false)
}

// SetAgentUpdateSettings replaces the settings of the agent updates.
func (s *Service) SetAgentUpdateSettings(ctx context.Context, in AgentUpdateSettings) (AgentUpdateSettings, error) {
	fe := FieldErrors{}
	if !slices.Contains([]string{UpdateOff, UpdatePilot, UpdateAll}, in.Mode) {
		fe["mode"] = "invalid"
	}
	hour := func(field string, v *int) {
		if v != nil && (*v < 0 || *v > 23) {
			fe[field] = "out_of_range"
		}
	}
	hour("window_start", in.WindowStart)
	hour("window_end", in.WindowEnd)
	switch {
	case (in.WindowStart == nil) != (in.WindowEnd == nil):
		fe["window_end"] = "required"
	case in.WindowStart != nil && *in.WindowStart == *in.WindowEnd:
		fe["window_end"] = "same_hour"
	}
	if in.MaxParallel < 1 || in.MaxParallel > 1000 {
		fe["max_parallel"] = "out_of_range"
	}
	if len(fe) > 0 {
		return AgentUpdateSettings{}, fe
	}
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := readAgentUpdateSettings(ctx, tx, true)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE agent_update_settings SET mode = $1, windows = $2, linux = $3, window_start = $4,
window_end = $5, max_parallel = $6, updated_at = now()`,
			in.Mode, in.Windows, in.Linux, in.WindowStart, in.WindowEnd, in.MaxParallel); err != nil {
			return fmt.Errorf("update agent update settings: %w", err)
		}
		return s.record(ctx, tx, audit.Entry{Action: "agent_update.settings", TargetType: TargetSettings, TargetName: "agent updates",
			Before: before, After: in})
	})
	if err != nil {
		return AgentUpdateSettings{}, err //nolint:wrapcheck // wrapped inside.
	}
	return in, nil
}

// AgentUpdateOverview sums up the agent updates.
type AgentUpdateOverview struct {
	Settings AgentUpdateSettings `json:"settings"`
	// Version is the console's: the one the agents install.
	Version string `json:"version"`
	// Updatable: the console's version can be installed (not a
	// development build).
	Updatable bool `json:"updatable"`
	// Installer: the Windows installer is available on the console.
	Installer bool `json:"installer"`
	// Counts of computers: total, current, outdated, unsupported (an
	// outdated agent older than 0.23.0, updated by hand), and by state.
	Counts map[string]int `json:"counts"`
}

// AgentUpdateOverview returns the settings and the counts.
func (s *Service) AgentUpdateOverview(ctx context.Context) (AgentUpdateOverview, error) {
	st, err := s.AgentUpdateSettings(ctx)
	if err != nil {
		return AgentUpdateOverview{}, err
	}
	o := AgentUpdateOverview{Settings: st, Version: s.Version, Counts: map[string]int{}}
	_, o.Updatable = updates.Parse(s.Version)
	if s.Installer != nil {
		_, _, err := s.Installer()
		o.Installer = err == nil
	}
	ds, err := s.List(ctx)
	if err != nil {
		return AgentUpdateOverview{}, err
	}
	for _, d := range ds {
		o.Counts["total"]++
		switch d.Update.VersionState {
		case "current", "ahead":
			o.Counts["current"]++
		case "outdated":
			o.Counts["outdated"]++
			if !d.Update.Supported {
				o.Counts["unsupported"]++
			}
		}
		if d.Update.State != "" {
			o.Counts[d.Update.State]++
		}
		if d.Update.Pilot {
			o.Counts["pilot"]++
		}
	}
	return o, nil
}

// SetUpdatePilot puts a computer in the pilot wave, or takes it out.
func (s *Service) SetUpdatePilot(ctx context.Context, id string, pilot bool) error {
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var name string
		var before bool
		err := tx.QueryRow(ctx, `SELECT name, update_pilot FROM devices WHERE id = $1 FOR UPDATE`, id).Scan(&name, &before)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read device: %w", err)
		}
		if before == pilot {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE devices SET update_pilot = $2 WHERE id = $1`, id, pilot); err != nil {
			return fmt.Errorf("update device: %w", err)
		}
		return s.record(ctx, tx, audit.Entry{Action: "device.update_pilot", TargetType: TargetDevice, TargetID: id, TargetName: name,
			Before: map[string]any{"pilot": before}, After: map[string]any{"pilot": pilot}})
	})
	return err //nolint:wrapcheck // wrapped inside.
}

// RetryUpdate lets the console ask a failed computer again at once.
func (s *Service) RetryUpdate(ctx context.Context, id string) error {
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var name, state string
		var failures int
		err := tx.QueryRow(ctx, `SELECT name, update_state, update_failures FROM devices WHERE id = $1 FOR UPDATE`, id).Scan(&name, &state, &failures)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read device: %w", err)
		}
		if state != UpdateFailed {
			return ErrUpdateNotFailed
		}
		if _, err := tx.Exec(ctx, `UPDATE devices SET update_state = '', update_failures = 0, update_at = now() WHERE id = $1`, id); err != nil {
			return fmt.Errorf("update device: %w", err)
		}
		return s.record(ctx, tx, audit.Entry{Action: "device.update_retry", TargetType: TargetDevice, TargetID: id, TargetName: name,
			Details: map[string]any{"failures": failures}})
	})
	return err //nolint:wrapcheck // wrapped inside.
}

func newUpdateID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:]
	if i := strings.IndexByte(s, '\n'); i >= 0 && i < 200 {
		s = s[i+1:]
	}
	return strings.ToValidUTF8("…\n"+s, "?")
}

// syncUpdate records the agent's update report, ends the updates that
// took too long, and decides whether to ask for one.
func (s *Service) syncUpdate(ctx context.Context, d Device, facts agentproto.Facts, applied string, rep *agentproto.UpdateReport) (*agentproto.AgentUpdate, string, error) {
	var (
		out *agentproto.AgentUpdate
		ack string
	)
	if rep != nil && len(rep.ID) <= 64 {
		ack = rep.ID
	}
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		var u DeviceUpdate
		if err := tx.QueryRow(ctx, `SELECT `+updateCols+` FROM devices WHERE id = $1 FOR UPDATE`, d.ID).Scan(u.dest()...); err != nil {
			return fmt.Errorf("read device: %w", err)
		}
		now := s.now()
		finish := func(state, msg, output string) error {
			u.State, u.Error, u.Output, u.At = state, msg, clip(output, maxUpdateOutput), &now
			outcome := audit.Success
			if state == UpdateFailed {
				u.Failures++
				outcome = audit.Failure
			} else {
				u.Failures, u.Output = 0, ""
			}
			if _, err := tx.Exec(ctx, `UPDATE devices SET update_state = $2, update_error = $3, update_output = $4, update_at = $5,
update_failures = $6 WHERE id = $1`, d.ID, u.State, u.Error, u.Output, now, u.Failures); err != nil {
				return fmt.Errorf("update device: %w", err)
			}
			return s.record(ctx, tx, audit.Entry{Action: "device.update_finish", TargetType: TargetDevice, TargetID: d.ID, TargetName: d.Name,
				Outcome: outcome, Details: map[string]any{"version": u.Version, "from": u.From, "error": msg}})
		}
		open := u.State == UpdateSent || u.State == UpdateRunning
		// The report of the current attempt.
		if rep != nil && open && rep.ID == u.id {
			switch rep.State {
			case agentproto.UpdateRunning:
				if u.State == UpdateSent {
					u.State, u.At = UpdateRunning, &now
					if _, err := tx.Exec(ctx, `UPDATE devices SET update_state = $2, update_at = $3 WHERE id = $1`, d.ID, u.State, now); err != nil {
						return fmt.Errorf("update device: %w", err)
					}
				}
			case agentproto.UpdateOK:
				if err := finish(UpdateOK, "", ""); err != nil {
					return err
				}
			case agentproto.UpdateFailed:
				msg := clip(rep.Error, maxErrorLen)
				if msg == "" {
					msg = "échec sans message de l'agent"
				}
				if err := finish(UpdateFailed, msg, rep.Output); err != nil {
					return err
				}
			}
		}
		open = u.State == UpdateSent || u.State == UpdateRunning
		switch vs := updates.Compare(u.Version, facts.AgentVersion); {
		case open && (vs == "current" || vs == "ahead"):
			// The new agent runs: its report may come later.
			if err := finish(UpdateOK, "", ""); err != nil {
				return err
			}
		case u.State == UpdateSent && u.At != nil && now.Sub(*u.At) > sentTimeout:
			if err := finish(UpdateFailed, "l'agent n'a pas lancé la mise à jour dans les 30 minutes", ""); err != nil {
				return err
			}
		case u.State == UpdateRunning && u.At != nil && now.Sub(*u.At) > runningTimeout:
			if err := finish(UpdateFailed, "la mise à jour ne s'est pas terminée dans les 90 minutes", ""); err != nil {
				return err
			}
		case u.State == UpdateOK && vs == "outdated" && u.At != nil && now.Sub(*u.At) > sentTimeout:
			// Installed, yet the old agent still runs (its service was
			// not restarted): a failure, not a new order every minute.
			if err := finish(UpdateFailed, "l'agent annonce toujours la version "+facts.AgentVersion+" après la mise à jour", ""); err != nil {
				return err
			}
		}
		// Ask for an update?
		windows := facts.Platform == agentproto.PlatformWindows
		s.describeUpdate(&u, facts)
		if !u.Supported || u.VersionState != "outdated" || applied == "" {
			return nil
		}
		switch u.State {
		case UpdateRunning:
			return nil
		case UpdateOK:
			if u.Version == s.Version && u.At != nil && now.Sub(*u.At) <= sentTimeout {
				return nil
			}
		case UpdateSent:
			if u.Version == s.Version {
				out = s.updateOrder(u.id, windows)
				return nil
			}
		case UpdateFailed:
			if u.Version == s.Version && (u.Failures >= MaxUpdateFailures || (u.At != nil && now.Sub(*u.At) < updateBackoff(u.Failures))) {
				return nil
			}
		}
		st, err := readAgentUpdateSettings(ctx, tx, false)
		if err != nil {
			return err
		}
		if st.Mode == UpdateOff || (st.Mode == UpdatePilot && !u.Pilot) || !st.platform(facts) || !st.inWindow(now.Local().Hour()) {
			return nil
		}
		order := s.updateOrder(newUpdateID(), windows)
		if order == nil {
			return nil
		}
		// One decision at a time, so that the count holds.
		if _, err := readAgentUpdateSettings(ctx, tx, true); err != nil {
			return err
		}
		var busy int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM devices WHERE id <> $1 AND update_state IN ('sent', 'running')`, d.ID).Scan(&busy); err != nil {
			return fmt.Errorf("count updates: %w", err)
		}
		if busy >= st.MaxParallel {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE devices SET update_id = $2, update_state = 'sent', update_version = $3, update_from = $4,
update_error = '', update_output = '', update_at = $5 WHERE id = $1`, d.ID, order.ID, order.Version, facts.AgentVersion, now); err != nil {
			return fmt.Errorf("update device: %w", err)
		}
		out = order
		return s.record(ctx, tx, audit.Entry{Action: "device.update_start", TargetType: TargetDevice, TargetID: d.ID, TargetName: d.Name,
			Details: map[string]any{"version": order.Version, "from": facts.AgentVersion, "mode": st.Mode}})
	})
	if err != nil {
		return nil, "", err //nolint:wrapcheck // wrapped inside.
	}
	return out, ack, nil
}

// updateOrder is the order of an update to the console's version, with
// the Windows installer's checksum; nil when that installer is missing.
func (s *Service) updateOrder(id string, windows bool) *agentproto.AgentUpdate {
	o := &agentproto.AgentUpdate{ID: id, Version: s.Version}
	if !windows {
		return o
	}
	if s.Installer == nil {
		return nil
	}
	sum, size, err := s.Installer()
	if err != nil {
		return nil
	}
	o.SHA256, o.Size = sum, size
	return o
}
