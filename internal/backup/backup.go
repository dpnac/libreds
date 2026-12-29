// Package backup makes LibreDS's backups: an archive of the database,
// the configuration and state directories and the directory (an offline
// Samba backup made by one controller's companion), encrypted with age to
// public keys whose private half the server never sees. A local copy is
// kept on the primary and each enabled destination (mounted folder, SFTP,
// S3, SMB, WebDAV) receives one. Restoring is done offline with
// "libreds backup restore" and the private key.
package backup

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/sshalgo"
)

// FieldErrors maps JSON fields to error codes.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

// Errors.
var (
	// ErrNotConfigured: no recipient, so nothing can be encrypted.
	ErrNotConfigured = errors.New("backup: no encryption key set")
	// ErrNotFound: no such destination or run.
	ErrNotFound = errors.New("backup: not found")
	// ErrBusy: a backup is already queued or running.
	ErrBusy = errors.New("backup: a backup is already in progress")
	// ErrNoLocalCopy: the archive is no longer on this server.
	ErrNoLocalCopy = errors.New("backup: no local copy")
	// ErrSSHKeyType: an SSH key age cannot encrypt to (only ssh-ed25519
	// and ssh-rsa can).
	ErrSSHKeyType = errors.New("backup: SSH keys must be ssh-ed25519 or ssh-rsa")
	// ErrPostQuantumSSH: a post-quantum SSH key (ssh-mldsa…); age1pq1 keys
	// are the post-quantum choice.
	ErrPostQuantumSSH = errors.New("backup: post-quantum SSH keys are not supported, use an age1pq1 key")
)

// Settings of the backups.
type Settings struct {
	Enabled          bool       `json:"enabled"`
	ScheduleTime     string     `json:"schedule_time"`
	KeepDaily        int        `json:"keep_daily"`
	KeepMonthly      int        `json:"keep_monthly"`
	KeepLocal        int        `json:"keep_local"`
	Recipients       []string   `json:"recipients"`
	IncludeDirectory bool       `json:"include_directory"`
	Configured       bool       `json:"configured"`
	NextRun          *time.Time `json:"next_run,omitempty"`
	UpdatedAt        time.Time  `json:"updated_at"`
	UpdatedBy        string     `json:"updated_by,omitempty"`
}

func (s Settings) auditView() map[string]any {
	return map[string]any{"enabled": s.Enabled, "schedule_time": s.ScheduleTime, "keep_daily": s.KeepDaily,
		"keep_monthly": s.KeepMonthly, "keep_local": s.KeepLocal, "recipients": s.Recipients,
		"include_directory": s.IncludeDirectory}
}

// SettingsInput changes the settings; nil fields are kept.
type SettingsInput struct {
	Enabled          *bool     `json:"enabled"`
	ScheduleTime     *string   `json:"schedule_time"`
	KeepDaily        *int      `json:"keep_daily"`
	KeepMonthly      *int      `json:"keep_monthly"`
	KeepLocal        *int      `json:"keep_local"`
	Recipients       *[]string `json:"recipients"`
	IncludeDirectory *bool     `json:"include_directory"`
}

// Paths the archive is made from.
type Paths struct {
	// DataDir is the state directory (/var/lib/libreds): master key,
	// internal CA. Its "backups" sub-directory holds the archives.
	DataDir string
	// ConfigDir holds libreds.yaml (/etc/libreds).
	ConfigDir string
	// DatabaseURL is dumped with pg_dump.
	DatabaseURL string
}

// Service keeps the settings, the destinations and the runs, and makes
// the backups (Run, on the primary).
type Service struct {
	pool  *pgxpool.Pool
	box   *secretbox.Box
	paths Paths
	log   *slog.Logger
	now   func() time.Time
	// Version is LibreDS's version, written in the manifest.
	Version string
	// Targets builds a destination's client (tests replace it).
	Targets func(Destination, Secret) (Target, error)
	// DirectoryWait bounds the wait for the controller's backup.
	DirectoryWait time.Duration
	// PGDump and PGRestore name the PostgreSQL tools; DumpArgs are added
	// to pg_dump's (tests dump their own schema only).
	PGDump, PGRestore string
	DumpArgs          []string
	// TLSConfig, when set, verifies S3 and WebDAV servers (tests).
	TLSConfig *tls.Config
	// TestFolderRoots replaces FolderRoots (tests).
	TestFolderRoots []string

	wake chan struct{}
	// uploads serializes the chunks of a run's directory backup.
	uploads sync.Mutex
}

// New returns the service.
func New(pool *pgxpool.Pool, box *secretbox.Box, paths Paths, log *slog.Logger) *Service {
	s := &Service{pool: pool, box: box, paths: paths, log: log, now: time.Now,
		DirectoryWait: 20 * time.Minute, PGDump: "pg_dump", PGRestore: "pg_restore", wake: make(chan struct{}, 1)}
	s.Targets = s.newTarget
	return s
}

var scheduleRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// ParseRecipient reads an age public key (age1..., age1pq1...) or an SSH
// public key (ssh-ed25519, ssh-rsa), as in age's recipients files.
func ParseRecipient(line string) (age.Recipient, error) {
	line = strings.TrimSpace(line)
	switch {
	case sshalgo.PostQuantum(line):
		return nil, ErrPostQuantumSSH
	case strings.HasPrefix(line, "ecdsa-"), strings.HasPrefix(line, "sk-"),
		strings.HasPrefix(line, "ssh-") && !strings.HasPrefix(line, "ssh-ed25519 ") && !strings.HasPrefix(line, "ssh-rsa "):
		return nil, ErrSSHKeyType
	case strings.HasPrefix(line, "age1"):
		// X25519 keys (age-keygen's default) and hybrid post-quantum ones.
		rs, err := age.ParseRecipients(strings.NewReader(line)) //nolint:staticcheck // X25519 accepted on purpose.
		if err != nil {
			return nil, fmt.Errorf("age recipient: %w", err)
		}
		return rs[0], nil
	case strings.HasPrefix(line, "ssh-"):
		r, err := agessh.ParseRecipient(line) //nolint:staticcheck // SSH keys accepted on purpose, as by age.
		if err != nil {
			return nil, fmt.Errorf("ssh recipient: %w", err)
		}
		return r, nil
	}
	return nil, errors.New("unknown recipient type")
}

// Recipients parses the settings' recipients.
func Recipients(lines []string) ([]age.Recipient, error) {
	out := make([]age.Recipient, 0, len(lines))
	for _, l := range lines {
		r, err := ParseRecipient(l)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, ErrNotConfigured
	}
	return out, nil
}

func normalizeRecipients(in []string) []string {
	out := make([]string, 0, len(in))
	for _, l := range in {
		// An SSH key keeps its comment out: it is the key that matters.
		f := strings.Fields(l)
		switch {
		case len(f) == 0:
			continue
		case strings.HasPrefix(f[0], "ssh-") && len(f) >= 2:
			l = f[0] + " " + f[1]
		default:
			l = f[0]
		}
		if !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}

func validateSettings(s Settings) FieldErrors {
	fe := FieldErrors{}
	if !scheduleRe.MatchString(s.ScheduleTime) {
		fe["schedule_time"] = "invalid"
	}
	if s.KeepDaily < 1 || s.KeepDaily > 366 {
		fe["keep_daily"] = "out_of_range"
	}
	if s.KeepMonthly < 0 || s.KeepMonthly > 120 {
		fe["keep_monthly"] = "out_of_range"
	}
	if s.KeepLocal < 1 || s.KeepLocal > 60 {
		fe["keep_local"] = "out_of_range"
	}
	switch {
	case len(s.Recipients) > 10:
		fe["recipients"] = "too_many"
	case len(s.Recipients) > 0:
		rs, err := Recipients(s.Recipients)
		switch {
		case errors.Is(err, ErrPostQuantumSSH):
			fe["recipients"] = "post_quantum"
		case errors.Is(err, ErrSSHKeyType):
			fe["recipients"] = "ssh_type"
		case err != nil:
			fe["recipients"] = "invalid"
		}
		if err != nil {
			break
		}
		// Post-quantum and classic keys cannot be mixed in one file.
		if w, err := age.Encrypt(io.Discard, rs...); err != nil {
			fe["recipients"] = "incompatible"
		} else {
			_ = w.Close()
		}
	case s.Enabled:
		fe["recipients"] = "required"
	}
	return fe
}

// Settings returns the settings.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	return s.readSettings(ctx, s.pool)
}

func (s *Service) readSettings(ctx context.Context, q db.Querier) (Settings, error) {
	var st Settings
	err := q.QueryRow(ctx, `
SELECT enabled, schedule_time, keep_daily, keep_monthly, keep_local, recipients, include_directory, updated_at, updated_by
FROM backup_settings`).Scan(&st.Enabled, &st.ScheduleTime, &st.KeepDaily, &st.KeepMonthly, &st.KeepLocal,
		&st.Recipients, &st.IncludeDirectory, &st.UpdatedAt, &st.UpdatedBy)
	if err != nil {
		return Settings{}, fmt.Errorf("read backup settings: %w", err)
	}
	if st.Recipients == nil {
		st.Recipients = []string{}
	}
	st.Configured = len(st.Recipients) > 0
	if st.Enabled && st.Configured {
		next := nextRun(s.now(), st.ScheduleTime)
		st.NextRun = &next
	}
	return st, nil
}

// nextRun is the next daily run at hh:mm local time after now.
func nextRun(now time.Time, hhmm string) time.Time {
	t, err := time.Parse("15:04", hhmm)
	if err != nil {
		return now
	}
	n := time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, now.Location())
	if !n.After(now) {
		n = n.AddDate(0, 0, 1)
	}
	return n
}

// UpdateSettings changes the settings.
func (s *Service) UpdateSettings(ctx context.Context, in SettingsInput) (Settings, error) {
	var after Settings
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := s.readSettings(ctx, tx)
		if err != nil {
			return err
		}
		next := before
		if in.Enabled != nil {
			next.Enabled = *in.Enabled
		}
		if in.ScheduleTime != nil {
			next.ScheduleTime = strings.TrimSpace(*in.ScheduleTime)
		}
		if in.KeepDaily != nil {
			next.KeepDaily = *in.KeepDaily
		}
		if in.KeepMonthly != nil {
			next.KeepMonthly = *in.KeepMonthly
		}
		if in.KeepLocal != nil {
			next.KeepLocal = *in.KeepLocal
		}
		if in.IncludeDirectory != nil {
			next.IncludeDirectory = *in.IncludeDirectory
		}
		if in.Recipients != nil {
			next.Recipients = normalizeRecipients(*in.Recipients)
		}
		if fe := validateSettings(next); len(fe) > 0 {
			return fe
		}
		if _, err := tx.Exec(ctx, `
UPDATE backup_settings SET enabled = $1, schedule_time = $2, keep_daily = $3, keep_monthly = $4, keep_local = $5,
    recipients = $6, include_directory = $7, updated_at = now(), updated_by = $8`,
			next.Enabled, next.ScheduleTime, next.KeepDaily, next.KeepMonthly, next.KeepLocal, next.Recipients,
			next.IncludeDirectory, audit.ActorFrom(ctx).Name); err != nil {
			return fmt.Errorf("update backup settings: %w", err)
		}
		if after, err = s.readSettings(ctx, tx); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "backup.settings", TargetType: "settings", TargetName: "backups",
			Before: before.auditView(), After: after.auditView()})
	})
	if err != nil {
		return Settings{}, err //nolint:wrapcheck // wrapped inside.
	}
	s.Wake()
	return after, nil
}

// Wake makes Run look for work now.
func (s *Service) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
