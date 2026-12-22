// Package updates tells whether a newer LibreDS is published in the APT
// repository the packages come from. It reads the repository's small
// Packages index (no data about this instance is sent) a few times a day.
package updates

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultRepository is the APT repository of the LibreDS packages.
const DefaultRepository = "https://libreds.dpnac.fr/apt"

// Status is the result of the last check.
type Status struct {
	Current string `json:"current"`
	// Latest is the newest version published on this version's channel
	// (stable, or test for -rc/-beta versions); empty before the first
	// successful check.
	Latest    string     `json:"latest,omitempty"`
	Available bool       `json:"available"`
	CheckedAt *time.Time `json:"checked_at,omitempty"`
	Error     string     `json:"error,omitempty"`
	// Disabled: the check is off (configuration, or a development build).
	Disabled bool `json:"disabled,omitempty"`
}

// Checker polls the repository.
type Checker struct {
	Repository string // e.g. DefaultRepository
	Suite      string // Debian release of the repository, "trixie"
	Arch       string // Debian architecture: amd64, arm64
	Version    string // running version
	Interval   time.Duration
	Client     *http.Client
	Log        *slog.Logger

	mu     sync.Mutex
	status Status
}

// Status returns the result of the last check.
func (c *Checker) Status() Status {
	if c == nil {
		return Status{Disabled: true}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.status
	st.Current = c.Version
	return st
}

// Channel is the repository channel of a version: test for pre-releases.
func Channel(version string) string {
	if strings.Contains(version, "-") {
		return "test"
	}
	return "stable"
}

// Run checks after a minute, then every Interval, until ctx ends.
func (c *Checker) Run(ctx context.Context) {
	if _, ok := parse(c.Version); !ok {
		c.mu.Lock()
		c.status.Disabled = true
		c.mu.Unlock()
		return
	}
	interval := c.Interval
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c.Check(ctx)
		t.Reset(interval)
	}
}

// Check reads the repository once.
func (c *Checker) Check(ctx context.Context) {
	if c == nil {
		return
	}
	latest, err := c.latest(ctx)
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status.CheckedAt = &now
	if err != nil {
		c.status.Error = err.Error()
		if c.Log != nil {
			c.Log.Warn("update check", "err", err)
		}
		return
	}
	c.status.Error = ""
	c.status.Latest = latest
	c.status.Available = Newer(latest, c.Version)
}

func (c *Checker) latest(ctx context.Context) (string, error) {
	url := fmt.Sprintf("%s/dists/%s/%s/binary-%s/Packages",
		strings.TrimSuffix(c.Repository, "/"), c.Suite, Channel(c.Version), c.Arch)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("update check: %w", err)
	}
	req.Header.Set("User-Agent", "libreds/"+c.Version)
	hc := c.Client
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("update check: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("update check: %s: HTTP %d", url, resp.StatusCode)
	}
	v, err := LatestIn(io.LimitReader(resp.Body, 4<<20), "libreds")
	if err != nil {
		return "", fmt.Errorf("update check: %s: %w", url, err)
	}
	return v, nil
}

// LatestIn returns the newest version of a package in a Debian Packages
// index.
func LatestIn(r io.Reader, pkg string) (string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	name, best := "", ""
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			name = ""
		case strings.HasPrefix(line, "Package:"):
			name = strings.TrimSpace(strings.TrimPrefix(line, "Package:"))
		case strings.HasPrefix(line, "Version:") && name == pkg:
			v := strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
			if _, ok := parse(v); ok && (best == "" || Newer(v, best)) {
				best = v
			}
		}
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("read index: %w", err)
	}
	if best == "" {
		return "", fmt.Errorf("no %s package in the index", pkg)
	}
	return best, nil
}

type version struct {
	nums [3]int
	pre  string // "" for a release
}

// parse reads MAJOR.MINOR.PATCH[-pre] (an optional leading v). Debian
// packages write the pre-release after "~" (0.4.8~rc1); build metadata
// after "+" is ignored.
func parse(s string) (version, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	s = strings.Replace(s, "~", "-", 1)
	var v version
	core, pre, _ := strings.Cut(s, "-")
	v.pre = pre
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return v, false
		}
		v.nums[i] = n
	}
	return v, true
}

// Newer tells whether version a is newer than b (semantic versions; a
// pre-release is older than its release). Unparsable versions are never
// newer.
func Newer(a, b string) bool {
	va, oka := parse(a)
	vb, okb := parse(b)
	if !oka || !okb {
		return false
	}
	for i := range va.nums {
		if va.nums[i] != vb.nums[i] {
			return va.nums[i] > vb.nums[i]
		}
	}
	switch {
	case va.pre == vb.pre:
		return false
	case va.pre == "":
		return true
	case vb.pre == "":
		return false
	}
	return comparePre(va.pre, vb.pre) > 0
}

// comparePre orders pre-release labels: rc10 after rc9, rc after beta.
func comparePre(a, b string) int {
	ia, ib := strings.IndexFunc(a, isDigit), strings.IndexFunc(b, isDigit)
	if ia >= 0 && ib >= 0 && a[:ia] == b[:ib] {
		na, ea := strconv.Atoi(strings.Trim(a[ia:], "."))
		nb, eb := strconv.Atoi(strings.Trim(b[ib:], "."))
		if ea == nil && eb == nil {
			return na - nb
		}
	}
	return strings.Compare(a, b)
}

func isDigit(r rune) bool { return r >= '0' && r <= '9' }

// Compare situates version v against the reference ref: "current",
// "outdated" (older) or "ahead" (newer); "" when either is unknown or
// unparsable (a development build).
func Compare(ref, v string) string {
	if _, ok := parse(ref); !ok {
		return ""
	}
	if _, ok := parse(v); !ok {
		return ""
	}
	switch {
	case Newer(ref, v):
		return "outdated"
	case Newer(v, ref):
		return "ahead"
	}
	return "current"
}

// Parse tells whether s is a version LibreDS can compare (not a
// development build).
func Parse(s string) (string, bool) {
	_, ok := parse(s)
	return s, ok
}
