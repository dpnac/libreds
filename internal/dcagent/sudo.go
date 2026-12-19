package dcagent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/dpnac/libreds/internal/dcproto"
)

// sudoersFile is the name of the companion's file in /etc/sudoers.d (no
// dot: sudo skips such names).
const sudoersFile = "libreds-dc"

// sudoersHeader starts the file: local changes are overwritten.
const sudoersHeader = "# Managed by libreds-dc (LibreDS): local changes are overwritten.\n"

// errNoPolicy: the console predates POST /dc/policy.
var errNoPolicy = errors.New("the console does not publish controller policies")

// validNetBIOS accepts the characters of a NetBIOS domain name LibreDS
// creates (letters, digits, hyphen).
func validNetBIOS(s string) bool {
	if s == "" || len(s) > 15 {
		return false
	}
	for _, r := range s {
		if (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

// validSudoGroup accepts the group names the console allows in rules:
// letters, digits, spaces and . _ -, not starting with a hyphen.
func validSudoGroup(s string) bool {
	return strings.TrimSpace(s) != "" && !strings.HasPrefix(s, "-") && !strings.ContainsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" ._-", r)
	})
}

// sudoGroup is a domain group as winbind names it on a controller
// (NETBIOS\group), escaped for sudoers: the backslash and spaces.
func sudoGroup(netbios, group string) string {
	return "%" + netbios + `\\` + strings.ReplaceAll(group, " ", `\ `)
}

// Sudoers renders /etc/sudoers.d/libreds-dc. Invalid names are refused
// rather than skipped: the console validates them already.
func Sudoers(p dcproto.Policy) (string, error) {
	if !validNetBIOS(p.NetBIOS) {
		return "", fmt.Errorf("nom NetBIOS non pris en charge : %q", p.NetBIOS)
	}
	var b strings.Builder
	b.WriteString(sudoersHeader)
	b.WriteString("# Sudo rules of the LibreDS console for all servers.\n")
	for _, g := range p.Sudo {
		if !validSudoGroup(g.Group) {
			return "", fmt.Errorf("nom de groupe non pris en charge : %q", g.Group)
		}
		tag := ""
		if g.NoPassword {
			tag = "NOPASSWD: "
		}
		fmt.Fprintf(&b, "%s ALL=(ALL:ALL) %sALL\n", sudoGroup(p.NetBIOS, strings.ToLower(g.Group)), tag)
	}
	return b.String(), nil
}

// policyGrace is how long the console may stay unreachable (restarting
// during an upgrade) before the policy error is reported.
const policyGrace = 3 * time.Minute

// notePolicy logs a policy error once (not every minute) and keeps it
// for the health report. It reports whether an error reported before is
// gone.
func (a *Agent) notePolicy(err error) bool {
	now := time.Now()
	if a.now != nil {
		now = a.now()
	}
	msg := ""
	var ue *url.Error
	switch {
	case err == nil, errors.Is(err, errNoPolicy):
		// Applied, or an older console: nothing to report.
	case errors.As(err, &ue):
		// The console does not answer: report it once it lasts.
		if a.policyDown.IsZero() {
			a.policyDown = now
		}
		if now.Sub(a.policyDown) >= policyGrace {
			msg = err.Error()
		}
	default:
		msg = err.Error()
	}
	if ue == nil {
		a.policyDown = time.Time{}
	}
	a.mu.Lock()
	prev := a.policyErr
	a.policyErr = msg
	a.mu.Unlock()
	if msg != "" && msg != prev {
		a.Log.Warn("policy not applied", "err", msg)
	}
	return prev != "" && msg == ""
}

func (a *Agent) policyError() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.policyErr
}

// syncPolicy fetches the controllers' policy and applies it.
// It carries the LAPS report, and changes root's password when asked.
func (a *Agent) syncPolicy(ctx context.Context) error {
	p, err := a.fetchPolicy(ctx)
	if err != nil {
		return err
	}
	scErr := a.applySmartCard(ctx, p.SmartCard)
	if errors.Is(scErr, errNoKDCCertificate) {
		// The KDC key was just made: its request goes with the next
		// policy request, answered with the certificate.
		if p2, ferr := a.fetchPolicy(ctx); ferr == nil {
			scErr = a.applySmartCard(ctx, p2.SmartCard)
		}
	}
	a.startBackup(p.Backup)
	err = errors.Join(a.applySudo(ctx, p), a.applyRADIUS(ctx, p.RADIUS, p.NetBIOS), a.applyTACACS(ctx, p.TACACS, p.NetBIOS), scErr)
	// A new root password is reported at once.
	if a.laps().Rotate(ctx, p.LAPS) {
		if _, rerr := a.fetchPolicy(ctx); rerr != nil {
			a.Log.Warn("new root password not reported yet, next attempt in a minute", "err", rerr)
		}
	}
	return err
}

// fetchPolicy sends the LAPS, RADIUS, TACACS+ and PKINIT reports and
// returns the controllers' policy.
func (a *Agent) fetchPolicy(ctx context.Context) (dcproto.Policy, error) {
	l := a.laps()
	rep := a.radiusReport(ctx)
	trep := a.tacacsReport()
	req := dcproto.PolicyRequest{Features: append(l.Features(), dcproto.FeatureRADIUS, dcproto.FeatureTACACS, dcproto.FeatureSmartCard, dcproto.FeatureBackup),
		LAPS: l.Report(ctx), RADIUS: rep, TACACS: trep, SmartCard: a.smartcardReport()}
	var p dcproto.Policy
	if _, err := a.call(ctx, "/dc/policy", true, req, &p); err != nil {
		var ae *apiError
		if errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusMethodNotAllowed) {
			return p, errNoPolicy
		}
		return p, err
	}
	l.Ack(p.LAPSAck)
	a.ackRADIUSEvents(len(rep.Events))
	a.ackTACACSEvents(len(trep.Events))
	return p, nil
}

// applySudo writes the sudoers file, checked by visudo, or removes it
// when no rule applies.
func (a *Agent) applySudo(ctx context.Context, p dcproto.Policy) error {
	path := filepath.Join(a.Paths.SudoersD, sudoersFile)
	if len(p.Sudo) == 0 {
		err := os.Remove(path)
		switch {
		case err == nil:
			a.Log.Info("sudo rules removed", "file", path)
		case !errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("sudo : %w", err)
		}
		return nil
	}
	content, err := Sudoers(p)
	if err != nil {
		return fmt.Errorf("sudo : %w", err)
	}
	if cur, err := os.ReadFile(path); err == nil && string(cur) == content { //nolint:gosec // path from Paths.
		return nil
	}
	if _, err := os.Stat(a.Paths.SudoersD); err != nil {
		return fmt.Errorf("sudo : %s absent (paquet sudo non installé ?)", a.Paths.SudoersD)
	}
	// A dotted name: sudo ignores it while it is checked.
	tmp := filepath.Join(a.Paths.SudoersD, ".libreds-dc.check")
	defer os.Remove(tmp)
	if err := os.WriteFile(tmp, []byte(content), 0o440); err != nil { //nolint:gosec // sudoers mode: read-only, root group.
		return fmt.Errorf("sudo : %w", err)
	}
	if err := os.Chmod(tmp, 0o440); err != nil { //nolint:gosec // sudoers mode, as above.
		return fmt.Errorf("sudo : %w", err)
	}
	if out, err := a.runner.Run(ctx, nil, "visudo", "-cf", tmp); err != nil {
		return fmt.Errorf("sudo : règles refusées par visudo : %s", firstLine(strings.TrimSpace(out+" "+err.Error())))
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("sudo : %w", err)
	}
	a.Log.Info("sudo rules applied", "file", path, "groups", len(p.Sudo))
	return nil
}
