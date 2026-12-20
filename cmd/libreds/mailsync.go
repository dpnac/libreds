package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// mail-sync applies the shared mailboxes of LibreDS to the mail server,
// run every minute by a systemd timer:
//   - Dovecot: IMAP rights (acl plugin) of each member on every folder of
//     each shared mailbox, set with doveadm acl; the members see the
//     mailbox in their shared namespace;
//   - Postfix: the sender login map (smtpd_sender_login_maps), which says
//     which account may send with which address: its own addresses, and
//     those of the shared mailboxes it may send as.
//
// It reads GET /api/v1/mail/sync with the auth client token of auth-check
// (usage imap) and the same configuration file. LibreDS is the reference:
// every user= entry of a shared mailbox's folders is LibreDS's, entries
// for other identifiers (owner, group=, anyone) are left alone.

// defaultMailSyncState lists the mailboxes handled by the last run, so a
// mailbox deleted from LibreDS loses its rights too.
const defaultMailSyncState = "/var/lib/libreds-mail-sync/state.json"

// IMAP rights (RFC 4314 names as Dovecot spells them) per access level.
var mailRights = map[string][]string{
	"read": {"lookup", "read", "write-seen"},
	"full": {"lookup", "read", "write", "write-seen", "write-deleted", "insert", "post", "expunge", "create", "delete"},
}

type mailAccount struct {
	Login   string   `json:"login"`
	UPN     string   `json:"upn"`
	Mail    string   `json:"mail"`
	Aliases []string `json:"aliases"`
}

type mailMember struct {
	mailAccount
	Access string `json:"access"`
	SendAs bool   `json:"send_as"`
}

type mailboxSync struct {
	mailAccount
	Members []mailMember `json:"members"`
}

type mailSyncData struct {
	Mailboxes []mailboxSync `json:"mailboxes"`
	Accounts  []mailAccount `json:"accounts"`
}

// name is the account's name for the mail server (configuration:
// username), lower case.
func (a mailAccount) name(username string) string {
	switch username {
	case "login":
		return strings.ToLower(a.Login)
	case "upn":
		return strings.ToLower(a.UPN)
	}
	return strings.ToLower(a.Mail)
}

func (a mailAccount) addresses() []string {
	out := []string{}
	for _, v := range append([]string{a.Mail}, a.Aliases...) {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func fetchMailSync(ctx context.Context, hc *http.Client, cfg authCheckConfig, token string) (mailSyncData, error) {
	var data mailSyncData
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.URL+"/api/v1/mail/sync", nil)
	if err != nil {
		return data, fmt.Errorf("console: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "libreds-mail-sync/"+version)
	resp, err := hc.Do(req)
	if err != nil {
		return data, fmt.Errorf("console: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return data, fmt.Errorf("console: %w", err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return data, errors.New("the console refused the auth client token (revoked or rotated?)")
	case http.StatusForbidden:
		return data, errors.New("the auth client lacks the IMAP usage (console: Mots de passe d'application → clients)")
	default:
		return data, fmt.Errorf("console: HTTP %d", resp.StatusCode)
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return data, errors.New("console: unexpected answer")
	}
	return data, nil
}

// doveadm runs the configured doveadm command.
type doveadm func(ctx context.Context, args ...string) ([]byte, error)

func execDoveadm(cmd []string) doveadm {
	return func(ctx context.Context, args ...string) ([]byte, error) {
		full := append(slices.Clone(cmd[1:]), args...)
		c := exec.CommandContext(ctx, cmd[0], full...) //nolint:gosec // command chosen by the administrator.
		var stderr bytes.Buffer
		c.Stderr = &stderr
		out, err := c.Output()
		if err != nil {
			return out, fmt.Errorf("doveadm %s: %w: %s", strings.Join(args[:min(len(args), 2)], " "), err, strings.TrimSpace(stderr.String()))
		}
		return out, nil
	}
}

// tabRows parses "doveadm -f tab" output: a header line, then rows.
func tabRows(out []byte) [][]string {
	var rows [][]string
	for i, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if i == 0 || line == "" {
			continue
		}
		rows = append(rows, strings.Split(line, "\t"))
	}
	return rows
}

// folders lists a mailbox's own folders (not the shared namespace).
func folders(ctx context.Context, run doveadm, user string) ([]string, error) {
	out, err := run(ctx, "-f", "tab", "mailbox", "list", "-u", user)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, r := range tabRows(out) {
		n := r[0]
		if n == "shared" || strings.HasPrefix(n, "shared/") || strings.HasPrefix(n, "shared.") {
			continue
		}
		names = append(names, n)
	}
	return names, nil
}

// userACL returns the user= entries of a folder, identifier → rights,
// global entries left out (doveadm cannot change them).
func userACL(ctx context.Context, run doveadm, user, folder string) (map[string][]string, error) {
	out, err := run(ctx, "-f", "tab", "acl", "get", "-u", user, folder)
	if err != nil {
		return nil, err
	}
	acl := map[string][]string{}
	for _, r := range tabRows(out) {
		if len(r) < 3 || !strings.HasPrefix(r[0], "user=") || strings.TrimSpace(r[1]) != "" {
			continue
		}
		rights := strings.Fields(r[2])
		sort.Strings(rights)
		acl[strings.ToLower(strings.TrimPrefix(r[0], "user="))] = rights
	}
	return acl, nil
}

// mailSyncReport counts what a run changed.
type mailSyncReport struct {
	Mailboxes, Set, Deleted int
	SendersChanged          bool
	Errors                  []string
}

// applyACL makes the user= entries of every folder of mailbox user equal
// to want (identifier → rights, empty = none).
func applyACL(ctx context.Context, run doveadm, user string, want map[string][]string, rep *mailSyncReport) {
	fs, err := folders(ctx, run, user)
	if err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %v", user, err))
		return
	}
	for _, f := range fs {
		have, err := userACL(ctx, run, user, f)
		if err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s %q: %v", user, f, err))
			continue
		}
		ids := make([]string, 0, len(want))
		for id := range want {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			rights := want[id]
			if slices.Equal(have[id], rights) {
				continue
			}
			args := append([]string{"acl", "set", "-u", user, f, "user=" + id}, rights...)
			if _, err := run(ctx, args...); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%s %q: %v", user, f, err))
				continue
			}
			rep.Set++
		}
		stale := []string{}
		for id := range have {
			if _, ok := want[id]; !ok {
				stale = append(stale, id)
			}
		}
		sort.Strings(stale)
		for _, id := range stale {
			if _, err := run(ctx, "acl", "delete", "-u", user, f, "user="+id); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%s %q: %v", user, f, err))
				continue
			}
			rep.Deleted++
		}
	}
}

// wantedACL is the rights of each member of a mailbox, by name.
func wantedACL(b mailboxSync, username string) map[string][]string {
	want := map[string][]string{}
	for _, m := range b.Members {
		rights, ok := mailRights[m.Access]
		n := m.name(username)
		if !ok || n == "" {
			continue
		}
		r := slices.Clone(rights)
		sort.Strings(r)
		want[n] = r
	}
	return want
}

// sendersMap is the smtpd_sender_login_maps source: each address and the
// names allowed to send with it.
func sendersMap(data mailSyncData, username string) []byte {
	owners := map[string][]string{}
	add := func(addr, name string) {
		if name != "" && !slices.Contains(owners[addr], name) {
			owners[addr] = append(owners[addr], name)
		}
	}
	for _, a := range data.Accounts {
		for _, addr := range a.addresses() {
			add(addr, a.name(username))
		}
	}
	for _, b := range data.Mailboxes {
		for _, m := range b.Members {
			if !m.SendAs {
				continue
			}
			for _, addr := range b.addresses() {
				add(addr, m.name(username))
			}
		}
	}
	addrs := make([]string, 0, len(owners))
	for a := range owners {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	var buf bytes.Buffer
	buf.WriteString("# Managed by libreds mail-sync: changes are overwritten.\n")
	for _, a := range addrs {
		names := owners[a]
		sort.Strings(names)
		fmt.Fprintf(&buf, "%s %s\n", a, strings.Join(names, ","))
	}
	return buf.Bytes()
}

// writeIfChanged replaces path with data (same directory, then rename)
// when it differs; it reports whether it changed.
func writeIfChanged(path string, data []byte, perm os.FileMode) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) { //nolint:gosec // path chosen by the administrator.
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // a directory such as /etc/postfix.
		return false, fmt.Errorf("create directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}

// mailSyncState is what the last run handled.
type mailSyncState struct {
	Mailboxes []string `json:"mailboxes"` // names for Dovecot
}

func readMailSyncState(path string) mailSyncState {
	var st mailSyncState
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // path chosen by the administrator.
		_ = json.Unmarshal(data, &st)
	}
	return st
}

// mailSync applies data; postmap is run on a changed senders map.
func mailSync(ctx context.Context, cfg authCheckConfig, data mailSyncData, run doveadm, postmap func(context.Context, string) error) mailSyncReport {
	var rep mailSyncReport
	st := readMailSyncState(cfg.StateFile)
	handled := []string{}
	for _, b := range data.Mailboxes {
		user := b.name(cfg.Username)
		if user == "" {
			rep.Errors = append(rep.Errors, fmt.Sprintf("shared mailbox %s has no %s (configuration: username)", b.Mail, cfg.Username))
			continue
		}
		handled = append(handled, user)
		applyACL(ctx, run, user, wantedACL(b, cfg.Username), &rep)
		rep.Mailboxes++
	}
	// Mailboxes gone from LibreDS (deleted, or no longer shared): no
	// rights left. Kept in the state until that worked.
	next := slices.Clone(handled)
	for _, user := range st.Mailboxes {
		if slices.Contains(handled, user) {
			continue
		}
		before := len(rep.Errors)
		applyACL(ctx, run, user, map[string][]string{}, &rep)
		if len(rep.Errors) > before {
			next = append(next, user)
		}
	}
	sort.Strings(next)
	if b, err := json.Marshal(mailSyncState{Mailboxes: next}); err == nil {
		if _, err := writeIfChanged(cfg.StateFile, append(b, '\n'), 0o600); err != nil {
			rep.Errors = append(rep.Errors, err.Error())
		}
	}
	if cfg.SendersMap != "" {
		changed, err := writeIfChanged(cfg.SendersMap, sendersMap(data, cfg.Username), 0o644)
		switch {
		case err != nil:
			rep.Errors = append(rep.Errors, err.Error())
		case changed || !compiledMap(cfg.SendersMap):
			// postmap also when no compiled map exists yet (first run,
			// or an earlier postmap failed).
			if err := postmap(ctx, cfg.SendersMap); err != nil {
				rep.Errors = append(rep.Errors, err.Error())
			} else {
				rep.SendersChanged = true
			}
		}
	}
	return rep
}

// compiledMap tells whether postmap made a table of path (hash, lmdb or
// cdb, after default_database_type).
func compiledMap(path string) bool {
	for _, ext := range []string{".db", ".lmdb", ".cdb"} {
		if _, err := os.Stat(path + ext); err == nil {
			return true
		}
	}
	return false
}

func runPostmap(command string) func(context.Context, string) error {
	return func(ctx context.Context, path string) error {
		out, err := exec.CommandContext(ctx, command, path).CombinedOutput() //nolint:gosec // command chosen by the administrator.
		if err != nil {
			return fmt.Errorf("postmap %s: %w: %s", path, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}

// mailSyncMain is the mail-sync command.
func mailSyncMain(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("mail-sync", flag.ExitOnError)
	configPath := fs.String("config", DefaultAuthCheckConfig, "configuration file of auth-check (also doveadm, senders_map, postmap, state_file)")
	quiet := fs.Bool("quiet", false, "print nothing when nothing changed")
	_ = fs.Parse(args)
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "libreds mail-sync:", err)
		os.Exit(1)
	}
	cfg, err := loadAuthCheckConfig(*configPath)
	if err != nil {
		fail(err)
	}
	token, err := readToken(cfg.TokenFile)
	if err != nil {
		fail(err)
	}
	if cfg.Timeout < 30*time.Second {
		cfg.Timeout = 30 * time.Second // the whole directory, not one check
	}
	hc, err := newAuthCheckClient(cfg)
	if err != nil {
		fail(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	data, err := fetchMailSync(ctx, hc, cfg, token)
	if err != nil {
		fail(err)
	}
	rep := mailSync(ctx, cfg, data, execDoveadm(cfg.Doveadm), runPostmap(cfg.Postmap))
	for _, e := range rep.Errors {
		fmt.Fprintln(os.Stderr, "libreds mail-sync:", e)
	}
	if !*quiet || rep.Set+rep.Deleted > 0 || rep.SendersChanged {
		fmt.Printf("libreds mail-sync: %d shared mailboxes, %d rights set, %d removed, senders map %s\n",
			rep.Mailboxes, rep.Set, rep.Deleted, map[bool]string{true: "updated", false: "unchanged"}[rep.SendersChanged])
	}
	if len(rep.Errors) > 0 {
		os.Exit(1)
	}
}
