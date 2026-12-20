package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// fakeDovecot keeps ACLs in memory and answers like doveadm -f tab.
type fakeDovecot struct {
	folders map[string][]string                       // user → folders
	acl     map[string]map[string]map[string][]string // user → folder → id → rights
	calls   []string
}

func (f *fakeDovecot) run(_ context.Context, args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	switch {
	case len(args) == 6 && args[2] == "mailbox" && args[3] == "list":
		user := args[5]
		fs, ok := f.folders[user]
		if !ok {
			fs = []string{"INBOX"}
		}
		return []byte("mailbox\n" + strings.Join(fs, "\n") + "\nshared/other@entreprise.fr/INBOX\n"), nil
	case len(args) == 7 && args[2] == "acl" && args[3] == "get":
		var b strings.Builder
		b.WriteString("ID\tGlobal\tRights\n")
		b.WriteString("owner\t1\tlookup read\n") // a global entry: never touched
		ids := []string{}
		for id := range f.acl[args[5]][args[6]] {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			fmt.Fprintf(&b, "%s\t\t%s\n", id, strings.Join(f.acl[args[5]][args[6]][id], " "))
		}
		return []byte(b.String()), nil
	case len(args) >= 6 && args[0] == "acl" && args[1] == "set":
		user, folder, id := args[3], args[4], args[5]
		if f.acl[user] == nil {
			f.acl[user] = map[string]map[string][]string{}
		}
		if f.acl[user][folder] == nil {
			f.acl[user][folder] = map[string][]string{}
		}
		f.acl[user][folder][id] = slices.Clone(args[6:])
		return nil, nil
	case len(args) == 6 && args[0] == "acl" && args[1] == "delete":
		delete(f.acl[args[3]][args[4]], args[5])
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected doveadm %v", args)
}

func (f *fakeDovecot) changes() int {
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, "acl set") || strings.HasPrefix(c, "acl delete") {
			n++
		}
	}
	return n
}

func testMailSyncData() mailSyncData {
	alice := mailAccount{Login: "c.martin", UPN: "c.martin@entreprise.lan", Mail: "c.martin@entreprise.fr", Aliases: []string{"compta@entreprise.fr"}}
	bob := mailAccount{Login: "h.fontaine", UPN: "h.fontaine@entreprise.lan", Mail: "h.fontaine@entreprise.fr"}
	carol := mailAccount{Login: "m.roux", UPN: "m.roux@entreprise.lan", Mail: "m.roux@entreprise.fr"}
	return mailSyncData{
		Accounts: []mailAccount{alice, bob, carol},
		Mailboxes: []mailboxSync{{
			mailAccount: mailAccount{Login: "contact", UPN: "contact@entreprise.lan", Mail: "contact@entreprise.fr", Aliases: []string{"accueil@entreprise.fr"}},
			Members: []mailMember{
				{mailAccount: alice, Access: "full", SendAs: true},
				{mailAccount: bob, Access: "read"},
				{mailAccount: carol, Access: "none", SendAs: true},
			},
		}},
	}
}

func TestMailSync(t *testing.T) {
	dir := t.TempDir()
	cfg := authCheckConfig{Username: "mail", StateFile: filepath.Join(dir, "state", "state.json"), SendersMap: filepath.Join(dir, "senders")}
	dv := &fakeDovecot{folders: map[string][]string{"contact@entreprise.fr": {"INBOX", "Factures 2026"}}, acl: map[string]map[string]map[string][]string{
		// A leftover entry from someone removed meanwhile.
		"contact@entreprise.fr": {"INBOX": {"user=ancien@entreprise.fr": {"lookup", "read"}}},
	}}
	postmaps := 0
	postmap := func(_ context.Context, path string) error {
		postmaps++
		return os.WriteFile(path+".lmdb", nil, 0o600)
	}
	ctx := context.Background()
	data := testMailSyncData()

	rep := mailSync(ctx, cfg, data, dv.run, postmap)
	if len(rep.Errors) > 0 || rep.Mailboxes != 1 || rep.Set != 4 || rep.Deleted != 1 || !rep.SendersChanged || postmaps != 1 {
		t.Fatalf("first run: %+v postmaps=%d calls=%v", rep, postmaps, dv.calls)
	}
	full := "create delete expunge insert lookup post read write write-deleted write-seen"
	for _, f := range []string{"INBOX", "Factures 2026"} {
		got := dv.acl["contact@entreprise.fr"][f]
		if len(got) != 2 || strings.Join(got["user=c.martin@entreprise.fr"], " ") != full ||
			strings.Join(got["user=h.fontaine@entreprise.fr"], " ") != "lookup read write-seen" {
			t.Fatalf("ACL of %s = %v", f, got)
		}
	}
	senders, _ := os.ReadFile(cfg.SendersMap)
	want := "# Managed by libreds mail-sync: changes are overwritten.\n" +
		"accueil@entreprise.fr c.martin@entreprise.fr,m.roux@entreprise.fr\n" +
		"c.martin@entreprise.fr c.martin@entreprise.fr\n" +
		"compta@entreprise.fr c.martin@entreprise.fr\n" +
		"contact@entreprise.fr c.martin@entreprise.fr,m.roux@entreprise.fr\n" +
		"h.fontaine@entreprise.fr h.fontaine@entreprise.fr\n" +
		"m.roux@entreprise.fr m.roux@entreprise.fr\n"
	if string(senders) != want {
		t.Fatalf("senders map:\n%s", senders)
	}

	// Nothing changed: no doveadm write, no postmap.
	dv.calls = nil
	rep = mailSync(ctx, cfg, data, dv.run, postmap)
	if len(rep.Errors) > 0 || rep.Set+rep.Deleted != 0 || rep.SendersChanged || postmaps != 1 || dv.changes() != 0 {
		t.Fatalf("second run: %+v postmaps=%d", rep, postmaps)
	}

	// With username = login, names change everywhere.
	byLogin := cfg
	byLogin.Username = "login"
	byLogin.StateFile = filepath.Join(dir, "state-login.json")
	dvl := &fakeDovecot{folders: map[string][]string{}, acl: map[string]map[string]map[string][]string{}}
	if rep := mailSync(ctx, byLogin, data, dvl.run, postmap); len(rep.Errors) > 0 {
		t.Fatal(rep.Errors)
	}
	if got := dvl.acl["contact"]["INBOX"]; len(got) != 2 || got["user=h.fontaine"] == nil {
		t.Fatalf("ACL by login = %v", dvl.acl)
	}
	if s, _ := os.ReadFile(cfg.SendersMap); !strings.Contains(string(s), "contact@entreprise.fr c.martin,m.roux\n") {
		t.Fatalf("senders by login:\n%s", s)
	}

	// Bob loses access, then the mailbox goes away: its rights go too.
	data.Mailboxes[0].Members = data.Mailboxes[0].Members[:1]
	dv.calls = nil
	rep = mailSync(ctx, cfg, data, dv.run, postmap)
	if rep.Deleted != 2 || rep.Set != 0 || len(rep.Errors) > 0 {
		t.Fatalf("member removed: %+v", rep)
	}
	data.Mailboxes = nil
	rep = mailSync(ctx, cfg, data, dv.run, postmap)
	if rep.Deleted != 2 || rep.Mailboxes != 0 || len(rep.Errors) > 0 {
		t.Fatalf("mailbox removed: %+v", rep)
	}
	if st := readMailSyncState(cfg.StateFile); len(st.Mailboxes) != 0 {
		t.Fatalf("state = %v", st)
	}
	if s, _ := os.ReadFile(cfg.SendersMap); strings.Contains(string(s), "contact@") {
		t.Fatalf("senders still list the mailbox:\n%s", s)
	}
	// Gone from the state: not looked at again.
	dv.calls = nil
	mailSync(ctx, cfg, data, dv.run, postmap)
	for _, c := range dv.calls {
		if strings.Contains(c, "contact@") {
			t.Fatalf("removed mailbox looked at again: %v", dv.calls)
		}
	}
}

func TestMailSyncErrorsKeepState(t *testing.T) {
	dir := t.TempDir()
	cfg := authCheckConfig{Username: "mail", StateFile: filepath.Join(dir, "state.json")}
	if err := os.WriteFile(cfg.StateFile, []byte(`{"mailboxes":["ancienne@entreprise.fr"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	broken := func(context.Context, ...string) ([]byte, error) {
		return nil, fmt.Errorf("doveadm: connection refused")
	}
	rep := mailSync(context.Background(), cfg, mailSyncData{}, broken, nil)
	if len(rep.Errors) != 1 {
		t.Fatalf("errors = %v", rep.Errors)
	}
	// Tried again next time.
	if st := readMailSyncState(cfg.StateFile); !slices.Equal(st.Mailboxes, []string{"ancienne@entreprise.fr"}) {
		t.Fatalf("state = %v", st)
	}
}

func TestMailSyncConfig(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	conf := writeAuthCheckConfig(t, srv, testToken, 0o640,
		"doveadm = /usr/bin/doveadm -c /etc/dovecot/dovecot.conf", "senders_map = /etc/postfix/libreds-senders", "state_file = /var/lib/x/state.json")
	cfg, err := loadAuthCheckConfig(conf)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Doveadm, []string{"/usr/bin/doveadm", "-c", "/etc/dovecot/dovecot.conf"}) || cfg.SendersMap != "/etc/postfix/libreds-senders" ||
		cfg.StateFile != "/var/lib/x/state.json" || cfg.Postmap != "postmap" {
		t.Fatalf("cfg = %+v", cfg)
	}
	for _, bad := range []string{"senders_map = libreds-senders", "state_file = state.json", "doveadm =", "postmap ="} {
		if _, err := loadAuthCheckConfig(writeAuthCheckConfig(t, srv, testToken, 0o640, bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestFetchMailSync(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/mail/sync" || r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"mailboxes":[{"login":"contact","mail":"contact@entreprise.fr","members":[{"login":"c.martin","mail":"c.martin@entreprise.fr","access":"read","send_as":true}]}],"accounts":[]}`))
	}))
	defer srv.Close()
	cfg, err := loadAuthCheckConfig(writeAuthCheckConfig(t, srv, testToken, 0o640))
	if err != nil {
		t.Fatal(err)
	}
	hc, err := newAuthCheckClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	data, err := fetchMailSync(context.Background(), hc, cfg, testToken)
	if err != nil || len(data.Mailboxes) != 1 || data.Mailboxes[0].Members[0].Access != "read" || !data.Mailboxes[0].Members[0].SendAs {
		t.Fatalf("data = %+v, %v", data, err)
	}
	for code, msg := range map[int]string{http.StatusForbidden: "IMAP usage", http.StatusUnauthorized: "refused the auth client token", http.StatusBadGateway: "HTTP 502"} {
		status = code
		if _, err := fetchMailSync(context.Background(), hc, cfg, testToken); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("HTTP %d: %v", code, err)
		}
	}
}

// TestMailSyncDovecot applies rights with a real doveadm, and a real
// postmap when there is one: LIBREDS_TEST_DOVEADM is the doveadm command
// of a running Dovecot with the acl plugin and a shared namespace
// (acl_shared_dict), such as "doveadm -c /path/dovecot.conf".
func TestMailSyncDovecot(t *testing.T) {
	cmd := strings.Fields(os.Getenv("LIBREDS_TEST_DOVEADM"))
	if len(cmd) == 0 {
		t.Skip("LIBREDS_TEST_DOVEADM not set")
	}
	run := execDoveadm(cmd)
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano()%1_000_000)
	box := "partage" + suffix + "@entreprise.fr"
	member := mailAccount{Login: "lecteur" + suffix, Mail: "lecteur" + suffix + "@entreprise.fr"}
	other := mailAccount{Login: "gestion" + suffix, Mail: "gestion" + suffix + "@entreprise.fr"}
	if _, err := run(ctx, "mailbox", "create", "-u", box, "Archives"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := authCheckConfig{Username: "mail", StateFile: filepath.Join(dir, "state.json")}
	postmap := func(context.Context, string) error { return nil }
	if _, err := exec.LookPath("postmap"); err == nil {
		cfg.SendersMap = filepath.Join(dir, "senders")
		postmap = runPostmap("postmap")
	}
	data := mailSyncData{
		Accounts: []mailAccount{member, other},
		Mailboxes: []mailboxSync{{mailAccount: mailAccount{Login: "partage" + suffix, Mail: box},
			Members: []mailMember{{mailAccount: member, Access: "read"}, {mailAccount: other, Access: "full", SendAs: true}}}},
	}
	rep := mailSync(ctx, cfg, data, run, postmap)
	if len(rep.Errors) > 0 || rep.Set != 4 {
		t.Fatalf("report = %+v", rep)
	}
	rights := func(user, mailbox string) string {
		t.Helper()
		out, err := run(ctx, "-f", "tab", "acl", "rights", "-u", user, mailbox)
		if err != nil {
			t.Fatal(err)
		}
		rows := tabRows(out)
		if len(rows) == 0 {
			return ""
		}
		f := strings.Fields(rows[0][0])
		sort.Strings(f)
		return strings.Join(f, " ")
	}
	shared := "shared/" + box + "/"
	if got := rights(member.Mail, shared+"Archives"); got != "lookup read write-seen" {
		t.Fatalf("member rights = %q", got)
	}
	if got := rights(other.Mail, shared+"INBOX"); !strings.Contains(got, "expunge") || !strings.Contains(got, "insert") {
		t.Fatalf("full rights = %q", got)
	}
	// The members see the mailbox in their shared namespace: its INBOX is
	// the "shared/<box>" folder itself (Maildir), its folders below.
	out, err := run(ctx, "mailbox", "list", "-u", member.Mail)
	if lines := strings.Split(string(out), "\n"); err != nil || !slices.Contains(lines, "shared/"+box) || !slices.Contains(lines, shared+"Archives") {
		t.Fatalf("member's list = %s, %v", out, err)
	}
	if cfg.SendersMap != "" {
		q, err := exec.Command("postmap", "-q", box, cfg.SendersMap).Output()
		if err != nil || strings.TrimSpace(string(q)) != other.Mail {
			t.Fatalf("postmap -q %s = %q, %v", box, q, err)
		}
	}
	if rep := mailSync(ctx, cfg, data, run, postmap); rep.Set+rep.Deleted != 0 || len(rep.Errors) > 0 {
		t.Fatalf("second run = %+v", rep)
	}

	// The mailbox goes away: nobody keeps rights.
	data.Mailboxes = nil
	if rep := mailSync(ctx, cfg, data, run, postmap); rep.Deleted != 4 || len(rep.Errors) > 0 {
		t.Fatalf("removal = %+v", rep)
	}
	if got := rights(member.Mail, shared+"Archives"); got != "" {
		t.Fatalf("rights after removal = %q", got)
	}
}
