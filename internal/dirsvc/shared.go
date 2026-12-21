package dirsvc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// A shared mailbox is a disabled account in the shared mailbox OU, created
// by LibreDS: nobody signs in with it; members open it in their own mail
// client and may send as its address. Who may do what is kept in
// shared_mailbox_access and read by the mail server (libreds mail-sync).

var (
	// ErrSharedMailbox refuses what would let someone sign in with a
	// shared mailbox (a password, enabling it).
	ErrSharedMailbox = errors.New("shared mailbox: no sign-in")
	// ErrSharedOU refuses putting an ordinary account in the OU of the
	// shared mailboxes, whose members would get its mail.
	ErrSharedOU = errors.New("only shared mailboxes go in their OU")
)

// sharedOUName is the OU created for the shared mailboxes.
const sharedOUName = "Boîtes partagées"

// Access levels to a shared mailbox.
const (
	AccessNone = "none" // send as the address only
	AccessRead = "read" // read the messages
	AccessFull = "full" // read, file, delete, create folders
)

// maxGrants bounds the users and groups of one mailbox.
const maxGrants = 200

const targetMailbox = "shared_mailbox"

// MailboxGrant gives a user or a group access to a shared mailbox.
type MailboxGrant struct {
	PrincipalID string `json:"principal_id"`
	Kind        string `json:"kind"` // user | group
	Name        string `json:"name"` // login or group name
	DisplayName string `json:"display_name,omitempty"`
	Access      string `json:"access"`
	SendAs      bool   `json:"send_as"`
	// Missing: the user or group is no longer in the directory.
	Missing bool `json:"missing,omitempty"`
}

// SharedMailbox is a shared mailbox and who may use it.
type SharedMailbox struct {
	ID      string         `json:"id"`
	DN      string         `json:"dn"`
	Login   string         `json:"login"`
	UPN     string         `json:"upn"`
	Name    string         `json:"name"`
	Mail    string         `json:"mail"`
	Aliases []string       `json:"aliases"`
	Created time.Time      `json:"created"`
	Grants  []MailboxGrant `json:"grants"`
	// Members is the number of accounts with some access, groups expanded.
	Members int `json:"members"`
}

// sharedOU returns the DN of the shared mailbox OU, "" when none was
// created yet or it was deleted.
func (s *Service) sharedOU(ctx context.Context, d Connector) (string, error) {
	var guid string
	if err := s.pool.QueryRow(ctx, `SELECT ou_guid FROM shared_mailbox_settings`).Scan(&guid); err != nil {
		return "", fmt.Errorf("shared mailbox settings: %w", err)
	}
	if guid == "" {
		return "", nil
	}
	ous, err := d.OUs(ctx)
	if err != nil {
		return "", fmt.Errorf("list OUs: %w", err)
	}
	for _, o := range ous {
		if strings.EqualFold(o.GUID, guid) {
			return o.DN, nil
		}
	}
	return "", nil
}

// ensureSharedOU returns the shared mailbox OU, created on first use.
func (s *Service) ensureSharedOU(ctx context.Context, d Connector) (string, error) {
	dn, err := s.sharedOU(ctx, d)
	if err != nil || dn != "" {
		return dn, err
	}
	o, err := d.CreateOU(ctx, sharedOUName, d.BaseDN(), "Boîtes aux lettres partagées (LibreDS)")
	if errors.Is(err, directory.ErrExists) {
		want := "OU=" + sharedOUName + "," + d.BaseDN()
		ous, lerr := d.OUs(ctx)
		if lerr != nil {
			return "", fmt.Errorf("list OUs: %w", lerr)
		}
		err = fmt.Errorf("find OU %s: %w", want, directory.ErrNotFound)
		for _, x := range ous {
			if strings.EqualFold(x.DN, want) {
				o, err = x, nil
			}
		}
	}
	if err != nil {
		return "", fmt.Errorf("create shared mailbox OU: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE shared_mailbox_settings SET ou_guid = $1, updated_at = now(), updated_by = $2`,
		o.GUID, audit.ActorFrom(ctx).Name); err != nil {
		return "", fmt.Errorf("save shared mailbox OU: %w", err)
	}
	return o.DN, s.record(ctx, audit.Entry{Action: "shared_mailbox.ou", TargetType: targetOU, TargetID: o.GUID, TargetName: o.DN, After: o})
}

// isShared tells a shared mailbox: a disabled account right in the OU.
func isShared(u directory.User, ouDN string) bool {
	return ouDN != "" && !u.Enabled && strings.EqualFold(u.OU, ouDN)
}

// markShared sets SharedMailbox on accounts.
func (s *Service) markShared(ctx context.Context, d Connector, us []directory.User) []directory.User {
	ou, err := s.sharedOU(ctx, d)
	if err != nil || ou == "" {
		return us
	}
	for i := range us {
		us[i].SharedMailbox = isShared(us[i], ou)
	}
	return us
}

// guardSharedOU refuses an ordinary account in the shared mailbox OU.
func (s *Service) guardSharedOU(ctx context.Context, d Connector, ou string) error {
	shared, err := s.sharedOU(ctx, d)
	if err != nil {
		return err
	}
	if shared != "" && strings.EqualFold(strings.TrimSpace(ou), shared) {
		return ErrSharedOU
	}
	return nil
}

// sharedMailbox returns the account id when it is a shared mailbox.
func (s *Service) sharedMailbox(ctx context.Context, d Connector, id string) (directory.User, error) {
	u, err := s.user(ctx, d, id)
	if err != nil {
		return directory.User{}, err
	}
	ou, err := s.sharedOU(ctx, d)
	if err != nil {
		return directory.User{}, err
	}
	if !isShared(u, ou) {
		return directory.User{}, fmt.Errorf("shared mailbox %s: %w", id, directory.ErrNotFound)
	}
	u.SharedMailbox = true
	return u, nil
}

// grantRow is a stored grant.
type grantRow struct {
	principal, kind, access string
	sendAs                  bool
}

func (s *Service) grantRows(ctx context.Context) (map[string][]grantRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT mailbox_guid, principal_guid, principal_kind, access, send_as
		FROM shared_mailbox_access ORDER BY created_at, principal_guid`)
	if err != nil {
		return nil, fmt.Errorf("list shared mailbox access: %w", err)
	}
	out := map[string][]grantRow{}
	for rows.Next() {
		var box string
		var g grantRow
		if err := rows.Scan(&box, &g.principal, &g.kind, &g.access, &g.sendAs); err != nil {
			return nil, fmt.Errorf("scan shared mailbox access: %w", err)
		}
		out[strings.ToLower(box)] = append(out[strings.ToLower(box)], g)
	}
	return out, rows.Err() //nolint:wrapcheck // pgx row error.
}

// directorySnapshot is the users and groups, read once.
type directorySnapshot struct {
	users   []directory.User
	groups  []directory.Group
	ou      string
	userBy  map[string]directory.User // GUID and DN, lower case
	groupBy map[string]directory.Group
}

func (s *Service) snapshot(ctx context.Context, d Connector) (*directorySnapshot, error) {
	ou, err := s.sharedOU(ctx, d)
	if err != nil {
		return nil, err
	}
	us, err := d.Users(ctx)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	gs, err := d.Groups(ctx)
	if err != nil {
		return nil, fmt.Errorf("list groups: %w", err)
	}
	snap := &directorySnapshot{ou: ou, groups: gs, userBy: map[string]directory.User{}, groupBy: map[string]directory.Group{}}
	for _, u := range us {
		if s.isHidden(u.Login) {
			continue
		}
		u.SharedMailbox = isShared(u, ou)
		snap.users = append(snap.users, u)
		snap.userBy[strings.ToLower(u.GUID)] = u
		snap.userBy[strings.ToLower(u.DN)] = u
	}
	for _, g := range gs {
		snap.groupBy[strings.ToLower(g.GUID)] = g
		snap.groupBy[strings.ToLower(g.DN)] = g
	}
	return snap, nil
}

// grant describes a stored grant with its principal's names.
func (snap *directorySnapshot) grant(r grantRow) MailboxGrant {
	g := MailboxGrant{PrincipalID: r.principal, Kind: r.kind, Access: r.access, SendAs: r.sendAs}
	if r.kind == "user" {
		u, ok := snap.userBy[strings.ToLower(r.principal)]
		g.Missing = !ok
		g.Name, g.DisplayName = u.Login, u.DisplayName
	} else {
		gr, ok := snap.groupBy[strings.ToLower(r.principal)]
		g.Missing = !ok
		g.Name = gr.Name
	}
	return g
}

// members returns the enabled accounts a grant reaches, nested groups
// included; shared mailboxes never count as members.
func (snap *directorySnapshot) members(r grantRow) []directory.User {
	usable := func(u directory.User) bool { return u.Enabled && !u.SharedMailbox }
	if r.kind == "user" {
		if u, ok := snap.userBy[strings.ToLower(r.principal)]; ok && usable(u) {
			return []directory.User{u}
		}
		return nil
	}
	root, ok := snap.groupBy[strings.ToLower(r.principal)]
	if !ok {
		return nil
	}
	set := map[string]directory.User{}
	seen := map[string]bool{}
	var walk func(g directory.Group)
	walk = func(g directory.Group) {
		if seen[strings.ToLower(g.DN)] {
			return
		}
		seen[strings.ToLower(g.DN)] = true
		if strings.EqualFold(g.Name, "Domain Users") {
			for _, u := range snap.users {
				if usable(u) {
					set[strings.ToLower(u.GUID)] = u
				}
			}
		}
		for _, m := range g.Members {
			if u, ok := snap.userBy[strings.ToLower(m)]; ok {
				if usable(u) {
					set[strings.ToLower(u.GUID)] = u
				}
			} else if sub, ok := snap.groupBy[strings.ToLower(m)]; ok {
				walk(sub)
			}
		}
	}
	walk(root)
	out := make([]directory.User, 0, len(set))
	for _, u := range set {
		out = append(out, u)
	}
	slices.SortFunc(out, func(a, b directory.User) int { return strings.Compare(a.Login, b.Login) })
	return out
}

func (snap *directorySnapshot) mailbox(u directory.User, rows []grantRow) SharedMailbox {
	m := SharedMailbox{ID: u.GUID, DN: u.DN, Login: u.Login, UPN: u.UPN, Name: u.DisplayName, Mail: u.Mail,
		Aliases: u.Aliases, Created: u.Created, Grants: []MailboxGrant{}}
	if m.Aliases == nil {
		m.Aliases = []string{}
	}
	reached := map[string]bool{}
	for _, r := range rows {
		m.Grants = append(m.Grants, snap.grant(r))
		for _, u := range snap.members(r) {
			reached[strings.ToLower(u.GUID)] = true
		}
	}
	// Groups first, then by name: a stable order for the console and the audit.
	slices.SortStableFunc(m.Grants, func(a, b MailboxGrant) int {
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind) // "group" < "user"
		}
		if c := strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName)); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	m.Members = len(reached)
	return m
}

// SharedMailboxes lists the shared mailboxes, by name.
func (s *Service) SharedMailboxes(ctx context.Context) ([]SharedMailbox, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	snap, err := s.snapshot(ctx, d)
	if err != nil {
		return nil, err
	}
	rows, err := s.grantRows(ctx)
	if err != nil {
		return nil, err
	}
	out := []SharedMailbox{}
	for _, u := range snap.users {
		if u.SharedMailbox {
			out = append(out, snap.mailbox(u, rows[strings.ToLower(u.GUID)]))
		}
	}
	slices.SortFunc(out, func(a, b SharedMailbox) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out, nil
}

// SharedMailbox returns one shared mailbox.
func (s *Service) SharedMailbox(ctx context.Context, id string) (SharedMailbox, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return SharedMailbox{}, err
	}
	return s.readMailbox(ctx, d, id)
}

func (s *Service) readMailbox(ctx context.Context, d Connector, id string) (SharedMailbox, error) {
	if _, err := s.sharedMailbox(ctx, d, id); err != nil {
		return SharedMailbox{}, err
	}
	snap, err := s.snapshot(ctx, d)
	if err != nil {
		return SharedMailbox{}, err
	}
	rows, err := s.grantRows(ctx)
	if err != nil {
		return SharedMailbox{}, err
	}
	u, ok := snap.userBy[strings.ToLower(id)]
	if !ok || !u.SharedMailbox {
		return SharedMailbox{}, fmt.Errorf("shared mailbox %s: %w", id, directory.ErrNotFound)
	}
	return snap.mailbox(u, rows[strings.ToLower(u.GUID)]), nil
}

// NewSharedMailbox creates a shared mailbox; the login is derived from
// the address when empty.
type NewSharedMailbox struct {
	Name    string   `json:"name"`
	Mail    string   `json:"mail"`
	Aliases []string `json:"aliases"`
	Login   string   `json:"login"`
}

// mailboxLogin derives a login from an address's local part.
func mailboxLogin(mail string) string {
	local, _, _ := strings.Cut(strings.ToLower(mail), "@")
	var b strings.Builder
	for _, r := range local {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('.')
		}
	}
	l := strings.Trim(b.String(), ".-_")
	if len(l) > 20 {
		l = strings.TrimRight(l[:20], ".-_")
	}
	if !loginRe.MatchString(l) {
		l = "boite"
	}
	return l
}

// freeLogin returns base, or base with a number, that no object uses.
func freeLogin(ctx context.Context, d Connector, base string) (string, error) {
	for i := 1; i < 100; i++ {
		l := base
		if i > 1 {
			n := strconv.Itoa(i)
			if len(l)+len(n) > 20 {
				l = l[:20-len(n)]
			}
			l += n
		}
		taken, err := d.LoginTaken(ctx, l)
		if err != nil {
			return "", fmt.Errorf("check login: %w", err)
		}
		if !taken {
			return l, nil
		}
	}
	return "", FieldErrors{"login": "taken"}
}

// CreateSharedMailbox creates a shared mailbox, without access yet.
func (s *Service) CreateSharedMailbox(ctx context.Context, in NewSharedMailbox) (SharedMailbox, error) {
	fe := FieldErrors{}
	name, ok := cleanName(in.Name)
	if !ok || name == "" {
		fe["name"] = "required"
	}
	mail := strings.ToLower(strings.TrimSpace(in.Mail))
	if !validAddress(mail) {
		fe["mail"] = "invalid"
	}
	login := strings.ToLower(strings.TrimSpace(in.Login))
	if login != "" && !loginRe.MatchString(login) {
		fe["login"] = "invalid"
	}
	if err := fe.err(); err != nil {
		return SharedMailbox{}, err
	}
	d, err := s.connect(ctx)
	if err != nil {
		return SharedMailbox{}, err
	}
	aliases := in.Aliases
	if aliases == nil {
		aliases = []string{}
	}
	if err := (addressChange{mail: &mail, aliases: &aliases}).check(ctx, d, fe); err != nil {
		return SharedMailbox{}, err
	}
	if login != "" {
		taken, err := d.LoginTaken(ctx, login)
		if err != nil {
			return SharedMailbox{}, fmt.Errorf("check login: %w", err)
		}
		if taken {
			fe["login"] = "taken"
		}
	}
	if err := fe.err(); err != nil {
		return SharedMailbox{}, err
	}
	if login == "" {
		if login, err = freeLogin(ctx, d, mailboxLogin(mail)); err != nil {
			return SharedMailbox{}, err
		}
	}
	ou, err := s.ensureSharedOU(ctx, d)
	if err != nil {
		return SharedMailbox{}, err
	}
	disabled, never := false, true
	desc := "Boîte partagée"
	input := directory.UserInput{
		Login: &login, FamilyName: &name, DisplayName: &name, Mail: &mail, Description: &desc,
		OU: &ou, Enabled: &disabled, PasswordNeverExpires: &never,
	}
	var u directory.User
	minLength := 0
	// The password is never shown nor kept: the account is disabled and
	// nobody signs in with it.
	for attempt := 0; ; attempt++ {
		input.Password = temporaryPassword(minLength)
		u, err = d.CreateUser(ctx, input)
		if attempt < 3 && errors.Is(err, directory.ErrPasswordPolicy) {
			minLength = requiredLength(ctx, d)
			continue
		}
		break
	}
	if err != nil {
		return SharedMailbox{}, fmt.Errorf("create shared mailbox: %w", err)
	}
	if len(aliases) > 0 {
		if _, err := d.UpdateUser(ctx, u.GUID, directory.UserInput{Aliases: &aliases}); err != nil {
			return SharedMailbox{}, fmt.Errorf("set aliases: %w", err)
		}
	}
	m, err := s.readMailbox(ctx, d, u.GUID)
	if err != nil {
		return SharedMailbox{}, err
	}
	return m, s.record(ctx, audit.Entry{Action: "shared_mailbox.create", TargetType: targetMailbox, TargetID: m.ID, TargetName: m.Mail, After: m})
}

// SharedMailboxUpdate renames a shared mailbox or changes its addresses.
type SharedMailboxUpdate struct {
	Name    *string   `json:"name"`
	Mail    *string   `json:"mail"`
	Aliases *[]string `json:"aliases"`
}

// UpdateSharedMailbox changes a shared mailbox's name or addresses.
func (s *Service) UpdateSharedMailbox(ctx context.Context, id string, in SharedMailboxUpdate) (SharedMailbox, error) {
	fe := FieldErrors{}
	if in.Name != nil {
		v, ok := cleanName(*in.Name)
		if !ok || v == "" {
			fe["name"] = "required"
		}
		*in.Name = v
	}
	if in.Mail != nil {
		*in.Mail = strings.ToLower(strings.TrimSpace(*in.Mail))
		if !validAddress(*in.Mail) {
			fe["mail"] = "invalid"
		}
	}
	if err := fe.err(); err != nil {
		return SharedMailbox{}, err
	}
	d, err := s.connect(ctx)
	if err != nil {
		return SharedMailbox{}, err
	}
	before, err := s.readMailbox(ctx, d, id)
	if err != nil {
		return SharedMailbox{}, err
	}
	if err := (addressChange{self: before.ID, oldMail: before.Mail, oldAlias: before.Aliases, mail: in.Mail, aliases: in.Aliases}).check(ctx, d, fe); err != nil {
		return SharedMailbox{}, err
	}
	if err := fe.err(); err != nil {
		return SharedMailbox{}, err
	}
	if _, err := d.UpdateUser(ctx, id, directory.UserInput{FamilyName: in.Name, DisplayName: in.Name, Mail: in.Mail, Aliases: in.Aliases}); err != nil {
		return SharedMailbox{}, fmt.Errorf("update shared mailbox: %w", err)
	}
	after, err := s.readMailbox(ctx, d, id)
	if err != nil {
		return SharedMailbox{}, err
	}
	return after, s.record(ctx, audit.Entry{Action: "shared_mailbox.update", TargetType: targetMailbox, TargetID: after.ID, TargetName: after.Mail,
		Before: before, After: after})
}

// DeleteSharedMailbox deletes a shared mailbox's account and access. The
// messages stay on the mail server.
func (s *Service) DeleteSharedMailbox(ctx context.Context, id string) error {
	d, err := s.connect(ctx)
	if err != nil {
		return err
	}
	m, err := s.readMailbox(ctx, d, id)
	if err != nil {
		return err
	}
	u, err := s.user(ctx, d, id)
	if err != nil {
		return err
	}
	snap, err := s.keepUser(ctx, d, u)
	if err != nil {
		return err
	}
	if err := s.keep(ctx, directory.KindUser, u.GUID, u.Login, u.DN, snap); err != nil {
		return err
	}
	if err := d.DeleteUser(ctx, id); err != nil {
		s.unkeep(ctx, u.GUID)
		return fmt.Errorf("delete shared mailbox: %w", err)
	}
	if err := s.forgetAccess(ctx, id); err != nil {
		return err
	}
	return s.record(ctx, audit.Entry{Action: "shared_mailbox.delete", TargetType: targetMailbox, TargetID: m.ID, TargetName: m.Mail, Before: m})
}

// forgetAccess removes the grants of a deleted object (mailbox, user or
// group).
func (s *Service) forgetAccess(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM shared_mailbox_access WHERE lower(mailbox_guid) = lower($1) OR lower(principal_guid) = lower($1)`, id); err != nil {
		return fmt.Errorf("remove shared mailbox access: %w", err)
	}
	return nil
}

// GrantInput gives a user or a group access to a shared mailbox.
type GrantInput struct {
	PrincipalID string `json:"principal_id"`
	Access      string `json:"access"`
	SendAs      bool   `json:"send_as"`
}

// SetMailboxAccess replaces who may use a shared mailbox.
func (s *Service) SetMailboxAccess(ctx context.Context, id string, in []GrantInput) (SharedMailbox, error) {
	fe := FieldErrors{}
	if len(in) > maxGrants {
		fe["grants"] = "too_many"
	}
	if err := fe.err(); err != nil {
		return SharedMailbox{}, err
	}
	d, err := s.connect(ctx)
	if err != nil {
		return SharedMailbox{}, err
	}
	before, err := s.readMailbox(ctx, d, id)
	if err != nil {
		return SharedMailbox{}, err
	}
	snap, err := s.snapshot(ctx, d)
	if err != nil {
		return SharedMailbox{}, err
	}
	var rows []grantRow
	seen := map[string]bool{}
	for i, g := range in {
		key := "grants." + strconv.Itoa(i)
		pid := strings.ToLower(strings.TrimSpace(g.PrincipalID))
		if !slices.Contains([]string{AccessNone, AccessRead, AccessFull}, g.Access) {
			fe[key+".access"] = "invalid"
			continue
		}
		if g.Access == AccessNone && !g.SendAs {
			continue // nothing granted: removed
		}
		var kind string
		if u, ok := snap.userBy[pid]; ok && strings.EqualFold(u.GUID, pid) {
			if u.SharedMailbox {
				fe[key+".principal_id"] = "shared_mailbox"
				continue
			}
			kind, pid = "user", u.GUID
		} else if gr, ok := snap.groupBy[pid]; ok && strings.EqualFold(gr.GUID, pid) {
			kind, pid = "group", gr.GUID
		} else {
			fe[key+".principal_id"] = "not_found"
			continue
		}
		if seen[strings.ToLower(pid)] {
			fe[key+".principal_id"] = "duplicate"
			continue
		}
		seen[strings.ToLower(pid)] = true
		rows = append(rows, grantRow{principal: pid, kind: kind, access: g.Access, sendAs: g.SendAs})
	}
	if err := fe.err(); err != nil {
		return SharedMailbox{}, err
	}
	actor := audit.ActorFrom(ctx).Name
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM shared_mailbox_access WHERE lower(mailbox_guid) = lower($1)`, before.ID); err != nil {
			return err //nolint:wrapcheck // wrapped below.
		}
		for _, r := range rows {
			if _, err := tx.Exec(ctx, `INSERT INTO shared_mailbox_access (mailbox_guid, principal_guid, principal_kind, access, send_as, created_by)
				VALUES ($1, $2, $3, $4, $5, $6)`, before.ID, r.principal, r.kind, r.access, r.sendAs, actor); err != nil {
				return err //nolint:wrapcheck // wrapped below.
			}
		}
		after := snap.mailbox(snap.userBy[strings.ToLower(before.ID)], rows)
		return audit.Record(ctx, tx, audit.Entry{Action: "shared_mailbox.access", TargetType: targetMailbox, TargetID: before.ID,
			TargetName: before.Mail, Before: map[string]any{"grants": before.Grants}, After: map[string]any{"grants": after.Grants}})
	})
	if err != nil {
		return SharedMailbox{}, fmt.Errorf("save shared mailbox access: %w", err)
	}
	return s.readMailbox(ctx, d, id)
}

// MailAccount is an account as the mail server names it.
type MailAccount struct {
	Login   string   `json:"login"`
	UPN     string   `json:"upn"`
	Mail    string   `json:"mail"`
	Aliases []string `json:"aliases,omitempty"`
}

// MailMember is an account with access to a shared mailbox.
type MailMember struct {
	MailAccount
	Access string `json:"access"`
	SendAs bool   `json:"send_as"`
}

// MailboxSync is a shared mailbox with its members, groups expanded.
type MailboxSync struct {
	MailAccount
	Members []MailMember `json:"members"`
}

// MailSync is what the mail server applies: the shared mailboxes with
// their members, and every enabled account with an address (for the
// sender login map).
type MailSync struct {
	Mailboxes []MailboxSync `json:"mailboxes"`
	Accounts  []MailAccount `json:"accounts"`
}

func mailAccount(u directory.User) MailAccount {
	return MailAccount{Login: strings.ToLower(u.Login), UPN: strings.ToLower(u.UPN), Mail: strings.ToLower(u.Mail), Aliases: u.Aliases}
}

// accessRank orders the access levels.
var accessRank = map[string]int{AccessNone: 0, AccessRead: 1, AccessFull: 2}

// MailSyncData returns the shared mailboxes and accounts for the mail
// server.
func (s *Service) MailSyncData(ctx context.Context) (MailSync, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return MailSync{}, err
	}
	snap, err := s.snapshot(ctx, d)
	if err != nil {
		return MailSync{}, err
	}
	rows, err := s.grantRows(ctx)
	if err != nil {
		return MailSync{}, err
	}
	out := MailSync{Mailboxes: []MailboxSync{}, Accounts: []MailAccount{}}
	for _, u := range snap.users {
		if u.SharedMailbox {
			if u.Mail == "" {
				continue
			}
			box := MailboxSync{MailAccount: mailAccount(u), Members: []MailMember{}}
			byID := map[string]*MailMember{}
			var order []string
			for _, r := range rows[strings.ToLower(u.GUID)] {
				for _, m := range snap.members(r) {
					k := strings.ToLower(m.GUID)
					mm, ok := byID[k]
					if !ok {
						mm = &MailMember{MailAccount: mailAccount(m), Access: AccessNone}
						mm.Aliases = nil
						byID[k] = mm
						order = append(order, k)
					}
					if accessRank[r.access] > accessRank[mm.Access] {
						mm.Access = r.access
					}
					mm.SendAs = mm.SendAs || r.sendAs
				}
			}
			slices.Sort(order)
			for _, k := range order {
				box.Members = append(box.Members, *byID[k])
			}
			out.Mailboxes = append(out.Mailboxes, box)
			continue
		}
		if u.Enabled && u.Mail != "" {
			out.Accounts = append(out.Accounts, mailAccount(u))
		}
	}
	slices.SortFunc(out.Mailboxes, func(a, b MailboxSync) int { return strings.Compare(a.Mail, b.Mail) })
	slices.SortFunc(out.Accounts, func(a, b MailAccount) int { return strings.Compare(a.Login, b.Login) })
	return out, nil
}
