package dirsvc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// Recycle bin. A deleted user, group or OU stays in the directory as a
// tombstone (same GUID and SID) for the tombstone lifetime, but the
// directory drops its attributes and memberships. LibreDS keeps them in
// recycle_bin when it deletes the object, and gives them back on restore.
// What LibreDS revoked at the deletion (application passwords, sessions,
// SSH keys and certificates, smart cards, an automatic membership rule)
// does not come back.

// binRef names a directory object by GUID, with its DN and name when it
// was kept.
type binRef struct {
	GUID string `json:"id,omitempty"`
	DN   string `json:"dn"`
	Name string `json:"name"`
	Kind string `json:"kind,omitempty"` // user | group (members, managed by)
}

// binGrant is a shared mailbox access row.
type binGrant struct {
	MailboxGUID   string `json:"mailbox_id"`
	PrincipalGUID string `json:"principal_id"`
	PrincipalKind string `json:"principal_kind"`
	Access        string `json:"access"`
	SendAs        bool   `json:"send_as"`
}

// binSnapshot is the copy kept at the deletion.
type binSnapshot struct {
	User  *directory.User  `json:"user,omitempty"`
	Group *directory.Group `json:"group,omitempty"`
	OU    *directory.OU    `json:"ou,omitempty"`
	// MemberOf: the groups the object was a direct member of.
	MemberOf []binRef `json:"member_of,omitempty"`
	// Members of a group.
	Members   []binRef `json:"members,omitempty"`
	Manager   *binRef  `json:"manager,omitempty"`
	ManagedBy *binRef  `json:"managed_by,omitempty"`
	// Privileged: a linked administrator account, or a member (nested
	// included) of an administration group.
	Privileged    bool       `json:"privileged,omitempty"`
	MailboxAccess []binGrant `json:"mailbox_access,omitempty"`
}

// DeletedObject is an entry of the recycle bin.
type DeletedObject struct {
	directory.DeletedObject
	DisplayName string `json:"display_name,omitempty"`
	Mail        string `json:"mail,omitempty"`
	Description string `json:"description,omitempty"`
	// Kept: LibreDS deleted the object and kept its attributes and
	// memberships; otherwise it comes back bare.
	Kept      bool   `json:"kept"`
	DeletedBy string `json:"deleted_by,omitempty"`
	// RestorableUntil: the directory purges the tombstone then.
	RestorableUntil time.Time `json:"restorable_until"`
	// Groups: memberships kept (users, groups); Members: members kept
	// (groups).
	Groups        int  `json:"groups"`
	Members       int  `json:"members"`
	SharedMailbox bool `json:"shared_mailbox,omitempty"`
	Privileged    bool `json:"privileged,omitempty"`
	// ParentName names a deleted parent container (ParentGUID).
	ParentName string `json:"parent_name,omitempty"`
}

// RecycleBin is the content of the recycle bin.
type RecycleBin struct {
	LifetimeDays int             `json:"lifetime_days"`
	Objects      []DeletedObject `json:"objects"`
}

// ParentMissingError reports that the container of a deleted object is gone. When it
// is in the recycle bin itself, Parent names it: restore it first, or
// choose another OU.
type ParentMissingError struct {
	Parent *DeletedObject
}

func (e *ParentMissingError) Error() string { return "restore: " + directory.ErrParentMissing.Error() }

// Unwrap lets errors.Is match directory.ErrParentMissing.
func (e *ParentMissingError) Unwrap() error { return directory.ErrParentMissing }

// RestoreWarning is something a restore could not bring back.
type RestoreWarning struct {
	// Code: address_taken, upn_taken, manager_missing, group_missing,
	// group_managed, member_missing.
	Code  string `json:"code"`
	Value string `json:"value,omitempty"`
}

// RestoreInput chooses where the object comes back; empty: where it was.
type RestoreInput struct {
	OU string `json:"ou"`
}

// RestoreResult is a restored object, with the temporary password of a
// user account (shown once; none for a shared mailbox).
type RestoreResult struct {
	Kind               string           `json:"kind"`
	User               *directory.User  `json:"user,omitempty"`
	Group              *directory.Group `json:"group,omitempty"`
	OU                 *directory.OU    `json:"ou,omitempty"`
	Password           string           `json:"password,omitempty"`
	MustChangePassword bool             `json:"must_change_password,omitempty"`
	// Kept: the attributes and memberships LibreDS kept were applied.
	Kept     bool             `json:"kept"`
	Warnings []RestoreWarning `json:"warnings"`
}

// binRow is a row of recycle_bin.
type binRow struct {
	deletedBy string
	deletedAt time.Time
	forgotten bool
	snap      *binSnapshot
}

// ------------------------------------------------------------ at deletion

// keepUser builds the copy of a user about to be deleted.
func (s *Service) keepUser(ctx context.Context, d Connector, u directory.User) (binSnapshot, error) {
	snap := binSnapshot{User: &u, Privileged: u.Description == LinkedAdminDescription}
	groups, err := d.Groups(ctx)
	if err != nil {
		return snap, fmt.Errorf("list groups: %w", err)
	}
	snap.MemberOf = groupRefs(groups, u.MemberOf)
	if u.Manager != "" {
		users, err := d.Users(ctx)
		if err != nil {
			return snap, fmt.Errorf("list users: %w", err)
		}
		snap.Manager = &binRef{DN: u.Manager, Kind: directory.KindUser}
		if i := slices.IndexFunc(users, func(x directory.User) bool { return strings.EqualFold(x.DN, u.Manager) }); i >= 0 {
			snap.Manager.GUID, snap.Manager.Name = users[i].GUID, users[i].Login
		}
	}
	snap.Privileged = snap.Privileged || privilegedIn(groups, u.MemberOf)
	snap.MailboxAccess, err = s.grantsOf(ctx, u.GUID)
	return snap, err
}

// keepGroup builds the copy of a group about to be deleted.
func (s *Service) keepGroup(ctx context.Context, d Connector, g directory.Group) (binSnapshot, error) {
	snap := binSnapshot{Group: &g}
	groups, err := d.Groups(ctx)
	if err != nil {
		return snap, fmt.Errorf("list groups: %w", err)
	}
	snap.MemberOf = groupRefs(groups, g.MemberOf)
	var users []directory.User
	if len(g.Members) > 0 || g.ManagedBy != "" {
		if users, err = d.Users(ctx); err != nil {
			return snap, fmt.Errorf("list users: %w", err)
		}
	}
	ref := func(dn string) binRef {
		r := binRef{DN: dn}
		if i := slices.IndexFunc(users, func(u directory.User) bool { return strings.EqualFold(u.DN, dn) }); i >= 0 {
			r.GUID, r.Name, r.Kind = users[i].GUID, users[i].Login, directory.KindUser
		} else if i := slices.IndexFunc(groups, func(x directory.Group) bool { return strings.EqualFold(x.DN, dn) }); i >= 0 {
			r.GUID, r.Name, r.Kind = groups[i].GUID, groups[i].Name, directory.KindGroup
		} else {
			r.Name = rdnValue(dn)
		}
		return r
	}
	for _, m := range g.Members {
		snap.Members = append(snap.Members, ref(m))
	}
	if g.ManagedBy != "" {
		r := ref(g.ManagedBy)
		snap.ManagedBy = &r
	}
	snap.Privileged = privilegedIn(groups, g.MemberOf)
	snap.MailboxAccess, err = s.grantsOf(ctx, g.GUID)
	return snap, err
}

// groupRefs resolves group DNs; unknown ones are left out.
func groupRefs(groups []directory.Group, dns []string) []binRef {
	var out []binRef
	for _, dn := range dns {
		if i := slices.IndexFunc(groups, func(g directory.Group) bool { return strings.EqualFold(g.DN, dn) }); i >= 0 {
			out = append(out, binRef{GUID: groups[i].GUID, DN: groups[i].DN, Name: groups[i].Name})
		}
	}
	return out
}

// rdnValue returns the value of the first RDN of a DN.
func rdnValue(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	_, v, ok := strings.Cut(first, "=")
	if !ok {
		return dn
	}
	return strings.ReplaceAll(v, `\`, "")
}

// privilegedIn tells whether the groups at dns, or the groups that
// contain them, include an administration group.
func privilegedIn(groups []directory.Group, dns []string) bool {
	byDN := make(map[string]directory.Group, len(groups))
	for _, g := range groups {
		byDN[strings.ToLower(g.DN)] = g
	}
	seen := map[string]bool{}
	for queue := slices.Clone(dns); len(queue) > 0; {
		dn := strings.ToLower(queue[0])
		queue = queue[1:]
		g, ok := byDN[dn]
		if !ok || seen[dn] {
			continue
		}
		seen[dn] = true
		if slices.Contains(directory.PrivilegedGroups, strings.ToLower(g.Name)) {
			return true
		}
		queue = append(queue, g.MemberOf...)
	}
	return false
}

// grantsOf returns the shared mailbox access rows of a mailbox, user or
// group.
func (s *Service) grantsOf(ctx context.Context, id string) ([]binGrant, error) {
	rows, err := s.pool.Query(ctx, `
SELECT mailbox_guid, principal_guid, principal_kind, access, send_as FROM shared_mailbox_access
WHERE lower(mailbox_guid) = lower($1) OR lower(principal_guid) = lower($1)
ORDER BY mailbox_guid, principal_guid`, id)
	if err != nil {
		return nil, fmt.Errorf("load shared mailbox access: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (binGrant, error) {
		var g binGrant
		if err := r.Scan(&g.MailboxGUID, &g.PrincipalGUID, &g.PrincipalKind, &g.Access, &g.SendAs); err != nil {
			return g, fmt.Errorf("scan shared mailbox access: %w", err)
		}
		return g, nil
	})
	if err != nil {
		return nil, fmt.Errorf("load shared mailbox access: %w", err)
	}
	return out, nil
}

// keep stores the copy of an object about to be deleted. A copy left by
// an earlier deletion of the same object is replaced.
func (s *Service) keep(ctx context.Context, kind, guid, name, dn string, snap binSnapshot) error {
	b, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("encode recycle bin copy: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `
INSERT INTO recycle_bin (object_guid, kind, name, dn, snapshot, deleted_by)
VALUES (lower($1), $2, $3, $4, $5, $6)
ON CONFLICT (object_guid) DO UPDATE SET kind = EXCLUDED.kind, name = EXCLUDED.name, dn = EXCLUDED.dn,
  snapshot = EXCLUDED.snapshot, deleted_by = EXCLUDED.deleted_by, deleted_at = now(),
  forgotten_at = NULL, forgotten_by = ''`,
		guid, kind, name, dn, b, audit.ActorFrom(ctx).Name); err != nil {
		return fmt.Errorf("keep recycle bin copy: %w", err)
	}
	return nil
}

// unkeep drops the copy of an object whose deletion failed.
func (s *Service) unkeep(ctx context.Context, guid string) {
	_, _ = s.pool.Exec(ctx, `DELETE FROM recycle_bin WHERE object_guid = lower($1)`, guid)
}

// ---------------------------------------------------------------- listing

// binRows loads the recycle bin rows by GUID.
func (s *Service) binRows(ctx context.Context) (map[string]binRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT object_guid, snapshot, deleted_by, deleted_at, forgotten_at IS NOT NULL FROM recycle_bin`)
	if err != nil {
		return nil, fmt.Errorf("load recycle bin: %w", err)
	}
	defer rows.Close()
	out := map[string]binRow{}
	for rows.Next() {
		var (
			guid string
			raw  []byte
			r    binRow
		)
		if err := rows.Scan(&guid, &raw, &r.deletedBy, &r.deletedAt, &r.forgotten); err != nil {
			return nil, fmt.Errorf("read recycle bin: %w", err)
		}
		if raw != nil {
			r.snap = &binSnapshot{}
			if err := json.Unmarshal(raw, r.snap); err != nil {
				return nil, fmt.Errorf("decode recycle bin copy of %s: %w", guid, err)
			}
		}
		out[guid] = r
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read recycle bin: %w", err)
	}
	return out, nil
}

// entry builds a recycle bin entry from a tombstone and its row.
func entry(o directory.DeletedObject, r binRow, ok bool, lifetime time.Duration) DeletedObject {
	e := DeletedObject{DeletedObject: o}
	if ok {
		e.DeletedAt, e.DeletedBy = r.deletedAt, r.deletedBy
	}
	e.RestorableUntil = e.DeletedAt.Add(lifetime)
	if !ok || r.snap == nil {
		return e
	}
	sn := r.snap
	e.Kept, e.Privileged, e.Groups, e.Members = true, sn.Privileged, len(sn.MemberOf), len(sn.Members)
	switch {
	case sn.User != nil:
		e.DisplayName, e.Mail, e.Description, e.SharedMailbox = sn.User.DisplayName, sn.User.Mail, sn.User.Description, sn.User.SharedMailbox
		e.Enabled = sn.User.Enabled
	case sn.Group != nil:
		e.Mail, e.Description = sn.Group.Mail, sn.Group.Description
	case sn.OU != nil:
		e.Description = sn.OU.Description
	}
	return e
}

// RecycleBin lists the deleted users, groups and OUs that can still be
// restored, most recent first. Copies of objects the directory no longer
// has (purged, or restored elsewhere) are dropped.
func (s *Service) RecycleBin(ctx context.Context) (RecycleBin, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return RecycleBin{}, err
	}
	objs, err := d.DeletedObjects(ctx)
	if err != nil {
		return RecycleBin{}, fmt.Errorf("list deleted objects: %w", err)
	}
	lifetime, err := d.TombstoneLifetime(ctx)
	if err != nil {
		return RecycleBin{}, fmt.Errorf("tombstone lifetime: %w", err)
	}
	rows, err := s.binRows(ctx)
	if err != nil {
		return RecycleBin{}, err
	}
	now := time.Now()
	present := make([]string, 0, len(objs))
	out := RecycleBin{LifetimeDays: int(lifetime / (24 * time.Hour)), Objects: []DeletedObject{}}
	names := map[string]string{}
	for _, o := range objs {
		names[strings.ToLower(o.GUID)] = o.Name
	}
	for _, o := range objs {
		guid := strings.ToLower(o.GUID)
		present = append(present, guid)
		r, ok := rows[guid]
		if (ok && r.forgotten) || s.isHidden(o.Login) {
			continue
		}
		e := entry(o, r, ok, lifetime)
		if e.RestorableUntil.Before(now) {
			continue
		}
		e.ParentName = names[o.ParentGUID]
		out.Objects = append(out.Objects, e)
	}
	slices.SortStableFunc(out.Objects, func(a, b DeletedObject) int { return b.DeletedAt.Compare(a.DeletedAt) })
	if _, err := s.pool.Exec(ctx, `
DELETE FROM recycle_bin WHERE NOT (object_guid = ANY($1)) AND deleted_at < now() - interval '1 hour'`, present); err != nil {
		return RecycleBin{}, fmt.Errorf("drop purged copies: %w", err)
	}
	return out, nil
}

// DeletedObject returns one entry of the recycle bin.
func (s *Service) DeletedObject(ctx context.Context, id string) (DeletedObject, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return DeletedObject{}, err
	}
	e, _, err := s.deleted(ctx, d, id)
	return e, err
}

// deleted returns a visible entry of the recycle bin and the copy kept.
func (s *Service) deleted(ctx context.Context, d Connector, id string) (DeletedObject, *binSnapshot, error) {
	o, err := d.DeletedObject(ctx, id)
	if err != nil {
		return DeletedObject{}, nil, fmt.Errorf("deleted object: %w", err)
	}
	if s.isHidden(o.Login) {
		return DeletedObject{}, nil, fmt.Errorf("deleted object: %w", directory.ErrNotFound)
	}
	lifetime, err := d.TombstoneLifetime(ctx)
	if err != nil {
		return DeletedObject{}, nil, fmt.Errorf("tombstone lifetime: %w", err)
	}
	var r binRow
	err = s.pool.QueryRow(ctx, `
SELECT snapshot, deleted_by, deleted_at, forgotten_at IS NOT NULL FROM recycle_bin WHERE object_guid = lower($1)`, id).
		Scan(&r.snap, &r.deletedBy, &r.deletedAt, &r.forgotten)
	found := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return DeletedObject{}, nil, fmt.Errorf("load recycle bin copy: %w", err)
	}
	if found && r.forgotten {
		return DeletedObject{}, nil, fmt.Errorf("deleted object: %w", directory.ErrNotFound)
	}
	e := entry(o, r, found, lifetime)
	if o.ParentGUID != "" {
		if p, err := d.DeletedObject(ctx, o.ParentGUID); err == nil {
			e.ParentName = p.Name
		}
	}
	return e, r.snap, nil
}

// ---------------------------------------------------------------- restore

// Restore brings a deleted object back, with what LibreDS kept of it.
func (s *Service) Restore(ctx context.Context, id string, in RestoreInput) (RestoreResult, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return RestoreResult{}, err
	}
	e, snap, err := s.deleted(ctx, d, id)
	if err != nil {
		return RestoreResult{}, err
	}
	if snap == nil {
		snap = &binSnapshot{}
	}
	parent := strings.TrimSpace(in.OU)
	if parent == "" {
		if e.ParentGUID != "" {
			return RestoreResult{}, s.parentMissing(ctx, d, e.ParentGUID)
		}
		parent = e.LastKnownParent
	}
	if e.Kind == directory.KindUser && (snap.User == nil || !snap.User.SharedMailbox) {
		if err := s.guardSharedOU(ctx, d, parent); err != nil {
			return RestoreResult{}, err
		}
	}
	dn, err := d.RestoreObject(ctx, e.GUID, parent)
	if errors.Is(err, directory.ErrParentMissing) {
		return RestoreResult{}, &ParentMissingError{}
	}
	if err != nil {
		return RestoreResult{}, fmt.Errorf("restore %s: %w", e.Name, err)
	}
	res := RestoreResult{Kind: e.Kind, Kept: e.Kept, Warnings: []RestoreWarning{}}
	switch e.Kind {
	case directory.KindUser:
		err = s.restoreUser(ctx, d, e, snap, dn, &res)
	case directory.KindGroup:
		err = s.restoreGroup(ctx, d, e, snap, dn, &res)
	default:
		err = s.restoreOU(ctx, d, e, snap, &res)
	}
	if err != nil {
		return RestoreResult{}, err
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM recycle_bin WHERE object_guid = lower($1)`, e.GUID); err != nil {
		return RestoreResult{}, fmt.Errorf("drop recycle bin copy: %w", err)
	}
	s.changed()
	var (
		target, name, action string
		after                any
	)
	switch e.Kind {
	case directory.KindUser:
		target, name, action, after = targetUser, res.User.Login, "users.restore", res.User
	case directory.KindGroup:
		target, name, action, after = targetGroup, res.Group.Name, "groups.restore", res.Group
	default:
		target, name, action, after = targetOU, res.OU.DN, "ous.restore", res.OU
	}
	return res, s.record(ctx, audit.Entry{
		Action: action, TargetType: target, TargetID: e.GUID, TargetName: name, After: after,
		Details: map[string]any{"kept": e.Kept, "warnings": res.Warnings, "deleted_at": e.DeletedAt},
	})
}

// parentMissing names the deleted parent of an object.
func (s *Service) parentMissing(ctx context.Context, d Connector, parentID string) error {
	p, _, err := s.deleted(ctx, d, parentID)
	if err != nil {
		return &ParentMissingError{}
	}
	return &ParentMissingError{Parent: &p}
}

// addressFree tells whether an address is unused; a warning otherwise.
func addressFree(ctx context.Context, d Connector, addr, code string, res *RestoreResult) (bool, error) {
	if addr == "" {
		return false, nil
	}
	taken, err := d.AddressTaken(ctx, addr)
	if err != nil {
		return false, fmt.Errorf("check address: %w", err)
	}
	if taken {
		res.Warnings = append(res.Warnings, RestoreWarning{Code: code, Value: addr})
	}
	return !taken, nil
}

// freeAliases keeps the aliases nobody else uses.
func freeAliases(ctx context.Context, d Connector, aliases []string, res *RestoreResult) ([]string, error) {
	out := []string{}
	for _, a := range aliases {
		ok, err := addressFree(ctx, d, a, "address_taken", res)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, a)
		}
	}
	return out, nil
}

// setIf sets *p to v when v is not empty.
func setIf(p **string, v string) {
	if v != "" {
		*p = ptr(v)
	}
}

func (s *Service) restoreUser(ctx context.Context, d Connector, e DeletedObject, snap *binSnapshot, dn string, res *RestoreResult) error {
	in := directory.UserInput{}
	shared, enabled := false, e.Enabled
	if u := snap.User; u != nil {
		shared, enabled = u.SharedMailbox, u.Enabled
		setIf(&in.GivenName, u.GivenName)
		setIf(&in.FamilyName, u.FamilyName)
		setIf(&in.DisplayName, u.DisplayName)
		for _, f := range []struct {
			p *(*string)
			v string
		}{
			{&in.Title, u.Title}, {&in.Department, u.Department}, {&in.Company, u.Company}, {&in.Office, u.Office},
			{&in.City, u.City}, {&in.Country, u.Country}, {&in.EmployeeType, u.EmployeeType}, {&in.Phone, u.Phone},
			{&in.Mobile, u.Mobile}, {&in.Description, u.Description},
		} {
			setIf(f.p, f.v)
		}
		ok, err := addressFree(ctx, d, u.Mail, "address_taken", res)
		if err != nil {
			return err
		}
		if ok {
			in.Mail = ptr(u.Mail)
			aliases, err := freeAliases(ctx, d, u.Aliases, res)
			if err != nil {
				return err
			}
			if len(aliases) > 0 {
				in.Aliases = &aliases
			}
		}
		if ok, err = addressFree(ctx, d, u.UPN, "upn_taken", res); err != nil {
			return err
		} else if ok {
			in.UPN = ptr(u.UPN)
		}
		if m := snap.Manager; m != nil {
			if mu, err := d.User(ctx, m.GUID); err == nil {
				in.Manager = &mu.DN
			} else {
				res.Warnings = append(res.Warnings, RestoreWarning{Code: "manager_missing", Value: m.Name})
			}
		}
		if u.Expires != nil {
			in.Expires = u.Expires
		}
		in.PasswordNeverExpires = ptr(u.PasswordNeverExpires)
		if _, err := d.UpdateUser(ctx, e.GUID, in); err != nil {
			return fmt.Errorf("restore attributes of %s: %w", e.Login, err)
		}
	}
	u, err := s.user(ctx, d, e.GUID)
	if err != nil {
		return err
	}
	// A password nobody knows any more: a new temporary one, to change at
	// the next logon (a service account keeps it; a shared mailbox has
	// one nobody sees).
	res.MustChangePassword = !shared && !u.ServiceAccount
	pw, err := s.generatedPassword(ctx, d, e.GUID, res.MustChangePassword)
	if err != nil {
		return err
	}
	if !shared {
		res.Password = pw
	}
	if err := s.restoreMemberOf(ctx, d, snap.MemberOf, dn, res); err != nil {
		return err
	}
	if err := s.restoreGrants(ctx, d, e.GUID, snap.MailboxAccess); err != nil {
		return err
	}
	if enabled && !shared {
		if _, err := d.UpdateUser(ctx, e.GUID, directory.UserInput{Enabled: ptr(true)}); err != nil {
			return fmt.Errorf("enable %s: %w", e.Login, err)
		}
	}
	if u, err = s.user(ctx, d, e.GUID); err != nil {
		return err
	}
	res.User = &u
	return nil
}

// generatedPassword sets a generated password, longer when the domain
// policy asks for it.
func (s *Service) generatedPassword(ctx context.Context, d Connector, id string, mustChange bool) (string, error) {
	minLength := 0
	for attempt := 0; ; attempt++ {
		pw := temporaryPassword(minLength)
		err := d.SetPassword(ctx, id, pw, mustChange)
		if attempt < 3 && errors.Is(err, directory.ErrPasswordPolicy) {
			minLength = requiredLength(ctx, d)
			continue
		}
		if err != nil {
			return "", fmt.Errorf("set password: %w", err)
		}
		return pw, nil
	}
}

// restoreMemberOf puts a restored object back in its groups; the groups
// an automatic membership rule manages are left to the rule.
func (s *Service) restoreMemberOf(ctx context.Context, d Connector, refs []binRef, dn string, res *RestoreResult) error {
	managed, err := s.managedSet(ctx)
	if err != nil {
		return err
	}
	for _, g := range refs {
		if managed[strings.ToLower(g.GUID)] {
			res.Warnings = append(res.Warnings, RestoreWarning{Code: "group_managed", Value: g.Name})
			continue
		}
		err := d.AddMembers(ctx, g.GUID, []string{dn})
		if errors.Is(err, directory.ErrNotFound) {
			res.Warnings = append(res.Warnings, RestoreWarning{Code: "group_missing", Value: g.Name})
			continue
		}
		if err != nil {
			return fmt.Errorf("add to %s: %w", g.Name, err)
		}
	}
	return nil
}

// restoreGrants gives back the shared mailbox access rows whose other
// side still exists.
func (s *Service) restoreGrants(ctx context.Context, d Connector, id string, grants []binGrant) error {
	for _, g := range grants {
		other, kind := g.PrincipalGUID, g.PrincipalKind
		if strings.EqualFold(g.PrincipalGUID, id) {
			other, kind = g.MailboxGUID, directory.KindUser
		}
		var err error
		if kind == directory.KindGroup {
			_, err = d.Group(ctx, other)
		} else {
			_, err = d.User(ctx, other)
		}
		if errors.Is(err, directory.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("check shared mailbox access: %w", err)
		}
		if _, err := s.pool.Exec(ctx, `
INSERT INTO shared_mailbox_access (mailbox_guid, principal_guid, principal_kind, access, send_as, created_by)
VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
			g.MailboxGUID, g.PrincipalGUID, g.PrincipalKind, g.Access, g.SendAs, audit.ActorFrom(ctx).Name); err != nil {
			return fmt.Errorf("restore shared mailbox access: %w", err)
		}
	}
	return nil
}

func (s *Service) restoreGroup(ctx context.Context, d Connector, e DeletedObject, snap *binSnapshot, dn string, res *RestoreResult) error {
	if g := snap.Group; g != nil {
		in := directory.GroupInput{}
		setIf(&in.Description, g.Description)
		ok, err := addressFree(ctx, d, g.Mail, "address_taken", res)
		if err != nil {
			return err
		}
		if ok {
			in.Mail = ptr(g.Mail)
			aliases, err := freeAliases(ctx, d, g.Aliases, res)
			if err != nil {
				return err
			}
			if len(aliases) > 0 {
				in.Aliases = &aliases
			}
		}
		users, err := d.Users(ctx)
		if err != nil {
			return fmt.Errorf("list users: %w", err)
		}
		groups, err := d.Groups(ctx)
		if err != nil {
			return fmt.Errorf("list groups: %w", err)
		}
		current := func(r binRef) string {
			if r.GUID == "" {
				return r.DN // not a user or group (a computer): tried as it was
			}
			if i := slices.IndexFunc(users, func(u directory.User) bool { return strings.EqualFold(u.GUID, r.GUID) }); i >= 0 {
				return users[i].DN
			}
			if i := slices.IndexFunc(groups, func(g directory.Group) bool { return strings.EqualFold(g.GUID, r.GUID) }); i >= 0 {
				return groups[i].DN
			}
			return ""
		}
		if r := snap.ManagedBy; r != nil {
			if m := current(*r); m != "" && r.GUID != "" {
				in.ManagedBy = &m
			} else {
				res.Warnings = append(res.Warnings, RestoreWarning{Code: "manager_missing", Value: r.Name})
			}
		}
		if in != (directory.GroupInput{}) {
			if _, err := d.UpdateGroup(ctx, e.GUID, in); err != nil {
				return fmt.Errorf("restore attributes of %s: %w", e.Name, err)
			}
		}
		var known []string
		for _, r := range snap.Members {
			m := current(r)
			switch {
			case m == "":
				res.Warnings = append(res.Warnings, RestoreWarning{Code: "member_missing", Value: r.Name})
			case r.GUID == "":
				if err := d.AddMembers(ctx, e.GUID, []string{m}); err != nil {
					res.Warnings = append(res.Warnings, RestoreWarning{Code: "member_missing", Value: r.Name})
				}
			default:
				known = append(known, m)
			}
		}
		if len(known) > 0 {
			if err := d.AddMembers(ctx, e.GUID, known); err != nil {
				return fmt.Errorf("restore members of %s: %w", e.Name, err)
			}
		}
	}
	if err := s.restoreMemberOf(ctx, d, snap.MemberOf, dn, res); err != nil {
		return err
	}
	if err := s.restoreGrants(ctx, d, e.GUID, snap.MailboxAccess); err != nil {
		return err
	}
	g, err := d.Group(ctx, e.GUID)
	if err != nil {
		return fmt.Errorf("read back group: %w", err)
	}
	gs, err := s.markManaged(ctx, []directory.Group{g})
	if err != nil {
		return err
	}
	res.Group = &gs[0]
	return nil
}

func (s *Service) restoreOU(ctx context.Context, d Connector, e DeletedObject, snap *binSnapshot, res *RestoreResult) error {
	if o := snap.OU; o != nil && o.Description != "" {
		if _, err := d.UpdateOU(ctx, e.GUID, nil, &o.Description); err != nil {
			return fmt.Errorf("restore description of %s: %w", e.Name, err)
		}
	}
	o, err := s.findOU(ctx, d, e.GUID)
	if err != nil {
		return err
	}
	res.OU = &o
	return nil
}

// ------------------------------------------------------------------ forget

// Forget removes an object from the recycle bin: the copy LibreDS kept is
// erased and the object is no longer listed. The directory cannot erase a
// tombstone: it purges it at the end of the tombstone lifetime.
func (s *Service) Forget(ctx context.Context, id string) error {
	d, err := s.connect(ctx)
	if err != nil {
		return err
	}
	e, _, err := s.deleted(ctx, d, id)
	if err != nil {
		return err
	}
	if _, err := s.pool.Exec(ctx, `
INSERT INTO recycle_bin (object_guid, kind, name, dn, snapshot, deleted_at, forgotten_at, forgotten_by)
VALUES (lower($1), $2, $3, $4, NULL, $5, now(), $6)
ON CONFLICT (object_guid) DO UPDATE SET snapshot = NULL, forgotten_at = now(), forgotten_by = EXCLUDED.forgotten_by`,
		e.GUID, e.Kind, e.Name, e.DN, e.DeletedAt, audit.ActorFrom(ctx).Name); err != nil {
		return fmt.Errorf("forget deleted object: %w", err)
	}
	return s.record(ctx, audit.Entry{
		Action: "recycle_bin.forget", TargetType: e.Kind, TargetID: e.GUID, TargetName: e.Name,
		Details: map[string]any{"kept": e.Kept, "deleted_at": e.DeletedAt},
	})
}
