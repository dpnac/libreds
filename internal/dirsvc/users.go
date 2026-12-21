package dirsvc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// Users lists the accounts, built-in ones included (flagged), except the
// accounts LibreDS uses itself.
func (s *Service) Users(ctx context.Context) ([]directory.User, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	us, err := d.Users(ctx)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	us = slices.DeleteFunc(us, func(u directory.User) bool { return s.isHidden(u.Login) })
	return s.markShared(ctx, d, s.markService(ctx, us)), nil
}

// User returns one account.
func (s *Service) User(ctx context.Context, id string) (directory.User, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return directory.User{}, err
	}
	return s.user(ctx, d, id)
}

func (s *Service) user(ctx context.Context, d Connector, id string) (directory.User, error) {
	u, err := d.User(ctx, id)
	if err != nil {
		return directory.User{}, fmt.Errorf("get user: %w", err)
	}
	if s.isHidden(u.Login) {
		return directory.User{}, fmt.Errorf("get user: %w", directory.ErrNotFound)
	}
	return s.markShared(ctx, d, s.markService(ctx, []directory.User{u}))[0], nil
}

// UserAttributes returns every attribute of a visible user, as stored in
// the directory (secrets left out).
func (s *Service) UserAttributes(ctx context.Context, id string) ([]directory.Attribute, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := s.user(ctx, d, id); err != nil {
		return nil, err
	}
	attrs, err := d.UserAttributes(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("user attributes: %w", err)
	}
	return attrs, nil
}

// NewUser creates an account. Only the names are required: the login, the
// addresses, the OU and the password follow the organisation's
// conventions and the template, if any.
type NewUser struct {
	GivenName  string   `json:"given_name"`
	FamilyName string   `json:"family_name"`
	Login      string   `json:"login"`
	OU         string   `json:"ou"`
	Groups     []string `json:"groups"` // group DNs
	Template   *int64   `json:"template"`
	Title      string   `json:"title"`
	Department string   `json:"department"`
	Company    string   `json:"company"`
	Office     string   `json:"office"`
	City       string   `json:"city"`
	Country    string   `json:"country"`
	// EmployeeType: employee, contractor, intern… (free text).
	EmployeeType string `json:"employee_type"`
	Phone        string `json:"phone"`
	Mobile       string `json:"mobile"`
	Description  string `json:"description"`
	// Password is generated (temporary) when empty.
	Password string `json:"password"`
	// MustChangePassword defaults to true, false for a service account.
	MustChangePassword *bool `json:"must_change_password"`
}

// CreateUser creates an account and returns it with its initial password,
// to be shown once.
func (s *Service) CreateUser(ctx context.Context, in NewUser) (directory.User, string, error) {
	fe := FieldErrors{}
	var ok bool
	if in.GivenName, ok = cleanName(in.GivenName); !ok || in.GivenName == "" {
		fe["given_name"] = "required"
	}
	if in.FamilyName, ok = cleanName(in.FamilyName); !ok || in.FamilyName == "" {
		fe["family_name"] = "required"
	}
	cleanOrgFields(fe, map[string]*string{"company": &in.Company, "office": &in.Office, "city": &in.City, "country": &in.Country, "employee_type": &in.EmployeeType})
	in.Login = strings.ToLower(strings.TrimSpace(in.Login))
	if in.Login != "" && !loginRe.MatchString(in.Login) {
		fe["login"] = "invalid"
	}
	if err := fe.err(); err != nil {
		return directory.User{}, "", err
	}
	if in.Template != nil {
		t, err := s.Template(ctx, *in.Template)
		if err != nil {
			return directory.User{}, "", err
		}
		in = t.apply(in)
	}
	d, o, err := s.open(ctx)
	if err != nil {
		return directory.User{}, "", err
	}
	id, err := propose(ctx, d, o, in.GivenName, in.FamilyName, in.Login)
	if err != nil {
		return directory.User{}, "", err
	}
	groups, err := s.resolveGroups(ctx, d, in.Groups)
	if err != nil {
		return directory.User{}, "", err
	}
	if groups, err = s.withoutManaged(ctx, groups); err != nil {
		return directory.User{}, "", err
	}
	if in.OU == "" {
		in.OU = d.UsersOU()
	}
	if err := s.guardSharedOU(ctx, d, in.OU); err != nil {
		return directory.User{}, "", err
	}
	// A service account (created in a service OU) gets a password that
	// works at once and never expires: nobody signs in to change it.
	service := s.serviceAccounts(ctx)(directory.User{DN: "CN=x," + in.OU})
	mustChange := !service
	if in.MustChangePassword != nil {
		mustChange = *in.MustChangePassword
	}
	generated := in.Password == ""
	input := directory.UserInput{
		Login: &id.Login, UPN: &id.UPN, Mail: &id.Mail,
		GivenName: &in.GivenName, FamilyName: &in.FamilyName,
		Title: &in.Title, Department: &in.Department, Phone: &in.Phone, Mobile: &in.Mobile,
		Company: &in.Company, Office: &in.Office, City: &in.City, Country: &in.Country, EmployeeType: &in.EmployeeType,
		Description: &in.Description, OU: &in.OU, MustChangePassword: &mustChange,
	}
	if service {
		input.PasswordNeverExpires = &service
	}
	var u directory.User
	minLength := 0
	for attempt := 0; ; attempt++ {
		input.Password = in.Password
		if generated {
			input.Password = temporaryPassword(minLength)
		}
		u, err = d.CreateUser(ctx, input)
		// A generated password can, rarely, contain part of the name, or
		// be shorter than a policy asks.
		if generated && attempt < 3 && errors.Is(err, directory.ErrPasswordPolicy) {
			minLength = requiredLength(ctx, d)
			continue
		}
		break
	}
	if err != nil {
		return directory.User{}, "", fmt.Errorf("create user: %w", err)
	}
	var failed error
	for _, g := range groups {
		if err := d.AddMembers(ctx, g.GUID, []string{u.DN}); err != nil {
			failed = errors.Join(failed, fmt.Errorf("add to %s: %w", g.Name, err))
		}
	}
	if u, err = d.User(ctx, u.GUID); err != nil {
		return directory.User{}, "", fmt.Errorf("read back user: %w", err)
	}
	u.ServiceAccount = service
	s.changed()
	if err := s.record(ctx, audit.Entry{
		Action: "users.create", TargetType: targetUser, TargetID: u.GUID, TargetName: u.Login, After: u,
		Details: map[string]any{"generated_password": generated, "must_change_password": mustChange, "template": in.Template},
	}); err != nil {
		return directory.User{}, "", err
	}
	if failed != nil {
		return u, input.Password, fmt.Errorf("user created, but: %w", failed)
	}
	return u, input.Password, nil
}

// resolveGroups checks that every DN names a group.
func (s *Service) resolveGroups(ctx context.Context, d Connector, dns []string) ([]directory.Group, error) {
	if len(dns) == 0 {
		return nil, nil
	}
	all, err := d.Groups(ctx)
	if err != nil {
		return nil, fmt.Errorf("list groups: %w", err)
	}
	out := make([]directory.Group, 0, len(dns))
	for _, dn := range dns {
		i := slices.IndexFunc(all, func(g directory.Group) bool { return strings.EqualFold(g.DN, dn) })
		if i < 0 {
			return nil, FieldErrors{"groups": "not_found"}
		}
		out = append(out, all[i])
	}
	return out, nil
}

// UserUpdate changes an account; nil fields are left unchanged.
type UserUpdate struct {
	GivenName   *string `json:"given_name"`
	FamilyName  *string `json:"family_name"`
	DisplayName *string `json:"display_name"`
	Mail        *string `json:"mail"`
	// Aliases replace the secondary addresses (proxyAddresses smtp:).
	Aliases      *[]string `json:"aliases"`
	Title        *string   `json:"title"`
	Department   *string   `json:"department"`
	Company      *string   `json:"company"`
	Office       *string   `json:"office"`
	City         *string   `json:"city"`
	Country      *string   `json:"country"`
	EmployeeType *string   `json:"employee_type"`
	Phone        *string   `json:"phone"`
	Mobile       *string   `json:"mobile"`
	Description  *string   `json:"description"`
	Manager      *string   `json:"manager"`
	Enabled      *bool     `json:"enabled"`
	// PasswordNeverExpires exempts the account from the maximum password
	// age (service accounts).
	PasswordNeverExpires *bool `json:"password_never_expires"`
	// AccountExpires is the last day the account works (YYYY-MM-DD, in the
	// server's time zone); empty: never expires.
	AccountExpires *string `json:"account_expires"`
}

// orgFieldMax bounds the organisation attributes (company: 64 in the AD
// schema; the others allow more, 64 keeps them readable).
const orgFieldMax = 64

// cleanOrgFields trims the organisation attributes (company, office,
// city, country, employee type) and checks their length.
func cleanOrgFields(fe FieldErrors, fields map[string]*string) {
	for name, p := range fields {
		if p == nil {
			continue
		}
		*p = strings.TrimSpace(*p)
		if utf8.RuneCountInString(*p) > orgFieldMax || strings.ContainsFunc(*p, unicode.IsControl) {
			fe[name] = "invalid"
		}
	}
}

// accountExpiry turns the last working day into the time the account
// expires: the start of the next day. The zero time means never.
func accountExpiry(day string) (time.Time, bool) {
	day = strings.TrimSpace(day)
	if day == "" {
		return time.Time{}, true
	}
	d, err := time.ParseInLocation(time.DateOnly, day, time.Local)
	if err != nil || d.Year() < 2000 || d.Year() > 9999 {
		return time.Time{}, false
	}
	return d.AddDate(0, 0, 1), true
}

// UpdateUser changes an account.
func (s *Service) UpdateUser(ctx context.Context, id string, in UserUpdate) (directory.User, error) {
	fe := FieldErrors{}
	for name, p := range map[string]*string{"given_name": in.GivenName, "family_name": in.FamilyName, "display_name": in.DisplayName} {
		if p == nil {
			continue
		}
		v, ok := cleanName(*p)
		if !ok || (v == "" && name != "given_name") {
			fe[name] = "invalid"
		}
		*p = v
	}
	cleanOrgFields(fe, map[string]*string{"company": in.Company, "office": in.Office, "city": in.City, "country": in.Country, "employee_type": in.EmployeeType})
	if in.Mail != nil {
		*in.Mail = strings.ToLower(strings.TrimSpace(*in.Mail))
		if *in.Mail != "" && !strings.Contains(*in.Mail, "@") {
			fe["mail"] = "invalid"
		}
	}
	var expires *time.Time
	if in.AccountExpires != nil {
		t, ok := accountExpiry(*in.AccountExpires)
		if !ok {
			fe["account_expires"] = "invalid"
		}
		expires = &t
	}
	if err := fe.err(); err != nil {
		return directory.User{}, err
	}
	d, err := s.connect(ctx)
	if err != nil {
		return directory.User{}, err
	}
	before, err := s.user(ctx, d, id)
	if err != nil {
		return directory.User{}, err
	}
	if before.Builtin && in.Enabled != nil && !*in.Enabled {
		return directory.User{}, fmt.Errorf("disable %s: %w", before.Login, directory.ErrProtected)
	}
	if before.SharedMailbox && in.Enabled != nil && *in.Enabled {
		return directory.User{}, fmt.Errorf("enable %s: %w", before.Login, ErrSharedMailbox)
	}
	if err := (addressChange{self: before.GUID, oldMail: before.Mail, oldAlias: before.Aliases, mail: in.Mail, aliases: in.Aliases}).check(ctx, d, fe); err != nil {
		return directory.User{}, err
	}
	if err := fe.err(); err != nil {
		return directory.User{}, err
	}
	after, err := d.UpdateUser(ctx, id, directory.UserInput{
		GivenName: in.GivenName, FamilyName: in.FamilyName, DisplayName: in.DisplayName, Mail: in.Mail, Aliases: in.Aliases,
		Title: in.Title, Department: in.Department, Phone: in.Phone, Mobile: in.Mobile,
		Company: in.Company, Office: in.Office, City: in.City, Country: in.Country, EmployeeType: in.EmployeeType,
		Description: in.Description, Manager: in.Manager, Enabled: in.Enabled,
		PasswordNeverExpires: in.PasswordNeverExpires, Expires: expires,
	})
	if err != nil {
		return directory.User{}, fmt.Errorf("update user: %w", err)
	}
	s.changed()
	action := "users.update"
	if in.Enabled != nil && before.Enabled != after.Enabled {
		action = map[bool]string{true: "users.enable", false: "users.disable"}[after.Enabled]
	}
	if before.Enabled && !after.Enabled {
		if err := s.revokeSessions(ctx, after, "disabled"); err != nil {
			return directory.User{}, err
		}
	}
	if !before.Enabled && after.Enabled {
		for _, r := range s.certs {
			if rr, ok := r.(CredentialRestorer); ok {
				if _, err := rr.RestoreCredentials(ctx, after); err != nil {
					return directory.User{}, fmt.Errorf("restore credentials: %w", err)
				}
			}
		}
	}
	return after, s.record(ctx, audit.Entry{
		Action: action, TargetType: targetUser, TargetID: after.GUID, TargetName: after.Login, Before: before, After: after,
	})
}

// ResetPassword sets a new password (generated when empty) and returns it.
func (s *Service) ResetPassword(ctx context.Context, id, password string, mustChange bool) (string, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return "", err
	}
	u, err := s.user(ctx, d, id)
	if err != nil {
		return "", err
	}
	if u.SharedMailbox {
		return "", fmt.Errorf("reset %s: %w", u.Login, ErrSharedMailbox)
	}
	generated := password == ""
	minLength := 0
	for attempt := 0; ; attempt++ {
		pw := password
		if generated {
			pw = temporaryPassword(minLength)
		}
		err = d.SetPassword(ctx, id, pw, mustChange)
		if generated && attempt < 3 && errors.Is(err, directory.ErrPasswordPolicy) {
			minLength = requiredLength(ctx, d)
			continue
		}
		if err != nil {
			return "", fmt.Errorf("set password: %w", err)
		}
		password = pw
		break
	}
	// Whoever had the old password must not keep a session opened with it.
	if err := s.revokeSessions(ctx, u, "password_reset"); err != nil {
		return "", err
	}
	return password, s.record(ctx, audit.Entry{
		Action: "users.password", TargetType: targetUser, TargetID: u.GUID, TargetName: u.Login,
		Details: map[string]any{"generated": generated, "must_change_password": mustChange},
	})
}

// revokeSessions ends the single sign-on sessions and application tokens,
// and revokes the SSH certificates and smart cards, of an account disabled, deleted or
// whose password an administrator reset.
func (s *Service) revokeSessions(ctx context.Context, u directory.User, reason string) error {
	if s.sessions != nil {
		if _, err := s.sessions.RevokeUser(ctx, u); err != nil {
			return fmt.Errorf("revoke sessions: %w", err)
		}
	}
	for _, r := range s.certs {
		if _, err := r.RevokeCertificates(ctx, u, reason); err != nil {
			return fmt.Errorf("revoke certificates: %w", err)
		}
	}
	return nil
}

// Unlock clears a lockout.
func (s *Service) Unlock(ctx context.Context, id string) (directory.User, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return directory.User{}, err
	}
	if _, err := s.user(ctx, d, id); err != nil {
		return directory.User{}, err
	}
	if err := d.Unlock(ctx, id); err != nil {
		return directory.User{}, fmt.Errorf("unlock: %w", err)
	}
	u, err := d.User(ctx, id)
	if err != nil {
		return directory.User{}, fmt.Errorf("read back user: %w", err)
	}
	return u, s.record(ctx, audit.Entry{Action: "users.unlock", TargetType: targetUser, TargetID: u.GUID, TargetName: u.Login})
}

// MoveUser moves an account to another OU.
func (s *Service) MoveUser(ctx context.Context, id, ou string) (directory.User, error) {
	if strings.TrimSpace(ou) == "" {
		return directory.User{}, FieldErrors{"ou": "required"}
	}
	d, err := s.connect(ctx)
	if err != nil {
		return directory.User{}, err
	}
	before, err := s.user(ctx, d, id)
	if err != nil {
		return directory.User{}, err
	}
	if err := s.guardSharedOU(ctx, d, ou); err != nil {
		return directory.User{}, err
	}
	after, err := d.MoveUser(ctx, id, ou)
	if err != nil {
		return directory.User{}, fmt.Errorf("move user: %w", err)
	}
	s.changed()
	// A shared mailbox moved out is an ordinary disabled account: nobody
	// keeps access to its mail.
	if before.SharedMailbox {
		if err := s.forgetAccess(ctx, before.GUID); err != nil {
			return directory.User{}, err
		}
	}
	// Moved into an OU of service accounts: signed out of the single
	// sign-on, which it may no longer use.
	if r, ok := s.sessions.(ServiceAccountRevoker); ok {
		if err := r.RevokeIfService(ctx, after); err != nil {
			return directory.User{}, fmt.Errorf("revoke sessions: %w", err)
		}
	}
	return after, s.record(ctx, audit.Entry{
		Action: "users.move", TargetType: targetUser, TargetID: after.GUID, TargetName: after.Login,
		Before: map[string]string{"dn": before.DN}, After: map[string]string{"dn": after.DN},
	})
}

// DeleteUser deletes an account.
func (s *Service) DeleteUser(ctx context.Context, id string) error {
	d, err := s.connect(ctx)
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
	// Revoke first: a deleted account restored later (recycle bin, same
	// objectGUID) must not get its application passwords back.
	if s.revoker != nil {
		if _, err := s.revoker.RevokeUser(ctx, u); err != nil {
			return fmt.Errorf("revoke application passwords: %w", err)
		}
	}
	if err := s.revokeSessions(ctx, u, "deleted"); err != nil {
		return err
	}
	if err := d.DeleteUser(ctx, id); err != nil {
		s.unkeep(ctx, u.GUID)
		return fmt.Errorf("delete user: %w", err)
	}
	if err := s.forgetAccess(ctx, u.GUID); err != nil {
		return err
	}
	return s.record(ctx, audit.Entry{Action: "users.delete", TargetType: targetUser, TargetID: u.GUID, TargetName: u.Login, Before: u})
}

// FindUser returns the account a person signs in with (login, UPN or
// e-mail address) for a credential check. Built-in accounts and the
// accounts LibreDS uses itself are never found.
func (s *Service) FindUser(ctx context.Context, name string) (directory.User, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return directory.User{}, err
	}
	u, err := d.FindUser(ctx, name)
	if err != nil {
		return directory.User{}, fmt.Errorf("find user: %w", err)
	}
	if u.Builtin || s.isHidden(u.Login) {
		return directory.User{}, directory.ErrNotFound
	}
	return u, nil
}

// CheckPassword checks a user's directory password.
func (s *Service) CheckPassword(ctx context.Context, u directory.User, password string) (bool, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return false, err
	}
	ok, err := d.CheckPassword(ctx, u, password)
	if err != nil {
		return false, fmt.Errorf("check password: %w", err)
	}
	return ok, nil
}

// CheckTemporaryPassword checks a password the user must change at the
// next logon (a bind refuses it).
func (s *Service) CheckTemporaryPassword(ctx context.Context, u directory.User, password string) (bool, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return false, err
	}
	ok, err := d.CheckTemporaryPassword(ctx, u, password)
	if err != nil {
		return false, fmt.Errorf("check password: %w", err)
	}
	return ok, nil
}

// ChangeOwnPassword changes a user's password, knowing the current one
// (self-service). directory.ErrInvalidCredentials: the current password
// is wrong; directory.ErrPasswordPolicy: the domain refuses the new one.
func (s *Service) ChangeOwnPassword(ctx context.Context, u directory.User, current, next string) error {
	d, err := s.connect(ctx)
	if err != nil {
		return err
	}
	if u.Builtin || s.isHidden(u.Login) {
		return directory.ErrProtected
	}
	err = d.ChangePassword(ctx, u, current, next)
	e := audit.Entry{Action: "users.password.change", TargetType: targetUser, TargetID: u.GUID, TargetName: u.Login}
	switch {
	case errors.Is(err, directory.ErrInvalidCredentials):
		e.Outcome, e.Details = audit.Failure, map[string]string{"reason": "invalid_credentials"}
	case errors.Is(err, directory.ErrPasswordPolicy):
		e.Outcome, e.Details = audit.Failure, map[string]string{"reason": "password_policy"}
	case err != nil:
		return fmt.Errorf("change password: %w", err)
	}
	if rerr := s.record(ctx, e); rerr != nil {
		return rerr
	}
	return err //nolint:wrapcheck // directory errors, matched by callers.
}

// UserGroups returns the groups of a user, nested ones included.
func (s *Service) UserGroups(ctx context.Context, u directory.User) ([]directory.Group, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	gs, err := d.GroupsOf(ctx, u.DN)
	if err != nil {
		return nil, fmt.Errorf("user groups: %w", err)
	}
	return gs, nil
}

// Offboarding lists what to do when someone leaves.
type Offboarding struct {
	Disable            bool `json:"disable"`
	RemoveGroups       bool `json:"remove_groups"`
	RevokeAppPasswords bool `json:"revoke_app_passwords"`
	// RevokeSessions ends the single sign-on sessions and the tokens of
	// the applications.
	RevokeSessions bool `json:"revoke_sessions"`
}

// Offboard applies the departure actions and returns how many were done.
func (s *Service) Offboard(ctx context.Context, id string, in Offboarding) (directory.User, int, error) {
	if !in.Disable && !in.RemoveGroups && !in.RevokeAppPasswords && !in.RevokeSessions {
		return directory.User{}, 0, FieldErrors{"actions": "required"}
	}
	d, err := s.connect(ctx)
	if err != nil {
		return directory.User{}, 0, err
	}
	before, err := s.user(ctx, d, id)
	if err != nil {
		return directory.User{}, 0, err
	}
	if before.Builtin {
		return directory.User{}, 0, fmt.Errorf("offboard %s: %w", before.Login, directory.ErrProtected)
	}
	done := map[string]any{}
	n := 0
	if in.Disable && before.Enabled {
		if _, err := d.UpdateUser(ctx, id, directory.UserInput{Enabled: ptr(false)}); err != nil {
			return directory.User{}, 0, fmt.Errorf("disable: %w", err)
		}
		done["disabled"] = true
		n++
	}
	if in.RemoveGroups && len(before.MemberOf) > 0 {
		groups, err := s.resolveGroups(ctx, d, before.MemberOf)
		if err != nil {
			return directory.User{}, 0, err
		}
		var removed []string
		for _, g := range groups {
			if err := d.RemoveMembers(ctx, g.GUID, []string{before.DN}); err != nil {
				return directory.User{}, 0, fmt.Errorf("remove from %s: %w", g.Name, err)
			}
			removed = append(removed, g.Name)
		}
		done["removed_from"] = removed
		n++
	}
	if in.RevokeAppPasswords && s.revoker != nil {
		k, err := s.revoker.RevokeUser(ctx, before)
		if err != nil {
			return directory.User{}, 0, fmt.Errorf("revoke application passwords: %w", err)
		}
		if k > 0 {
			done["app_passwords_revoked"] = k
			n++
		}
	}
	if in.RevokeSessions && s.sessions != nil {
		k, err := s.sessions.RevokeUser(ctx, before)
		if err != nil {
			return directory.User{}, 0, fmt.Errorf("revoke sessions: %w", err)
		}
		done["sessions_revoked"] = k
		n++
	}
	after, err := d.User(ctx, id)
	if err != nil {
		return directory.User{}, 0, fmt.Errorf("read back user: %w", err)
	}
	s.changed()
	return after, n, s.record(ctx, audit.Entry{
		Action: "users.offboard", TargetType: targetUser, TargetID: after.GUID, TargetName: after.Login,
		Before: before, After: after, Details: done,
	})
}
