package dirsvc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// LinkedAdminDescription marks directory accounts that mirror a console
// administrator.
const LinkedAdminDescription = "Administrateur LibreDS (compte lié)"

// EnsureLinkedAdmin creates or updates the directory account mirroring a
// console global administrator: same password, member of Domain Admins.
// guid is the account linked so far (empty: none). The returned user is
// set even with an error when the account exists.
func (s *Service) EnsureLinkedAdmin(ctx context.Context, guid, login, given, family, password string) (directory.User, error) {
	d, _, err := s.open(ctx)
	if err != nil {
		return directory.User{}, err
	}
	admins := "CN=Domain Admins,CN=Users," + d.BaseDN()
	if guid != "" {
		u, err := d.User(ctx, guid)
		switch {
		case err == nil:
			if !u.Enabled {
				if _, err := d.UpdateUser(ctx, guid, directory.UserInput{Enabled: ptr(true)}); err != nil {
					return u, fmt.Errorf("enable linked account: %w", err)
				}
			}
			if err := d.SetPassword(ctx, guid, password, false); err != nil {
				return u, fmt.Errorf("synchronise password: %w", err)
			}
			if !slices.ContainsFunc(u.MemberOf, func(g string) bool { return strings.EqualFold(g, admins) }) {
				if err := s.addToGroup(ctx, d, admins, u.DN); err != nil {
					return u, err
				}
			}
			return u, s.record(ctx, audit.Entry{
				Action: "users.password", TargetType: targetUser, TargetID: u.GUID, TargetName: u.Login,
				Details: map[string]any{"linked_admin": true},
			})
		case !errors.Is(err, directory.ErrNotFound):
			return directory.User{}, fmt.Errorf("read linked account: %w", err)
		}
		// Deleted from the directory: create it again.
	}
	if given == "" || family == "" {
		given, family = login, "Administrateur"
	}
	in := NewUser{
		GivenName: given, FamilyName: family, Groups: []string{admins},
		Description: LinkedAdminDescription, Password: password, MustChangePassword: ptr(false),
	}
	if loginRe.MatchString(login) {
		in.Login = login
	}
	u, _, err := s.CreateUser(ctx, in)
	if fe, ok := IsValidation(err); ok && fe["login"] != "" && in.Login != "" {
		// The console user name is taken in the directory (or too long):
		// use the organisation's login format instead.
		in.Login = ""
		u, _, err = s.CreateUser(ctx, in)
	}
	return u, err
}

func (s *Service) addToGroup(ctx context.Context, d Connector, groupDN, memberDN string) error {
	gs, err := s.resolveGroups(ctx, d, []string{groupDN})
	if err != nil {
		return fmt.Errorf("find %s: %w", groupDN, err)
	}
	if err := d.AddMembers(ctx, gs[0].GUID, []string{memberDN}); err != nil {
		return fmt.Errorf("add to %s: %w", gs[0].Name, err)
	}
	return nil
}

// RevokeLinkedAdmin disables the directory account of a console account
// that is no longer an enabled global administrator, and removes it from
// Domain Admins.
func (s *Service) RevokeLinkedAdmin(ctx context.Context, guid string) error {
	d, _, err := s.open(ctx)
	if err != nil {
		return err
	}
	u, err := d.User(ctx, guid)
	if errors.Is(err, directory.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read linked account: %w", err)
	}
	admins := "CN=Domain Admins,CN=Users," + d.BaseDN()
	if slices.ContainsFunc(u.MemberOf, func(g string) bool { return strings.EqualFold(g, admins) }) {
		gs, err := s.resolveGroups(ctx, d, []string{admins})
		if err != nil {
			return fmt.Errorf("find Domain Admins: %w", err)
		}
		if err := d.RemoveMembers(ctx, gs[0].GUID, []string{u.DN}); err != nil {
			return fmt.Errorf("remove from Domain Admins: %w", err)
		}
	}
	if u.Enabled {
		if _, err := d.UpdateUser(ctx, guid, directory.UserInput{Enabled: ptr(false)}); err != nil {
			return fmt.Errorf("disable linked account: %w", err)
		}
	}
	return s.record(ctx, audit.Entry{
		Action: "users.disable", TargetType: targetUser, TargetID: u.GUID, TargetName: u.Login,
		Details: map[string]any{"linked_admin": true, "reason": "console account no longer a global administrator"},
	})
}
