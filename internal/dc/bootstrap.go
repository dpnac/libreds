package dc

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/samba"
)

// Bootstrap lays out a freshly provisioned directory, binding as the
// Administrator: OU=Utilisateurs and OU=Groupes, and the libreds-svc
// service account (Domain Admins) whose credentials the connector then
// uses. It is idempotent: a rerun resets the service account password.
func (s *Service) Bootstrap(ctx context.Context) error {
	creds, err := s.credentials(ctx, s.pool)
	if err != nil {
		return err
	}
	if creds.AdminPassword == "" {
		if creds.BindUser != "" {
			return nil // already done, and the password was shown since
		}
		return errors.New("directory bootstrap: no Administrator password stored")
	}
	d, err := s.connector(ctx, "Administrator", creds.AdminPassword)
	if err != nil {
		return err
	}
	for _, ou := range []string{d.UsersOU(), d.GroupsOU()} {
		if err := d.EnsureOU(ctx, ou); err != nil {
			return fmt.Errorf("create %s: %w", ou, err)
		}
	}
	o, err := org.Get(ctx, s.pool)
	if err != nil {
		return fmt.Errorf("load organization: %w", err)
	}
	// Accounts sign in as login@mail-domain: declare it as a UPN suffix.
	if err := d.EnsureUPNSuffix(ctx, o.MailDomain); err != nil {
		return fmt.Errorf("UPN suffix %s: %w", o.MailDomain, err)
	}
	password := auth.RandomPassword()
	svc, err := ensureServiceAccount(ctx, d, password)
	if err != nil {
		return err
	}
	groups, err := d.Groups(ctx)
	if err != nil {
		return fmt.Errorf("list groups: %w", err)
	}
	added := false
	for _, g := range groups {
		if g.Name == "Domain Admins" {
			if err := d.AddMembers(ctx, g.GUID, []string{svc.DN}); err != nil {
				return fmt.Errorf("add %s to Domain Admins: %w", ServiceAccount, err)
			}
			added = true
		}
	}
	if !added {
		return errors.New("directory bootstrap: Domain Admins not found")
	}
	// The new credentials must work before they replace anything.
	check, err := s.connector(ctx, ServiceAccount, password)
	if err != nil {
		return err
	}
	if err := check.Ping(ctx); err != nil {
		return fmt.Errorf("bind as %s: %w", ServiceAccount, err)
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped in the callback.
		if err := s.storeSecret(ctx, tx, "bind_password", password); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE directory_credentials SET bind_user = $1`, ServiceAccount); err != nil {
			return fmt.Errorf("store bind user: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{
			Action: "directory.bootstrap", TargetType: "directory", TargetName: d.BaseDN(),
			Details: map[string]any{"service_account": ServiceAccount, "ous": []string{d.UsersOU(), d.GroupsOU()}},
		})
	})
}

func ensureServiceAccount(ctx context.Context, d *samba.Directory, password string) (directory.User, error) {
	users, err := d.Users(ctx)
	if err != nil {
		return directory.User{}, fmt.Errorf("list users: %w", err)
	}
	for _, u := range users {
		if u.Login == ServiceAccount {
			if err := d.SetPassword(ctx, u.GUID, password, false); err != nil {
				return directory.User{}, fmt.Errorf("reset %s password: %w", ServiceAccount, err)
			}
			return u, nil
		}
	}
	never, no := true, false
	login, display, desc := ServiceAccount, "LibreDS", "Compte de service LibreDS (ne pas modifier)"
	users2 := "CN=Users," + d.BaseDN()
	u, err := d.CreateUser(ctx, directory.UserInput{
		Login: &login, GivenName: &display, DisplayName: &display, Description: &desc, OU: &users2,
		Password: password, PasswordNeverExpires: &never, MustChangePassword: &no,
	})
	if err != nil {
		return directory.User{}, fmt.Errorf("create %s: %w", ServiceAccount, err)
	}
	return u, nil
}
