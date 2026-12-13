package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/rbac"
)

// SetupTokenFile is the name, under the data directory, of the one-time
// token that authorises creating the first administrator.
const SetupTokenFile = "setup-token"

// Errors returned by Setup.
var (
	ErrSetupDone         = errors.New("setup already completed")
	ErrSetupTokenInvalid = errors.New("invalid setup token")
)

// EnsureSetupToken returns the setup token, creating it (mode 0600) when
// missing. Only the file path is ever logged, never the token.
func EnsureSetupToken(dataDir string) (string, error) {
	path := filepath.Join(dataDir, SetupTokenFile)
	b, err := os.ReadFile(path)
	if err == nil {
		return strings.TrimSpace(string(b)), nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("read setup token: %w", err)
	}
	tok := rand.Text()
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return "", fmt.Errorf("create data directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return EnsureSetupToken(dataDir)
		}
		return "", fmt.Errorf("create setup token: %w", err)
	}
	if _, err := f.WriteString(tok + "\n"); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write setup token: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close setup token: %w", err)
	}
	return tok, nil
}

// RemoveSetupToken deletes the token once setup is complete.
func RemoveSetupToken(dataDir string) error {
	err := os.Remove(filepath.Join(dataDir, SetupTokenFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove setup token: %w", err)
	}
	return nil
}

// SetupRequest carries what the setup wizard collects: the organisation,
// the planned domain controllers and the first administrator.
type SetupRequest struct {
	Token        string
	Organization org.Organization
	Controllers  []org.DomainController
	Username     string
	GivenName    string
	FamilyName   string
	Password     string
}

// CheckSetupToken reports whether token is the current setup token. It
// fails with ErrSetupDone once any account exists.
func (s *Service) CheckSetupToken(ctx context.Context, dataDir, token string) error {
	want, err := os.ReadFile(filepath.Join(dataDir, SetupTokenFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// No token: either setup is done or the server never created one.
			n, cerr := CountAccounts(ctx, s.pool)
			if cerr == nil && n > 0 {
				return ErrSetupDone
			}
			return ErrSetupTokenInvalid
		}
		return fmt.Errorf("read setup token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(string(want))), []byte(strings.TrimSpace(token))) != 1 {
		return ErrSetupTokenInvalid
	}
	return nil
}

// Setup stores the organisation and its planned controllers and creates
// the first administrator with the global administrator role, in one
// transaction. It fails with ErrSetupDone once any account exists.
func (s *Service) Setup(ctx context.Context, dataDir string, r SetupRequest) (Account, error) {
	if err := s.CheckSetupToken(ctx, dataDir, r.Token); err != nil {
		return Account{}, err
	}
	o := r.Organization
	o.Normalize()
	dcs := org.NormalizeControllers(r.Controllers)
	if err := org.Validate(o, dcs); err != nil {
		return Account{}, err //nolint:wrapcheck // field errors are returned as is.
	}
	var acc Account
	err := db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		// Serialise concurrent setup attempts.
		if _, err := tx.Exec(ctx, `LOCK TABLE accounts IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("lock accounts: %w", err)
		}
		n, err := CountAccounts(ctx, tx)
		if err != nil {
			return err
		}
		if n > 0 {
			return ErrSetupDone
		}
		// The organisation of an instance whose first account was created
		// from the command line is replaced: no account can depend on it yet.
		if _, err := tx.Exec(ctx, `DELETE FROM domain_controllers`); err != nil {
			return fmt.Errorf("reset domain controllers: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM organization`); err != nil {
			return fmt.Errorf("reset organization: %w", err)
		}
		if err := org.Create(ctx, tx, o, dcs); err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
		acc, err = CreateAccount(ctx, tx, NewAccount{
			Username: r.Username, GivenName: r.GivenName, FamilyName: r.FamilyName,
			Email: org.MailAddress(r.GivenName, r.FamilyName, o.MailDomain), Password: r.Password,
		}, s.cfg.MinPasswordLength)
		if err != nil {
			return err
		}
		if err := rbac.SetAccountRoles(ctx, tx, acc.ID, []string{rbac.GlobalAdmin}, ""); err != nil {
			return err
		}
		acc.Roles = []string{rbac.GlobalAdmin}
		actx := withAccountActor(ctx, acc.ID, acc.Username)
		if err := audit.Record(actx, tx, audit.Entry{
			Action: "setup.organization", TargetType: "organization", TargetName: o.Name,
			After: map[string]any{"organization": o.AuditView(), "controllers": dcs},
		}); err != nil {
			return err
		}
		return audit.Record(actx, tx, audit.Entry{
			Action: "setup.first_admin", TargetType: "account", TargetID: acc.ID, TargetName: acc.Username,
			After: acc.AuditView(),
		})
	})
	if err != nil {
		return Account{}, err
	}
	if err := RemoveSetupToken(dataDir); err != nil {
		return acc, err
	}
	return acc, nil
}
