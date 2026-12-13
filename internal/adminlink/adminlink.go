// Package adminlink mirrors the console's global administrators in the
// directory: each gets a directory account in Domain Admins with the same
// password. The console only knows a password in clear at sign-in and
// password change, so that is when it is synchronised; before the
// directory exists, it is kept sealed until the domain is installed.
package adminlink

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/dirsvc"
)

// Linker synchronises the linked directory accounts.
type Linker struct {
	auth *auth.Service
	dir  *dirsvc.Service
	log  *slog.Logger
	wg   sync.WaitGroup
}

// New returns a Linker.
func New(a *auth.Service, d *dirsvc.Service, log *slog.Logger) *Linker {
	return &Linker{auth: a, dir: d, log: log}
}

// SyncAsync runs Sync in the background, so that sign-in does not wait
// for the directory.
func (l *Linker) SyncAsync(ctx context.Context, accountID, password string) {
	ctx = context.WithoutCancel(ctx)
	l.wg.Go(func() {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		if err := l.Sync(ctx, accountID, password); err != nil {
			l.log.Warn("linked directory account not synchronised", "account_id", accountID, "err", err)
		}
	})
}

// Wait waits for background synchronisations (tests, shutdown).
func (l *Linker) Wait() { l.wg.Wait() }

// Sync creates or updates the directory account of an eligible account
// whose directory password is stale. Before the directory is installed,
// the password is kept sealed for LinkPending.
func (l *Linker) Sync(ctx context.Context, accountID, password string) error {
	link, err := l.auth.DirectoryLink(ctx, accountID)
	if err != nil || !link.Eligible || !link.Stale {
		return err //nolint:wrapcheck // already wrapped.
	}
	return l.ensure(ctx, link, password)
}

func (l *Linker) ensure(ctx context.Context, link auth.DirectoryLink, password string) error {
	ctx = audit.WithActor(ctx, audit.Actor{ID: link.AccountID, Name: link.Username})
	u, err := l.dir.EnsureLinkedAdmin(ctx, link.GUID, link.Username, link.GivenName, link.FamilyName, password)
	if errors.Is(err, dc.ErrNotReady) {
		return l.auth.SetDirectoryPending(ctx, link.AccountID, password) //nolint:wrapcheck // already wrapped.
	}
	if u.GUID != "" {
		// Created or updated, possibly with a group error: keep the link.
		if serr := l.auth.SaveDirectoryLink(ctx, link.AccountID, u.GUID); serr != nil {
			return errors.Join(err, serr)
		}
	}
	return err //nolint:wrapcheck // already wrapped.
}

// ReconcileAsync disables, in the background, the directory account of a
// console account that is no longer an enabled global administrator.
func (l *Linker) ReconcileAsync(ctx context.Context, accountID string) {
	ctx = context.WithoutCancel(ctx)
	l.wg.Go(func() {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		if err := l.Reconcile(ctx, accountID); err != nil {
			l.log.Warn("linked directory account not disabled", "account_id", accountID, "err", err)
		}
	})
}

// Reconcile disables the directory account of a console account that is
// no longer an enabled global administrator.
func (l *Linker) Reconcile(ctx context.Context, accountID string) error {
	link, err := l.auth.DirectoryLink(ctx, accountID)
	if err != nil || link.GUID == "" || link.Admin {
		return err //nolint:wrapcheck // already wrapped.
	}
	if err := l.dir.RevokeLinkedAdmin(ctx, link.GUID); err != nil && !errors.Is(err, dc.ErrNotReady) {
		return err //nolint:wrapcheck // already wrapped.
	}
	return l.auth.MarkDirectoryRevoked(ctx, accountID) //nolint:wrapcheck // already wrapped.
}

// LinkPending links the accounts that signed in before the directory was
// installed. It runs once the domain is bootstrapped.
func (l *Linker) LinkPending(ctx context.Context) error {
	links, err := l.auth.PendingDirectoryLinks(ctx)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	var errs error
	for _, link := range links {
		if err := l.ensure(ctx, link, link.Password); err != nil {
			errs = errors.Join(errs, err)
		}
	}
	return errs
}
