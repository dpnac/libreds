package dirsvc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/dpnac/libreds/internal/directory"
)

// ErrManagedGroup is returned when the members of a group that follows an
// automatic membership rule are changed by hand.
var ErrManagedGroup = errors.New("dirsvc: members managed by an automatic membership rule")

// ManagedGroups is the automatic membership service (autogroups.Service).
type ManagedGroups interface {
	// ManagedGroups returns the GUIDs of the groups whose members follow
	// an enabled rule.
	ManagedGroups(ctx context.Context) (map[string]bool, error)
	// Changed tells that accounts or OUs changed: the rules are evaluated
	// again soon.
	Changed()
	// ForgetGroup drops the rule of a deleted group.
	ForgetGroup(ctx context.Context, guid string) error
}

// SetManagedGroups sets the automatic membership service.
func (s *Service) SetManagedGroups(m ManagedGroups) { s.managed = m }

// changed tells the automatic membership service that accounts changed.
func (s *Service) changed() {
	if s.managed != nil {
		s.managed.Changed()
	}
}

// managedSet returns the managed group GUIDs (none without the service).
func (s *Service) managedSet(ctx context.Context) (map[string]bool, error) {
	if s.managed == nil {
		return nil, nil
	}
	m, err := s.managed.ManagedGroups(ctx)
	if err != nil {
		return nil, fmt.Errorf("managed groups: %w", err)
	}
	return m, nil
}

// markManaged sets AutoMembership on groups.
func (s *Service) markManaged(ctx context.Context, gs []directory.Group) ([]directory.Group, error) {
	m, err := s.managedSet(ctx)
	if err != nil {
		return nil, err
	}
	for i := range gs {
		gs[i].AutoMembership = m[strings.ToLower(gs[i].GUID)]
	}
	return gs, nil
}

// ApplyManagedMembers adds and removes members of a managed group, for
// the automatic membership service, which records the change itself.
func (s *Service) ApplyManagedMembers(ctx context.Context, id string, add, remove []string) error {
	d, err := s.connect(ctx)
	if err != nil {
		return err
	}
	if len(add) > 0 {
		if err := d.AddMembers(ctx, id, add); err != nil {
			return fmt.Errorf("add members: %w", err)
		}
	}
	if len(remove) > 0 {
		if err := d.RemoveMembers(ctx, id, remove); err != nil {
			return fmt.Errorf("remove members: %w", err)
		}
	}
	return nil
}

// GroupParents returns the groups that contain a group, nested ones
// included.
func (s *Service) GroupParents(ctx context.Context, g directory.Group) ([]directory.Group, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	gs, err := d.GroupsOf(ctx, g.DN)
	if err != nil {
		return nil, fmt.Errorf("groups of %s: %w", g.Name, err)
	}
	return gs, nil
}

// withoutManaged drops the managed groups from the groups a new account
// joins: their rule decides.
func (s *Service) withoutManaged(ctx context.Context, gs []directory.Group) ([]directory.Group, error) {
	m, err := s.managedSet(ctx)
	if err != nil || len(m) == 0 {
		return gs, err
	}
	return slices.DeleteFunc(gs, func(g directory.Group) bool { return m[strings.ToLower(g.GUID)] }), nil
}
