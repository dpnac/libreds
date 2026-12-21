package dirsvc

import (
	"context"
	"fmt"
	"strings"
	"unicode"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// OUs lists the organisational units and built-in containers.
func (s *Service) OUs(ctx context.Context) ([]directory.OU, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	ous, err := d.OUs(ctx)
	if err != nil {
		return nil, fmt.Errorf("list OUs: %w", err)
	}
	return ous, nil
}

func validOUName(n string) bool {
	return n != "" && len(n) <= 64 && !strings.ContainsFunc(n, unicode.IsControl)
}

func (s *Service) findOU(ctx context.Context, d Connector, id string) (directory.OU, error) {
	ous, err := d.OUs(ctx)
	if err != nil {
		return directory.OU{}, fmt.Errorf("list OUs: %w", err)
	}
	for _, o := range ous {
		if o.GUID == id {
			return o, nil
		}
	}
	return directory.OU{}, fmt.Errorf("get OU: %w", directory.ErrNotFound)
}

// NewOU creates an organisational unit; the parent defaults to the domain.
type NewOU struct {
	Name        string `json:"name"`
	Parent      string `json:"parent"`
	Description string `json:"description"`
}

// CreateOU creates an organisational unit.
func (s *Service) CreateOU(ctx context.Context, in NewOU) (directory.OU, error) {
	in.Name = strings.Join(strings.Fields(in.Name), " ")
	if !validOUName(in.Name) {
		return directory.OU{}, FieldErrors{"name": "invalid"}
	}
	d, err := s.connect(ctx)
	if err != nil {
		return directory.OU{}, err
	}
	if in.Parent == "" {
		in.Parent = d.BaseDN()
	}
	o, err := d.CreateOU(ctx, in.Name, in.Parent, in.Description)
	if err != nil {
		return directory.OU{}, fmt.Errorf("create OU: %w", err)
	}
	return o, s.record(ctx, audit.Entry{Action: "ous.create", TargetType: targetOU, TargetID: o.GUID, TargetName: o.DN, After: o})
}

// OUUpdate renames, describes or moves an organisational unit.
type OUUpdate struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Parent      *string `json:"parent"`
}

// UpdateOU changes an organisational unit.
func (s *Service) UpdateOU(ctx context.Context, id string, in OUUpdate) (directory.OU, error) {
	if in.Name != nil {
		*in.Name = strings.Join(strings.Fields(*in.Name), " ")
		if !validOUName(*in.Name) {
			return directory.OU{}, FieldErrors{"name": "invalid"}
		}
	}
	d, err := s.connect(ctx)
	if err != nil {
		return directory.OU{}, err
	}
	before, err := s.findOU(ctx, d, id)
	if err != nil {
		return directory.OU{}, err
	}
	if before.Builtin || before.Container || strings.EqualFold(before.DN, d.UsersOU()) || strings.EqualFold(before.DN, d.GroupsOU()) {
		return directory.OU{}, fmt.Errorf("update %s: %w", before.DN, directory.ErrProtected)
	}
	after := before
	if in.Name != nil || in.Description != nil {
		if after, err = d.UpdateOU(ctx, id, in.Name, in.Description); err != nil {
			return directory.OU{}, fmt.Errorf("update OU: %w", err)
		}
	}
	if in.Parent != nil && !strings.EqualFold(*in.Parent, after.Parent) {
		if after, err = d.MoveOU(ctx, id, *in.Parent); err != nil {
			return directory.OU{}, fmt.Errorf("move OU: %w", err)
		}
	}
	// Renamed or moved: the accounts below have new DNs.
	s.changed()
	return after, s.record(ctx, audit.Entry{
		Action: "ous.update", TargetType: targetOU, TargetID: after.GUID, TargetName: after.DN, Before: before, After: after,
	})
}

// DeleteOU deletes an empty organisational unit.
func (s *Service) DeleteOU(ctx context.Context, id string) error {
	d, err := s.connect(ctx)
	if err != nil {
		return err
	}
	o, err := s.findOU(ctx, d, id)
	if err != nil {
		return err
	}
	if o.Builtin || o.Container || strings.EqualFold(o.DN, d.UsersOU()) || strings.EqualFold(o.DN, d.GroupsOU()) {
		return fmt.Errorf("delete %s: %w", o.DN, directory.ErrProtected)
	}
	if err := s.keep(ctx, directory.KindOU, o.GUID, o.Name, o.DN, binSnapshot{OU: &o}); err != nil {
		return err
	}
	if err := d.DeleteOU(ctx, id); err != nil {
		s.unkeep(ctx, o.GUID)
		return fmt.Errorf("delete OU: %w", err)
	}
	return s.record(ctx, audit.Entry{Action: "ous.delete", TargetType: targetOU, TargetID: o.GUID, TargetName: o.DN, Before: o})
}
