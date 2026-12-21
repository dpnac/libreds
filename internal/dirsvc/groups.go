package dirsvc

import (
	"context"
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// Groups lists every group, built-in ones included (flagged).
func (s *Service) Groups(ctx context.Context) ([]directory.Group, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	gs, err := d.Groups(ctx)
	if err != nil {
		return nil, fmt.Errorf("list groups: %w", err)
	}
	return s.markManaged(ctx, gs)
}

// Group returns one group.
func (s *Service) Group(ctx context.Context, id string) (directory.Group, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return directory.Group{}, err
	}
	g, err := d.Group(ctx, id)
	if err != nil {
		return directory.Group{}, fmt.Errorf("get group: %w", err)
	}
	gs, err := s.markManaged(ctx, []directory.Group{g})
	if err != nil {
		return directory.Group{}, err
	}
	return gs[0], nil
}

// NewGroup creates a group. Distribution groups receive an address on
// the mail domain unless one is given.
type NewGroup struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Scope       string `json:"scope"`
	Description string `json:"description"`
	Mail        string `json:"mail"`
	OU          string `json:"ou"`
	ManagedBy   string `json:"managed_by"`
}

// validGroupName rejects the characters sAMAccountName forbids.
func validGroupName(n string) bool {
	return n != "" && len(n) <= 64 && !strings.ContainsAny(n, `"/\[]:;|=,+*?<>@`) &&
		!strings.ContainsFunc(n, unicode.IsControl) && !strings.HasSuffix(n, ".")
}

// mailLocal turns a group name into a mail local part: "Équipe Paris" →
// "equipe-paris".
func mailLocal(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range norm.NFD.String(strings.ToLower(name)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_':
			b.WriteRune(r)
			dash = false
		case unicode.Is(unicode.Mn, r):
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	return strings.Trim(b.String(), "-.")
}

func checkType(fe FieldErrors, typ, scope string) {
	if typ != directory.GroupSecurity && typ != directory.GroupDistribution {
		fe["type"] = "invalid"
	}
	switch scope {
	case "", directory.ScopeGlobal, directory.ScopeDomainLocal, directory.ScopeUniversal:
	default:
		fe["scope"] = "invalid"
	}
}

// CreateGroup creates a group.
func (s *Service) CreateGroup(ctx context.Context, in NewGroup) (directory.Group, error) {
	in.Name = strings.Join(strings.Fields(in.Name), " ")
	if in.Type == "" {
		in.Type = directory.GroupSecurity
	}
	fe := FieldErrors{}
	if !validGroupName(in.Name) {
		fe["name"] = "invalid"
	}
	checkType(fe, in.Type, in.Scope)
	in.Mail = strings.ToLower(strings.TrimSpace(in.Mail))
	if in.Mail != "" && !strings.Contains(in.Mail, "@") {
		fe["mail"] = "invalid"
	}
	if err := fe.err(); err != nil {
		return directory.Group{}, err
	}
	d, o, err := s.open(ctx)
	if err != nil {
		return directory.Group{}, err
	}
	if in.Mail == "" && in.Type == directory.GroupDistribution {
		if l := mailLocal(in.Name); l != "" {
			in.Mail = l + "@" + o.MailDomain
		}
	}
	if in.Mail != "" {
		if taken, err := d.AddressTaken(ctx, in.Mail); err != nil {
			return directory.Group{}, fmt.Errorf("check address: %w", err)
		} else if taken {
			return directory.Group{}, FieldErrors{"mail": "taken"}
		}
	}
	g, err := d.CreateGroup(ctx, directory.GroupInput{
		Name: &in.Name, Type: &in.Type, Scope: &in.Scope, Description: &in.Description,
		Mail: &in.Mail, OU: &in.OU, ManagedBy: &in.ManagedBy,
	})
	if err != nil {
		return directory.Group{}, fmt.Errorf("create group: %w", err)
	}
	return g, s.record(ctx, audit.Entry{Action: "groups.create", TargetType: targetGroup, TargetID: g.GUID, TargetName: g.Name, After: g})
}

// GroupUpdate changes a group; nil fields are left unchanged.
type GroupUpdate struct {
	Name        *string `json:"name"`
	Type        *string `json:"type"`
	Scope       *string `json:"scope"`
	Description *string `json:"description"`
	Mail        *string `json:"mail"`
	// Aliases replace the secondary addresses (proxyAddresses smtp:).
	Aliases   *[]string `json:"aliases"`
	ManagedBy *string   `json:"managed_by"`
}

// UpdateGroup changes a group.
func (s *Service) UpdateGroup(ctx context.Context, id string, in GroupUpdate) (directory.Group, error) {
	fe := FieldErrors{}
	if in.Name != nil {
		*in.Name = strings.Join(strings.Fields(*in.Name), " ")
		if !validGroupName(*in.Name) {
			fe["name"] = "invalid"
		}
	}
	if in.Type != nil || in.Scope != nil {
		typ, scope := directory.GroupSecurity, ""
		if in.Type != nil {
			typ = *in.Type
		}
		if in.Scope != nil {
			scope = *in.Scope
		}
		checkType(fe, typ, scope)
	}
	if in.Mail != nil {
		*in.Mail = strings.ToLower(strings.TrimSpace(*in.Mail))
		if *in.Mail != "" && !strings.Contains(*in.Mail, "@") {
			fe["mail"] = "invalid"
		}
	}
	if err := fe.err(); err != nil {
		return directory.Group{}, err
	}
	d, err := s.connect(ctx)
	if err != nil {
		return directory.Group{}, err
	}
	before, err := d.Group(ctx, id)
	if err != nil {
		return directory.Group{}, fmt.Errorf("get group: %w", err)
	}
	if before.Builtin && (in.Name != nil || in.Type != nil || in.Scope != nil) {
		return directory.Group{}, fmt.Errorf("update %s: %w", before.Name, directory.ErrProtected)
	}
	if err := (addressChange{self: before.GUID, oldMail: before.Mail, oldAlias: before.Aliases, mail: in.Mail, aliases: in.Aliases}).check(ctx, d, fe); err != nil {
		return directory.Group{}, err
	}
	if err := fe.err(); err != nil {
		return directory.Group{}, err
	}
	after, err := d.UpdateGroup(ctx, id, directory.GroupInput{
		Name: in.Name, Type: in.Type, Scope: in.Scope, Description: in.Description, Mail: in.Mail, Aliases: in.Aliases, ManagedBy: in.ManagedBy,
	})
	if err != nil {
		return directory.Group{}, fmt.Errorf("update group: %w", err)
	}
	return after, s.record(ctx, audit.Entry{
		Action: "groups.update", TargetType: targetGroup, TargetID: after.GUID, TargetName: after.Name, Before: before, After: after,
	})
}

// DeleteGroup deletes a group.
func (s *Service) DeleteGroup(ctx context.Context, id string) error {
	d, err := s.connect(ctx)
	if err != nil {
		return err
	}
	g, err := d.Group(ctx, id)
	if err != nil {
		return fmt.Errorf("get group: %w", err)
	}
	if g.Builtin {
		return fmt.Errorf("delete %s: %w", g.Name, directory.ErrProtected)
	}
	snap, err := s.keepGroup(ctx, d, g)
	if err != nil {
		return err
	}
	if err := s.keep(ctx, directory.KindGroup, g.GUID, g.Name, g.DN, snap); err != nil {
		return err
	}
	if err := d.DeleteGroup(ctx, id); err != nil {
		s.unkeep(ctx, g.GUID)
		return fmt.Errorf("delete group: %w", err)
	}
	if err := s.forgetAccess(ctx, g.GUID); err != nil {
		return err
	}
	if s.managed != nil {
		if err := s.managed.ForgetGroup(ctx, g.GUID); err != nil {
			return fmt.Errorf("forget automatic membership: %w", err)
		}
	}
	return s.record(ctx, audit.Entry{Action: "groups.delete", TargetType: targetGroup, TargetID: g.GUID, TargetName: g.Name, Before: g})
}

// ChangeMembers adds and removes members (user or group DNs).
func (s *Service) ChangeMembers(ctx context.Context, id string, add, remove []string) (directory.Group, error) {
	if len(add) == 0 && len(remove) == 0 {
		return directory.Group{}, FieldErrors{"add": "required"}
	}
	d, err := s.connect(ctx)
	if err != nil {
		return directory.Group{}, err
	}
	g, err := d.Group(ctx, id)
	if err != nil {
		return directory.Group{}, fmt.Errorf("get group: %w", err)
	}
	if m, err := s.managedSet(ctx); err != nil {
		return directory.Group{}, err
	} else if m[strings.ToLower(g.GUID)] {
		return directory.Group{}, fmt.Errorf("change members of %s: %w", g.Name, ErrManagedGroup)
	}
	if len(add) > 0 {
		if err := d.AddMembers(ctx, id, add); err != nil {
			return directory.Group{}, fmt.Errorf("add members: %w", err)
		}
	}
	if len(remove) > 0 {
		if err := d.RemoveMembers(ctx, id, remove); err != nil {
			return directory.Group{}, fmt.Errorf("remove members: %w", err)
		}
	}
	after, err := d.Group(ctx, id)
	if err != nil {
		return directory.Group{}, fmt.Errorf("read back group: %w", err)
	}
	return after, s.record(ctx, audit.Entry{
		Action: "groups.members", TargetType: targetGroup, TargetID: g.GUID, TargetName: g.Name,
		Details: map[string]any{"added": add, "removed": remove},
	})
}
