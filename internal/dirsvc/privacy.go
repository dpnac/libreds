package dirsvc

import (
	"context"
	"fmt"

	"github.com/dpnac/libreds/internal/directory"
)

// DeletedUser returns a user account of the recycle bin, with the
// attributes LibreDS kept when it deleted it (else only what the
// directory keeps: login, name, SID), for the requests of the persons.
func (s *Service) DeletedUser(ctx context.Context, id string) (directory.User, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return directory.User{}, err
	}
	e, snap, err := s.deleted(ctx, d, id)
	if err != nil {
		return directory.User{}, err
	}
	if e.Kind != "user" {
		return directory.User{}, fmt.Errorf("deleted user: %w", directory.ErrNotFound)
	}
	if snap != nil && snap.User != nil {
		u := *snap.User
		u.GUID = e.GUID
		return u, nil
	}
	return directory.User{GUID: e.GUID, Login: e.Login, SID: e.SID, DisplayName: firstNonEmpty(e.DisplayName, e.Name), Mail: e.Mail}, nil
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}
