package api

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/dirsvc"
)

// dirError maps directory errors to API errors.
func dirError(err error) error {
	if fe, ok := dirsvc.IsValidation(err); ok {
		return fieldErrors(fe).err()
	}
	switch {
	case errors.Is(err, dc.ErrNotReady):
		return errorf(http.StatusConflict, "directory_not_ready", "the directory is not installed yet")
	case errors.Is(err, directory.ErrNotFound):
		return errNotFound
	case errors.Is(err, directory.ErrExists):
		return errorf(http.StatusConflict, "exists", "an object with this name already exists")
	case errors.Is(err, directory.ErrPasswordPolicy):
		return errorf(http.StatusUnprocessableEntity, "password_policy", "the password does not meet the domain policy")
	case errors.Is(err, directory.ErrNotEmpty):
		return errorf(http.StatusConflict, "not_empty", "the organisational unit is not empty")
	case errors.Is(err, directory.ErrProtected):
		return errorf(http.StatusConflict, "protected", "built-in directory object")
	case errors.Is(err, dirsvc.ErrSharedMailbox):
		return errorf(http.StatusConflict, "shared_mailbox", "a shared mailbox has no password and stays disabled")
	case errors.Is(err, dirsvc.ErrManagedGroup):
		return errorf(http.StatusConflict, "managed_group", "the members follow an automatic membership rule")
	case errors.Is(err, dirsvc.ErrSharedOU):
		return errorf(http.StatusConflict, "shared_mailbox_ou", "only shared mailboxes go in their organisational unit")
	case errors.Is(err, directory.ErrUnavailable):
		return errorf(http.StatusServiceUnavailable, "directory_unavailable", "no domain controller reachable")
	}
	return err
}

// ------------------------------------------------------------------ users

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) error {
	us, err := s.dir.Users(r.Context())
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": us})
	return nil
}

func (s *Server) proposeUser(w http.ResponseWriter, r *http.Request) error {
	id, err := s.dir.Propose(r.Context(), r.URL.Query().Get("given_name"), r.URL.Query().Get("family_name"))
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, id)
	return nil
}

// userWithPassword carries a password shown once.
type userWithPassword struct {
	User     directory.User `json:"user"`
	Password string         `json:"password"`
	// Warning reports a partial failure (e.g. a group could not be joined).
	Warning string `json:"warning,omitempty"`
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.NewUser
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	u, pw, err := s.dir.CreateUser(r.Context(), in)
	if err != nil && u.GUID == "" {
		return dirError(err)
	}
	res := userWithPassword{User: u, Password: pw}
	if err != nil {
		res.Warning = err.Error()
	}
	writeJSON(w, http.StatusCreated, res)
	return nil
}

func (s *Server) importUsers(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		CSV      string `json:"csv"`
		Template *int64 `json:"template"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	res, err := s.dir.Import(r.Context(), in.CSV, in.Template)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": res})
	return nil
}

func (s *Server) getUser(w http.ResponseWriter, r *http.Request) error {
	u, err := s.dir.User(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, u)
	return nil
}

func (s *Server) getUserAttributes(w http.ResponseWriter, r *http.Request) error {
	attrs, err := s.dir.UserAttributes(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"attributes": attrs})
	return nil
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.UserUpdate
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	// A password that never expires, an account that expires, or new
	// addresses on an administrator are for whoever manages
	// administrators.
	guard := in.PasswordNeverExpires != nil || in.AccountExpires != nil
	if !guard && (in.Mail != nil || in.Aliases != nil) {
		cur, err := s.dir.User(r.Context(), r.PathValue("id"))
		if err != nil {
			return dirError(err)
		}
		guard = addressesChanged(cur.Mail, cur.Aliases, in.Mail, in.Aliases)
	}
	if guard {
		if err := s.guardPrivileged(r, r.PathValue("id")); err != nil {
			return err
		}
	}
	u, err := s.dir.UpdateUser(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, u)
	return nil
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) error {
	if err := s.dir.DeleteUser(r.Context(), r.PathValue("id")); err != nil {
		return dirError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) resetUserPassword(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Password           string `json:"password"`
		MustChangePassword *bool  `json:"must_change_password"`
		// After a compromise: application passwords created by whoever had
		// the account would otherwise keep working.
		RevokeAppPasswords bool `json:"revoke_app_passwords"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if err := s.guardPrivileged(r, r.PathValue("id")); err != nil {
		return err
	}
	// By default the password is temporary, except for a service account:
	// nobody signs in to change it.
	mustChange, service := true, false
	if in.MustChangePassword != nil {
		mustChange = *in.MustChangePassword
	} else if u, err := s.dir.User(r.Context(), r.PathValue("id")); err == nil && u.ServiceAccount {
		mustChange, service = false, true
	}
	pw, err := s.dir.ResetPassword(r.Context(), r.PathValue("id"), in.Password, mustChange)
	if err != nil {
		return dirError(err)
	}
	// ... and one that never expires.
	if service {
		never := true
		if _, err := s.dir.UpdateUser(r.Context(), r.PathValue("id"), dirsvc.UserUpdate{PasswordNeverExpires: &never}); err != nil {
			return dirError(err)
		}
	}
	if in.RevokeAppPasswords && s.apppass != nil {
		u, err := s.dir.User(r.Context(), r.PathValue("id"))
		if err != nil {
			return dirError(err)
		}
		if _, err := s.apppass.RevokeUser(r.Context(), u); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"password": pw})
	return nil
}

func (s *Server) unlockUser(w http.ResponseWriter, r *http.Request) error {
	if err := s.guardPrivileged(r, r.PathValue("id")); err != nil {
		return err
	}
	u, err := s.dir.Unlock(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, u)
	return nil
}

func (s *Server) moveUser(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		OU string `json:"ou"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	u, err := s.dir.MoveUser(r.Context(), r.PathValue("id"), in.OU)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, u)
	return nil
}

func (s *Server) offboardUser(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.Offboarding
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	u, n, err := s.dir.Offboard(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "actions": n})
	return nil
}

// ----------------------------------------------------------------- groups

func (s *Server) listGroups(w http.ResponseWriter, r *http.Request) error {
	gs, err := s.dir.Groups(r.Context())
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": gs})
	return nil
}

func (s *Server) createGroup(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.NewGroup
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	g, err := s.dir.CreateGroup(r.Context(), in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusCreated, g)
	return nil
}

func (s *Server) getGroup(w http.ResponseWriter, r *http.Request) error {
	g, err := s.dir.Group(r.Context(), r.PathValue("id"))
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, g)
	return nil
}

func (s *Server) updateGroup(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.GroupUpdate
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	g, err := s.dir.UpdateGroup(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, g)
	return nil
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) error {
	if err := s.dir.DeleteGroup(r.Context(), r.PathValue("id")); err != nil {
		return dirError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) changeGroupMembers(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Add    []string `json:"add"`
		Remove []string `json:"remove"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	g, err := s.dir.ChangeMembers(r.Context(), r.PathValue("id"), in.Add, in.Remove)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, g)
	return nil
}

// -------------------------------------------------------------------- OUs

func (s *Server) listOUs(w http.ResponseWriter, r *http.Request) error {
	ous, err := s.dir.OUs(r.Context())
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ous": ous})
	return nil
}

func (s *Server) createOU(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.NewOU
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	o, err := s.dir.CreateOU(r.Context(), in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusCreated, o)
	return nil
}

func (s *Server) updateOU(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.OUUpdate
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	o, err := s.dir.UpdateOU(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, o)
	return nil
}

func (s *Server) deleteOU(w http.ResponseWriter, r *http.Request) error {
	if err := s.dir.DeleteOU(r.Context(), r.PathValue("id")); err != nil {
		return dirError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// -------------------------------------------------------------- templates

func templateID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, errNotFound
	}
	return id, nil
}

func (s *Server) listTemplates(w http.ResponseWriter, r *http.Request) error {
	ts, err := s.dir.Templates(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // wrapped by the service.
	}
	writeJSON(w, http.StatusOK, map[string]any{"templates": ts})
	return nil
}

func (s *Server) createTemplate(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.TemplateInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	t, err := s.dir.CreateTemplate(r.Context(), in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusCreated, t)
	return nil
}

func (s *Server) updateTemplate(w http.ResponseWriter, r *http.Request) error {
	id, err := templateID(r)
	if err != nil {
		return err
	}
	var in dirsvc.TemplateInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	t, err := s.dir.UpdateTemplate(r.Context(), id, in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, t)
	return nil
}

func (s *Server) deleteTemplate(w http.ResponseWriter, r *http.Request) error {
	id, err := templateID(r)
	if err != nil {
		return err
	}
	if err := s.dir.DeleteTemplate(r.Context(), id); err != nil {
		return dirError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// -------------------------------------------------------------------- DNS

func (s *Server) listDNSZones(w http.ResponseWriter, r *http.Request) error {
	zs, err := s.dir.DNSZones(r.Context())
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"zones": zs})
	return nil
}

func (s *Server) listDNSRecords(w http.ResponseWriter, r *http.Request) error {
	rs, err := s.dir.DNSRecords(r.Context(), r.PathValue("zone"))
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": rs})
	return nil
}

func (s *Server) addDNSRecord(w http.ResponseWriter, r *http.Request) error {
	var in dirsvc.DNSInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rec, err := s.dir.AddDNSRecord(r.Context(), r.PathValue("zone"), in)
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusCreated, rec)
	return nil
}

func (s *Server) deleteDNSRecord(w http.ResponseWriter, r *http.Request) error {
	if err := s.dir.DeleteDNSRecord(r.Context(), r.PathValue("zone"), r.PathValue("id")); err != nil {
		return dirError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// addressesChanged tells whether an update changes an account's primary
// address or its aliases (case and order aside).
func addressesChanged(mail string, aliases []string, newMail *string, newAliases *[]string) bool {
	if newMail != nil && !strings.EqualFold(strings.TrimSpace(*newMail), mail) {
		return true
	}
	if newAliases == nil {
		return false
	}
	norm := func(in []string) []string {
		out := []string{}
		for _, a := range in {
			if a = strings.ToLower(strings.TrimSpace(a)); a != "" && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
		slices.Sort(out)
		return out
	}
	return !slices.Equal(norm(aliases), norm(*newAliases))
}
