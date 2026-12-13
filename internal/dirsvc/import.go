package dirsvc

import (
	"context"
	"encoding/csv"
	"errors"
	"io"
	"strings"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// MaxImportRows bounds one import.
const MaxImportRows = 500

// ImportResult reports one CSV line.
type ImportResult struct {
	Line     int    `json:"line"`
	Name     string `json:"name"`
	Login    string `json:"login,omitempty"`
	Mail     string `json:"mail,omitempty"`
	Password string `json:"password,omitempty"`
	// Error is a validation code (or message) when the line was skipped.
	Error string `json:"error,omitempty"`
}

// ParseImport reads "prenom;nom;ou" lines (comma also accepted). The OU
// column is optional and names an OU (or gives its DN). A header line is
// skipped.
func ParseImport(data string) ([]NewUser, []int, error) {
	data = strings.TrimPrefix(data, "\uFEFF")
	sep := ';'
	if first, _, _ := strings.Cut(data, "\n"); !strings.Contains(first, ";") && strings.Contains(first, ",") {
		sep = ','
	}
	r := csv.NewReader(strings.NewReader(data))
	r.Comma = sep
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	var out []NewUser
	var lines []int
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, FieldErrors{"csv": "invalid"}
		}
		line, _ := r.FieldPos(0)
		if len(rec) == 1 && strings.TrimSpace(rec[0]) == "" {
			continue
		}
		if len(out) == 0 && len(rec) >= 2 && isHeader(rec[0], rec[1]) {
			continue
		}
		u := NewUser{GivenName: field(rec, 0), FamilyName: field(rec, 1), OU: field(rec, 2)}
		out = append(out, u)
		lines = append(lines, line)
		if len(out) > MaxImportRows {
			return nil, nil, FieldErrors{"csv": "too_many_rows"}
		}
	}
	if len(out) == 0 {
		return nil, nil, FieldErrors{"csv": "empty"}
	}
	return out, lines, nil
}

func field(rec []string, i int) string {
	if i < len(rec) {
		return strings.TrimSpace(rec[i])
	}
	return ""
}

func isHeader(a, b string) bool {
	a, b = strings.ToLower(strings.TrimSpace(a)), strings.ToLower(strings.TrimSpace(b))
	return (a == "prenom" || a == "prénom" || a == "given_name" || a == "firstname") &&
		(b == "nom" || b == "family_name" || b == "lastname")
}

// Import creates the accounts of a CSV file, line by line: a failed line
// does not stop the others.
func (s *Service) Import(ctx context.Context, data string, template *int64) ([]ImportResult, error) {
	users, lines, err := ParseImport(data)
	if err != nil {
		return nil, err
	}
	if template != nil {
		if _, err := s.Template(ctx, *template); err != nil {
			return nil, err
		}
	}
	ous, err := s.OUs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ImportResult, len(users))
	created := 0
	for i, u := range users {
		res := ImportResult{Line: lines[i], Name: strings.TrimSpace(u.GivenName + " " + u.FamilyName)}
		u.Template = template
		if u.OU != "" {
			dn, ok := resolveOU(ous, u.OU)
			if !ok {
				res.Error = "ou_not_found"
				out[i] = res
				continue
			}
			u.OU = dn
		}
		nu, pw, err := s.CreateUser(ctx, u)
		switch fe, isFE := IsValidation(err); {
		case isFE:
			for k, v := range fe {
				res.Error = k + ":" + v
			}
		case err != nil && nu.GUID == "":
			if errors.Is(err, directory.ErrUnavailable) {
				return nil, err
			}
			res.Error = err.Error()
		default:
			res.Login, res.Mail, res.Password = nu.Login, nu.Mail, pw
			if err != nil {
				res.Error = err.Error()
			}
			created++
		}
		out[i] = res
	}
	return out, s.record(ctx, audit.Entry{
		Action: "users.import", TargetType: targetUser,
		Details: map[string]any{"rows": len(users), "created": created, "template": template},
	})
}

// resolveOU finds an OU by DN or by (unique) name.
func resolveOU(ous []directory.OU, v string) (string, bool) {
	var found []string
	for _, o := range ous {
		if strings.EqualFold(o.DN, v) {
			return o.DN, true
		}
		if strings.EqualFold(o.Name, v) && !o.Container {
			found = append(found, o.DN)
		}
	}
	if len(found) == 1 {
		return found[0], true
	}
	return "", false
}
