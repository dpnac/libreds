package dirsvc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// Template holds the defaults applied to new accounts.
type Template struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	OU          string    `json:"ou"`
	Groups      []string  `json:"groups"` // group DNs
	Title       string    `json:"title"`
	Department  string    `json:"department"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// TemplateInput creates or replaces a template.
type TemplateInput struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	OU          string   `json:"ou"`
	Groups      []string `json:"groups"`
	Title       string   `json:"title"`
	Department  string   `json:"department"`
}

// apply fills what the request leaves empty and adds the template groups.
func (t Template) apply(in NewUser) NewUser {
	if in.OU == "" {
		in.OU = t.OU
	}
	if in.Title == "" {
		in.Title = t.Title
	}
	if in.Department == "" {
		in.Department = t.Department
	}
	for _, g := range t.Groups {
		if !slices.ContainsFunc(in.Groups, func(x string) bool { return strings.EqualFold(x, g) }) {
			in.Groups = append(in.Groups, g)
		}
	}
	return in
}

const templateCols = `id, name, description, ou, groups, title, department, created_at, updated_at`

func scanTemplate(row pgx.Row) (Template, error) {
	var t Template
	err := row.Scan(&t.ID, &t.Name, &t.Description, &t.OU, &t.Groups, &t.Title, &t.Department, &t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Template{}, fmt.Errorf("template: %w", directory.ErrNotFound)
	}
	if err != nil {
		return Template{}, fmt.Errorf("scan template: %w", err)
	}
	return t, nil
}

// Templates lists the account templates.
func (s *Service) Templates(ctx context.Context) ([]Template, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+templateCols+` FROM user_templates ORDER BY lower(name)`)
	if err != nil {
		return nil, fmt.Errorf("list templates: %w", err)
	}
	defer rows.Close()
	out := []Template{}
	for rows.Next() {
		t, err := scanTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list templates: %w", err)
	}
	return out, nil
}

// Template returns one template.
func (s *Service) Template(ctx context.Context, id int64) (Template, error) {
	return scanTemplate(s.pool.QueryRow(ctx, `SELECT `+templateCols+` FROM user_templates WHERE id = $1`, id))
}

func (in *TemplateInput) check() error {
	in.Name = strings.Join(strings.Fields(in.Name), " ")
	in.Title = strings.TrimSpace(in.Title)
	in.Department = strings.TrimSpace(in.Department)
	if in.Groups == nil {
		in.Groups = []string{}
	}
	if in.Name == "" || len(in.Name) > 64 {
		return FieldErrors{"name": "invalid"}
	}
	return nil
}

func templateErr(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return FieldErrors{"name": "taken"}
	}
	return fmt.Errorf("save template: %w", err)
}

// CreateTemplate stores a template.
func (s *Service) CreateTemplate(ctx context.Context, in TemplateInput) (Template, error) {
	if err := in.check(); err != nil {
		return Template{}, err
	}
	var t Template
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		t, err = scanTemplate(tx.QueryRow(ctx, `
INSERT INTO user_templates (name, description, ou, groups, title, department) VALUES ($1, $2, $3, $4, $5, $6)
RETURNING `+templateCols, in.Name, in.Description, in.OU, in.Groups, in.Title, in.Department))
		if err != nil {
			return templateErr(err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "templates.create", TargetType: "template", TargetID: fmt.Sprint(t.ID), TargetName: t.Name, After: t})
	})
	return t, err //nolint:wrapcheck // wrapped inside.
}

// UpdateTemplate replaces a template.
func (s *Service) UpdateTemplate(ctx context.Context, id int64, in TemplateInput) (Template, error) {
	if err := in.check(); err != nil {
		return Template{}, err
	}
	var t Template
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := scanTemplate(tx.QueryRow(ctx, `SELECT `+templateCols+` FROM user_templates WHERE id = $1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		t, err = scanTemplate(tx.QueryRow(ctx, `
UPDATE user_templates SET name = $2, description = $3, ou = $4, groups = $5, title = $6, department = $7, updated_at = now()
WHERE id = $1 RETURNING `+templateCols, id, in.Name, in.Description, in.OU, in.Groups, in.Title, in.Department))
		if err != nil {
			return templateErr(err)
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "templates.update", TargetType: "template", TargetID: fmt.Sprint(t.ID), TargetName: t.Name, Before: before, After: t})
	})
	return t, err //nolint:wrapcheck // wrapped inside.
}

// DeleteTemplate removes a template.
func (s *Service) DeleteTemplate(ctx context.Context, id int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped inside.
		t, err := scanTemplate(tx.QueryRow(ctx, `DELETE FROM user_templates WHERE id = $1 RETURNING `+templateCols, id))
		if err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{Action: "templates.delete", TargetType: "template", TargetID: fmt.Sprint(t.ID), TargetName: t.Name, Before: t})
	})
}
