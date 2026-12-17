// Package branding stores the look of the sign-in pages, Mon espace and
// the console: displayed name, logo, main colour, background, texts and
// links. Everything is optional; empty means the LibreDS default.
package branding

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dpnac/libreds/internal/audit"
)

// Limits.
const (
	MaxLogoBytes       = 256 << 10
	MaxBackgroundBytes = 2 << 20
	maxName            = 60
	maxWelcome         = 500
	maxHelp            = 300
	maxFooter          = 300
	maxLinks           = 4
	maxLinkLabel       = 40
	// minContrast is the WCAG AA ratio between the main colour and the
	// white text of the buttons.
	minContrast = 4.5
)

// Images.
const (
	ImageLogo       = "logo"
	ImageBackground = "background"
)

// ErrNoImage is returned when the image is not set.
var ErrNoImage = errors.New("no image")

// FieldErrors maps JSON fields to error codes.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

// Link is a link shown under the sign-in form (help desk, legal notice).
type Link struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// Branding is what the pages show; image URLs carry a version so that
// browsers can keep them.
type Branding struct {
	DisplayName     string    `json:"display_name"`
	PrimaryColor    string    `json:"primary_color"`
	BackgroundColor string    `json:"background_color"`
	WelcomeText     string    `json:"welcome_text"`
	HelpText        string    `json:"help_text"`
	Footer          string    `json:"footer"`
	Links           []Link    `json:"links"`
	LogoURL         string    `json:"logo_url,omitempty"`
	BackgroundURL   string    `json:"background_url,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
	UpdatedBy       string    `json:"updated_by,omitempty"`
}

// Input changes the branding; nil fields are kept. Images are data URLs
// ("data:image/png;base64,…"); an empty string removes the image.
type Input struct {
	DisplayName     *string `json:"display_name"`
	PrimaryColor    *string `json:"primary_color"`
	BackgroundColor *string `json:"background_color"`
	WelcomeText     *string `json:"welcome_text"`
	HelpText        *string `json:"help_text"`
	Footer          *string `json:"footer"`
	Links           *[]Link `json:"links"`
	Logo            *string `json:"logo"`
	Background      *string `json:"background"`
}

// Image is a stored image.
type Image struct {
	Data []byte
	Type string
	// ETag is the SHA-256 of the data (hex).
	ETag string
}

// Service reads and changes the branding.
type Service struct {
	pool *pgxpool.Pool
}

// New returns a Service.
func New(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

type row struct {
	b                  Branding
	logo, bg           []byte
	logoType, backType string
}

// auditView is what the audit keeps: images by size and digest only.
type auditView struct {
	Branding
	Logo       string `json:"logo,omitempty"`
	Background string `json:"background,omitempty"`
}

func (r row) auditView() auditView {
	v := auditView{Branding: r.b}
	v.LogoURL, v.BackgroundURL = "", ""
	if r.logo != nil {
		v.Logo = fmt.Sprintf("%s, %d octets, sha256 %s", r.logoType, len(r.logo), digest(r.logo)[:16])
	}
	if r.bg != nil {
		v.Background = fmt.Sprintf("%s, %d octets, sha256 %s", r.backType, len(r.bg), digest(r.bg)[:16])
	}
	return v
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func (s *Service) load(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, lock bool) (row, error) {
	var r row
	sql := `SELECT display_name, primary_color, background_color, welcome_text, help_text, footer, links,
       logo, logo_type, background, background_type, updated_at, updated_by FROM branding`
	if lock {
		sql += ` FOR UPDATE`
	}
	err := q.QueryRow(ctx, sql).Scan(&r.b.DisplayName, &r.b.PrimaryColor, &r.b.BackgroundColor, &r.b.WelcomeText,
		&r.b.HelpText, &r.b.Footer, &r.b.Links, &r.logo, &r.logoType, &r.bg, &r.backType, &r.b.UpdatedAt, &r.b.UpdatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		r.b.Links = []Link{}
		return r, nil
	}
	if err != nil {
		return row{}, fmt.Errorf("load branding: %w", err)
	}
	if r.b.Links == nil {
		r.b.Links = []Link{}
	}
	return r, nil
}

func (r row) public() Branding {
	b := r.b
	if r.logo != nil {
		b.LogoURL = "/api/v1/branding/logo?v=" + digest(r.logo)[:12]
	}
	if r.bg != nil {
		b.BackgroundURL = "/api/v1/branding/background?v=" + digest(r.bg)[:12]
	}
	return b
}

// Get returns the branding (defaults when never set).
func (s *Service) Get(ctx context.Context) (Branding, error) {
	r, err := s.load(ctx, s.pool, false)
	if err != nil {
		return Branding{}, err
	}
	return r.public(), nil
}

// Image returns the logo or the background.
func (s *Service) Image(ctx context.Context, kind string) (Image, error) {
	var col string
	switch kind {
	case ImageLogo:
		col = "logo, logo_type"
	case ImageBackground:
		col = "background, background_type"
	default:
		return Image{}, ErrNoImage
	}
	var img Image
	err := s.pool.QueryRow(ctx, `SELECT `+col+` FROM branding`).Scan(&img.Data, &img.Type)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && img.Data == nil) {
		return Image{}, ErrNoImage
	}
	if err != nil {
		return Image{}, fmt.Errorf("load branding image: %w", err)
	}
	img.ETag = digest(img.Data)
	return img, nil
}

// Update changes the branding, with an audit entry.
func (s *Service) Update(ctx context.Context, in Input) (Branding, error) {
	var after row
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO branding (id) VALUES (true) ON CONFLICT DO NOTHING`); err != nil {
			return fmt.Errorf("create branding: %w", err)
		}
		before, err := s.load(ctx, tx, true)
		if err != nil {
			return err
		}
		next, err := apply(before, in)
		if err != nil {
			return err
		}
		next.b.UpdatedBy = audit.ActorFrom(ctx).Name
		if err := tx.QueryRow(ctx, `
UPDATE branding SET display_name = $1, primary_color = $2, background_color = $3, welcome_text = $4, help_text = $5,
       footer = $6, links = $7, logo = $8, logo_type = $9, background = $10, background_type = $11,
       updated_at = now(), updated_by = $12
RETURNING updated_at`, next.b.DisplayName, next.b.PrimaryColor, next.b.BackgroundColor, next.b.WelcomeText, next.b.HelpText,
			next.b.Footer, next.b.Links, next.logo, next.logoType, next.bg, next.backType, next.b.UpdatedBy).Scan(&next.b.UpdatedAt); err != nil {
			return fmt.Errorf("update branding: %w", err)
		}
		after = next
		return audit.Record(ctx, tx, audit.Entry{
			Action: "branding.update", TargetType: "branding", TargetID: "branding", TargetName: "Personnalisation",
			Before: before.auditView(), After: after.auditView(),
		})
	})
	if err != nil {
		return Branding{}, err //nolint:wrapcheck // wrapped above.
	}
	return after.public(), nil
}

var hexColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// apply validates in and applies it to r.
func apply(r row, in Input) (row, error) {
	fe := FieldErrors{}
	text := func(field string, v *string, maxLen int, multiline bool, dst *string) {
		if v == nil {
			return
		}
		t := strings.TrimSpace(strings.ReplaceAll(*v, "\r\n", "\n"))
		switch {
		case !utf8.ValidString(t) || hasControl(t, multiline):
			fe[field] = "invalid"
		case utf8.RuneCountInString(t) > maxLen:
			fe[field] = "too_long"
		default:
			*dst = t
		}
	}
	text("display_name", in.DisplayName, maxName, false, &r.b.DisplayName)
	text("welcome_text", in.WelcomeText, maxWelcome, true, &r.b.WelcomeText)
	text("help_text", in.HelpText, maxHelp, true, &r.b.HelpText)
	text("footer", in.Footer, maxFooter, true, &r.b.Footer)
	color := func(field string, v *string, dst *string, needContrast bool) {
		if v == nil {
			return
		}
		c := strings.ToLower(strings.TrimSpace(*v))
		switch {
		case c == "":
		case !hexColor.MatchString(c):
			fe[field] = "invalid"
			return
		case needContrast && contrast(c, "#ffffff") < minContrast:
			fe[field] = "low_contrast"
			return
		}
		*dst = c
	}
	color("primary_color", in.PrimaryColor, &r.b.PrimaryColor, true)
	color("background_color", in.BackgroundColor, &r.b.BackgroundColor, false)
	if in.Links != nil {
		if links, code := cleanLinks(*in.Links); code != "" {
			fe["links"] = code
		} else {
			r.b.Links = links
		}
	}
	if in.Logo != nil {
		data, typ, code := parseImage(*in.Logo, MaxLogoBytes, true)
		if code != "" {
			fe["logo"] = code
		} else {
			r.logo, r.logoType = data, typ
		}
	}
	if in.Background != nil {
		data, typ, code := parseImage(*in.Background, MaxBackgroundBytes, false)
		if code != "" {
			fe["background"] = code
		} else {
			r.bg, r.backType = data, typ
		}
	}
	if len(fe) > 0 {
		return row{}, fe
	}
	return r, nil
}

func hasControl(s string, multiline bool) bool {
	for _, c := range s {
		if c == '\n' && multiline {
			continue
		}
		if unicode.IsControl(c) {
			return true
		}
	}
	return false
}

func cleanLinks(in []Link) ([]Link, string) {
	if len(in) > maxLinks {
		return nil, "too_many"
	}
	out := []Link{}
	for _, l := range in {
		l.Label, l.URL = strings.TrimSpace(l.Label), strings.TrimSpace(l.URL)
		if l.Label == "" || l.URL == "" || hasControl(l.Label, false) {
			return nil, "invalid"
		}
		if utf8.RuneCountInString(l.Label) > maxLinkLabel {
			return nil, "too_long"
		}
		u, err := url.Parse(l.URL)
		if err != nil || hasControl(l.URL, false) {
			return nil, "invalid_url"
		}
		switch {
		case u.Scheme == "https" && u.Host != "":
		case u.Scheme == "mailto" && strings.Contains(u.Opaque, "@"):
		default:
			return nil, "invalid_url"
		}
		out = append(out, l)
	}
	return out, ""
}

// parseImage decodes a data URL; "" removes the image (nil data).
func parseImage(v string, maxBytes int, svgOK bool) ([]byte, string, string) {
	if v == "" {
		return nil, "", ""
	}
	meta, payload, ok := strings.Cut(v, ",")
	typ, enc, _ := strings.Cut(strings.TrimPrefix(meta, "data:"), ";")
	if !ok || !strings.HasPrefix(meta, "data:") || enc != "base64" {
		return nil, "", "invalid"
	}
	if base64.StdEncoding.DecodedLen(len(payload)) > maxBytes+3 {
		return nil, "", "too_large"
	}
	data, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(data) == 0 {
		return nil, "", "invalid"
	}
	if len(data) > maxBytes {
		return nil, "", "too_large"
	}
	switch typ {
	case "image/png", "image/jpeg", "image/webp":
		if http.DetectContentType(data) != typ {
			return nil, "", "invalid"
		}
	case "image/svg+xml":
		if !svgOK {
			return nil, "", "unsupported_type"
		}
		if !safeSVG(data) {
			return nil, "", "unsafe_svg"
		}
	default:
		return nil, "", "unsupported_type"
	}
	return data, typ, ""
}

// safeSVG accepts an SVG without scripts, event handlers, embedded HTML
// or references outside the document (served with a sandbox policy too).
func safeSVG(data []byte) bool {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	root := true
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return !root
		}
		if err != nil {
			return false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			if root && name != "svg" {
				return false
			}
			root = false
			switch name {
			case "script", "foreignobject", "iframe", "embed", "object", "use", "image", "a", "animate", "set", "handler", "listener":
				return false
			}
			for _, a := range t.Attr {
				an := strings.ToLower(a.Name.Local)
				val := strings.ToLower(strings.TrimSpace(a.Value))
				if strings.HasPrefix(an, "on") {
					return false
				}
				if (an == "href" || strings.HasSuffix(an, ":href")) && !strings.HasPrefix(val, "#") {
					return false
				}
				if strings.Contains(val, "javascript:") || strings.Contains(val, "url(http") || strings.Contains(val, "url(//") {
					return false
				}
			}
		case xml.Directive:
			// <!DOCTYPE …> with entities.
			return false
		case xml.ProcInst:
			if strings.ToLower(t.Target) != "xml" {
				return false
			}
		case xml.CharData:
			low := strings.ToLower(string(t))
			if strings.Contains(low, "@import") || strings.Contains(low, "javascript:") || strings.Contains(low, "url(http") {
				return false
			}
		}
	}
}

// contrast is the WCAG contrast ratio of two "#rrggbb" colours.
func contrast(a, b string) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

func luminance(c string) float64 {
	ch := func(i int) float64 {
		v, _ := strconv.ParseUint(c[i:i+2], 16, 8)
		x := float64(v) / 255
		if x <= 0.03928 {
			return x / 12.92
		}
		return math.Pow((x+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(1) + 0.7152*ch(3) + 0.0722*ch(5)
}
