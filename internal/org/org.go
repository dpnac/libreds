// Package org holds the organisation settings entered in the setup wizard:
// names and domains, the login format for new accounts and the planned
// domain controllers.
package org

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"golang.org/x/text/unicode/norm"

	"github.com/dpnac/libreds/internal/db"
)

// Organization is the single organisation of the instance.
type Organization struct {
	Name        string    `json:"name"`
	ADDomain    string    `json:"ad_domain"`
	MailDomain  string    `json:"mail_domain"`
	NetBIOSName string    `json:"netbios_name"`
	Realm       string    `json:"realm"`
	LoginFormat string    `json:"login_format"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// AuditView is the organisation as recorded in audit before/after.
func (o Organization) AuditView() map[string]any {
	return map[string]any{
		"name": o.Name, "ad_domain": o.ADDomain, "mail_domain": o.MailDomain,
		"netbios_name": o.NetBIOSName, "login_format": o.LoginFormat,
	}
}

// Controller roles.
const (
	RolePrimary = "primary"
	RoleReplica = "replica"
)

// DomainController is a controller entered in the wizard. Its status stays
// "planned" until the directory connector provisions it.
type DomainController struct {
	Role     string `json:"role"`
	Hostname string `json:"hostname"`
	Address  string `json:"address"`
	Status   string `json:"status"`
}

// LoginFormats lists the supported login formats, in display order.
var LoginFormats = []string{"p.nom", "pnom", "prenom.nom", "prenom_nom", "prenom-nom", "prenom", "nom.prenom", "nom.p", "nomp"}

// DefaultLoginFormat is used when none is chosen.
const DefaultLoginFormat = "p.nom"

// ValidLoginFormat reports whether f is a supported login format.
func ValidLoginFormat(f string) bool {
	for _, v := range LoginFormats {
		if v == f {
			return true
		}
	}
	return false
}

// Slug lowercases s, strips accents and keeps only a-z and 0-9.
func Slug(s string) string {
	var b strings.Builder
	for _, r := range norm.NFD.String(s) {
		r = unicode.ToLower(r)
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// FormatLogin builds a login from a given name and a family name.
func FormatLogin(format, given, family string) string {
	f, l := Slug(given), Slug(family)
	if f == "" && l == "" {
		return ""
	}
	p := first(f)
	switch format {
	case "pnom":
		return p + l
	case "prenom.nom":
		return f + "." + l
	case "prenom_nom":
		return f + "_" + l
	case "prenom-nom":
		return f + "-" + l
	case "prenom":
		return f
	case "nom.prenom":
		return l + "." + f
	case "nom.p":
		return l + "." + p
	case "nomp":
		return l + p
	default: // p.nom
		return p + "." + l
	}
}

func first(s string) string {
	if s == "" {
		return ""
	}
	return s[:1]
}

// MailAddress is the address every user receives: prenom.nom@mail_domain.
func MailAddress(given, family, mailDomain string) string {
	f, l := Slug(given), Slug(family)
	local := strings.Trim(f+"."+l, ".")
	if local == "" || mailDomain == "" {
		return ""
	}
	return local + "@" + mailDomain
}

// Realm is the Kerberos realm of an AD domain.
func Realm(adDomain string) string { return strings.ToUpper(adDomain) }

// NetBIOSName derives the NetBIOS domain name: first label, upper case,
// at most 15 characters.
func NetBIOSName(adDomain string) string {
	label, _, _ := strings.Cut(adDomain, ".")
	label = strings.ToUpper(label)
	if len(label) > 15 {
		label = strings.TrimRight(label[:15], "-")
	}
	return label
}

var (
	domainRe   = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)
	hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ValidHostname reports whether h is a valid short controller host name.
func ValidHostname(h string) bool { return hostnameRe.MatchString(h) }

// ControllerAddress parses a controller address: a global unicast IP
// without zone.
func ControllerAddress(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	return a, err == nil && a.IsGlobalUnicast() && a.Zone() == ""
}

// FieldErrors maps a JSON field name to a validation code.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return fmt.Sprintf("invalid fields: %v", map[string]string(f)) }

// Normalize trims and lowercases the editable fields and fills in the
// derived ones.
func (o *Organization) Normalize() {
	o.Name = strings.TrimSpace(o.Name)
	o.ADDomain = strings.ToLower(strings.TrimSpace(o.ADDomain))
	o.MailDomain = strings.ToLower(strings.TrimSpace(o.MailDomain))
	o.LoginFormat = strings.TrimSpace(o.LoginFormat)
	if o.LoginFormat == "" {
		o.LoginFormat = DefaultLoginFormat
	}
	o.NetBIOSName = NetBIOSName(o.ADDomain)
	o.Realm = Realm(o.ADDomain)
}

// Validate checks a normalised organisation and its controllers. Field
// names follow the setup request.
func Validate(o Organization, dcs []DomainController) error {
	fe := FieldErrors{}
	if o.Name == "" || len(o.Name) > 128 {
		fe["organization.name"] = "invalid"
	}
	if !domainRe.MatchString(o.ADDomain) || len(o.ADDomain) > 253 {
		fe["organization.ad_domain"] = "invalid"
	}
	if !domainRe.MatchString(o.MailDomain) || len(o.MailDomain) > 253 {
		fe["organization.mail_domain"] = "invalid"
	}
	if !ValidLoginFormat(o.LoginFormat) {
		fe["organization.login_format"] = "invalid"
	}
	primaries, replicas := 0, 0
	hosts, addrs := map[string]bool{}, map[string]bool{}
	for i, dc := range dcs {
		field := fmt.Sprintf("controllers[%d]", i)
		switch dc.Role {
		case RolePrimary:
			primaries++
		case RoleReplica:
			replicas++
		default:
			fe[field+".role"] = "invalid"
		}
		if !ValidHostname(dc.Hostname) {
			fe[field+".hostname"] = "invalid"
		} else if hosts[dc.Hostname] {
			fe[field+".hostname"] = "duplicate"
		}
		hosts[dc.Hostname] = true
		if a, ok := ControllerAddress(dc.Address); !ok {
			fe[field+".address"] = "invalid"
		} else if addrs[a.String()] {
			fe[field+".address"] = "duplicate"
		} else {
			addrs[a.String()] = true
		}
	}
	if primaries != 1 || replicas > 1 {
		fe["controllers"] = "one_primary_at_most_one_replica"
	}
	if len(fe) > 0 {
		return fe
	}
	return nil
}

// NormalizeControllers lowercases hostnames and canonicalises addresses.
func NormalizeControllers(dcs []DomainController) []DomainController {
	out := make([]DomainController, len(dcs))
	for i, dc := range dcs {
		dc.Role = strings.TrimSpace(dc.Role)
		dc.Hostname = strings.ToLower(strings.TrimSpace(dc.Hostname))
		dc.Address = strings.TrimSpace(dc.Address)
		if a, err := netip.ParseAddr(dc.Address); err == nil {
			dc.Address = a.String()
		}
		dc.Status = "planned"
		out[i] = dc
	}
	return out
}

// ErrNotConfigured is returned by Get before the wizard has run.
var ErrNotConfigured = errors.New("organization not configured")

// Get returns the organisation.
func Get(ctx context.Context, q db.Querier) (Organization, error) {
	var o Organization
	err := q.QueryRow(ctx, `
SELECT name, ad_domain, mail_domain, netbios_name, login_format, updated_at FROM organization`).
		Scan(&o.Name, &o.ADDomain, &o.MailDomain, &o.NetBIOSName, &o.LoginFormat, &o.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Organization{}, ErrNotConfigured
	}
	if err != nil {
		return Organization{}, fmt.Errorf("load organization: %w", err)
	}
	o.Realm = Realm(o.ADDomain)
	return o, nil
}

// Controllers lists the domain controllers, primary first.
func Controllers(ctx context.Context, q db.Querier) ([]DomainController, error) {
	rows, err := q.Query(ctx, `
SELECT role, hostname, host(address), status FROM domain_controllers ORDER BY role <> 'primary', hostname`)
	if err != nil {
		return nil, fmt.Errorf("list domain controllers: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (DomainController, error) {
		var dc DomainController
		err := r.Scan(&dc.Role, &dc.Hostname, &dc.Address, &dc.Status)
		return dc, err //nolint:wrapcheck // wrapped below.
	})
	if err != nil {
		return nil, fmt.Errorf("scan domain controllers: %w", err)
	}
	return out, nil
}

// Create stores the organisation and its controllers. It is called once,
// by the setup wizard, inside the setup transaction.
func Create(ctx context.Context, q db.Querier, o Organization, dcs []DomainController) error {
	if _, err := q.Exec(ctx, `
INSERT INTO organization (name, ad_domain, mail_domain, netbios_name, login_format)
VALUES ($1, $2, $3, $4, $5)`, o.Name, o.ADDomain, o.MailDomain, o.NetBIOSName, o.LoginFormat); err != nil {
		return fmt.Errorf("store organization: %w", err)
	}
	for _, dc := range dcs {
		if _, err := q.Exec(ctx, `
INSERT INTO domain_controllers (role, hostname, address) VALUES ($1, $2, $3)`, dc.Role, dc.Hostname, dc.Address); err != nil {
			return fmt.Errorf("store domain controller %s: %w", dc.Hostname, err)
		}
	}
	return nil
}

// Update changes what can change after the setup: the name and the login
// format of new accounts. It returns the organisation before and after.
func Update(ctx context.Context, q db.Querier, name, loginFormat string) (before, after Organization, err error) {
	name, loginFormat = strings.TrimSpace(name), strings.TrimSpace(loginFormat)
	fe := FieldErrors{}
	if name == "" || len([]rune(name)) > 128 || strings.ContainsFunc(name, unicode.IsControl) {
		fe["name"] = "invalid"
	}
	if !ValidLoginFormat(loginFormat) {
		fe["login_format"] = "invalid"
	}
	if len(fe) > 0 {
		return Organization{}, Organization{}, fe
	}
	if before, err = Get(ctx, q); err != nil {
		return Organization{}, Organization{}, err
	}
	if _, err := q.Exec(ctx, `UPDATE organization SET name = $1, login_format = $2, updated_at = now()`, name, loginFormat); err != nil {
		return Organization{}, Organization{}, fmt.Errorf("update organization: %w", err)
	}
	after, err = Get(ctx, q)
	return before, after, err
}
