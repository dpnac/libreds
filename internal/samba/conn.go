// Package samba is the Samba AD connector: it manages users, groups and
// organisational units over LDAPS (go-ldap). Operations LDAP does not cover
// (provision, join, DNS) go through the libreds-dc companion instead.
package samba

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/dpnac/libreds/internal/directory"
)

// Server is one domain controller.
type Server struct {
	// Hostname is the controller's short host name (dc1); its FQDN,
	// hostname.domain, is checked against the LDAPS certificate.
	Hostname string
	// Address is the IP address or name to dial.
	Address string
}

// Config configures a Directory.
type Config struct {
	// Domain is the AD DNS domain, e.g. entreprise.lan.
	Domain string
	// Servers are tried in order (primary first).
	Servers []Server
	// BindUser is a sAMAccountName or UPN; BindPassword its password.
	BindUser     string
	BindPassword string
	// RootCAs verifies the controllers' LDAPS certificates. Nil uses the
	// system pool.
	RootCAs *x509.CertPool
	// Port defaults to 636.
	Port    int
	Timeout time.Duration
}

// Directory implements directory.Directory against Samba AD.
type Directory struct {
	cfg  Config
	base string
}

var _ directory.Directory = (*Directory)(nil)

// New returns a Directory. It does not connect.
func New(cfg Config) (*Directory, error) {
	cfg.Domain = strings.ToLower(strings.TrimSuffix(cfg.Domain, "."))
	if cfg.Domain == "" || len(cfg.Servers) == 0 {
		return nil, errors.New("samba: domain and at least one server are required")
	}
	if cfg.Port == 0 {
		cfg.Port = 636
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &Directory{cfg: cfg, base: DomainDN(cfg.Domain)}, nil
}

// DomainDN turns entreprise.lan into DC=entreprise,DC=lan.
func DomainDN(domain string) string {
	labels := strings.Split(strings.ToLower(domain), ".")
	for i, l := range labels {
		labels[i] = "DC=" + ldap.EscapeDN(l)
	}
	return strings.Join(labels, ",")
}

// BaseDN implements directory.Directory.
func (d *Directory) BaseDN() string { return d.base }

// UsersOU is the parent of user OUs.
func (d *Directory) UsersOU() string { return "OU=Utilisateurs," + d.base }

// GroupsOU holds the groups created by LibreDS.
func (d *Directory) GroupsOU() string { return "OU=Groupes," + d.base }

// conn opens an authenticated LDAPS connection to the first reachable
// controller.
func (d *Directory) conn(ctx context.Context) (*ldap.Conn, error) {
	var errs []error
	for _, s := range d.cfg.Servers {
		c, err := d.dial(ctx, s)
		if err == nil {
			return c, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", s.Hostname, err))
		var le *ldap.Error
		if errors.As(err, &le) && le.ResultCode == ldap.LDAPResultInvalidCredentials {
			break // same account everywhere: no point trying the others
		}
	}
	return nil, fmt.Errorf("%w: %w", directory.ErrUnavailable, errors.Join(errs...))
}

func (d *Directory) dial(ctx context.Context, s Server) (*ldap.Conn, error) {
	c, err := d.dialTLS(ctx, s)
	if err != nil {
		return nil, err
	}
	user := d.cfg.BindUser
	if !strings.Contains(user, "@") && !strings.Contains(user, "=") {
		user += "@" + d.cfg.Domain
	}
	if err := c.Bind(user, d.cfg.BindPassword); err != nil {
		c.Close()
		return nil, fmt.Errorf("bind: %w", err)
	}
	return c, nil
}

// dialTLS opens an LDAPS connection to s, not yet bound.
func (d *Directory) dialTLS(ctx context.Context, s Server) (*ldap.Conn, error) {
	dialer := &net.Dialer{Timeout: d.cfg.Timeout}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < d.cfg.Timeout {
		dialer.Deadline = dl
	}
	fqdn := strings.ToLower(s.Hostname) + "." + d.cfg.Domain
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: fqdn,
		// Verification happens in VerifyConnection: Samba's generated
		// certificates name the host in the CN only, which crypto/tls
		// no longer accepts.
		InsecureSkipVerify: true, //nolint:gosec // verified below
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyCert(cs, d.cfg.RootCAs, fqdn)
		},
	}
	addr := net.JoinHostPort(s.Address, fmt.Sprint(d.cfg.Port))
	c, err := ldap.DialURL("ldaps://"+addr, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	c.SetTimeout(d.cfg.Timeout)
	return c, nil
}

// verifyCert checks the chain against roots, then the host name against
// the SANs, or the CN when the certificate has no SAN at all.
func verifyCert(cs tls.ConnectionState, roots *x509.CertPool, fqdn string) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no server certificate")
	}
	leaf := cs.PeerCertificates[0]
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("verify certificate: %w", err)
	}
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		if strings.EqualFold(leaf.Subject.CommonName, fqdn) {
			return nil
		}
		return fmt.Errorf("certificate is for %q, not %q", leaf.Subject.CommonName, fqdn)
	}
	if err := leaf.VerifyHostname(fqdn); err != nil {
		return fmt.Errorf("verify certificate: %w", err)
	}
	return nil
}

// Ping checks that a controller accepts the configured credentials.
func (d *Directory) Ping(ctx context.Context) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	if err := c.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	return nil
}

// search runs a paged subtree (or other scope) search.
func search(c *ldap.Conn, base string, scope int, filter string, attrs []string) ([]*ldap.Entry, error) {
	req := ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 0, 0, false, filter, attrs, nil)
	res, err := c.SearchWithPaging(req, 500)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, directory.ErrNotFound
		}
		return nil, fmt.Errorf("ldap search: %w", err)
	}
	return res.Entries, nil
}

// mapErr turns LDAP result codes into directory errors.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	var le *ldap.Error
	if !errors.As(err, &le) {
		return err
	}
	switch le.ResultCode {
	case ldap.LDAPResultEntryAlreadyExists:
		return fmt.Errorf("%w: %w", directory.ErrExists, err)
	case ldap.LDAPResultNoSuchObject:
		return fmt.Errorf("%w: %w", directory.ErrNotFound, err)
	case ldap.LDAPResultNotAllowedOnNonLeaf:
		return fmt.Errorf("%w: %w", directory.ErrNotEmpty, err)
	case ldap.LDAPResultConstraintViolation, ldap.LDAPResultUnwillingToPerform:
		// 0000052D: the password does not meet the domain policy.
		if strings.Contains(le.Err.Error(), "0000052D") || strings.Contains(strings.ToLower(le.Err.Error()), "password") {
			return fmt.Errorf("%w: %w", directory.ErrPasswordPolicy, err)
		}
	}
	return err
}

// parentDN returns the DN without its first RDN.
func parentDN(dn string) string {
	p, err := ldap.ParseDN(dn)
	if err != nil || len(p.RDNs) < 2 {
		return ""
	}
	return dnString(p.RDNs[1:])
}

// rdnString formats an RDN keeping its attribute type as written.
func rdnString(r *ldap.RelativeDN) string {
	as := make([]string, len(r.Attributes))
	for i, a := range r.Attributes {
		as[i] = a.Type + "=" + ldap.EscapeDN(a.Value)
	}
	return strings.Join(as, "+")
}

func dnString(rdns []*ldap.RelativeDN) string {
	parts := make([]string, len(rdns))
	for i, r := range rdns {
		parts[i] = rdnString(r)
	}
	return strings.Join(parts, ",")
}

// sameDN compares DNs case-insensitively.
func sameDN(a, b string) bool {
	da, err1 := ldap.ParseDN(a)
	db, err2 := ldap.ParseDN(b)
	if err1 != nil || err2 != nil {
		return strings.EqualFold(a, b)
	}
	return da.EqualFold(db)
}

// under reports whether dn is base or below it.
func under(dn, base string) bool {
	d, err1 := ldap.ParseDN(dn)
	b, err2 := ldap.ParseDN(base)
	if err1 != nil || err2 != nil {
		return false
	}
	return b.AncestorOfFold(d) || b.EqualFold(d)
}

// EnsureUPNSuffix registers suffix as an alternative UPN suffix of the
// forest (uPNSuffixes on CN=Partitions), so that accounts can sign in as
// login@suffix from Windows as well. The AD domain itself needs no entry.
func (d *Directory) EnsureUPNSuffix(ctx context.Context, suffix string) error {
	suffix = strings.ToLower(strings.TrimSpace(suffix))
	if suffix == "" || strings.EqualFold(suffix, d.cfg.Domain) {
		return nil
	}
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	dn := "CN=Partitions,CN=Configuration," + d.base
	es, err := search(c, dn, ldap.ScopeBaseObject, "(objectClass=*)", []string{"uPNSuffixes"})
	if err != nil {
		return err
	}
	if len(es) == 1 {
		for _, v := range es[0].GetAttributeValues("uPNSuffixes") {
			if strings.EqualFold(v, suffix) {
				return nil
			}
		}
	}
	m := ldap.NewModifyRequest(dn, nil)
	m.Add("uPNSuffixes", []string{suffix})
	return mapErr(c.Modify(m))
}
