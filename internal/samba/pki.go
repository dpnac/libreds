package samba

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/go-ldap/ldap/v3"

	"github.com/dpnac/libreds/internal/directory"
)

// The certificate authorities of a forest live in the configuration
// partition, under CN=Public Key Services: domain members trust the roots
// of "Certification Authorities", accept for logon the issuers of
// "NTAuthCertificates", find intermediate certificates in "AIA" and
// revocation lists in "CDP" (the LDAP URLs of the certificates).

func (d *Directory) pkiDN() string {
	return "CN=Public Key Services,CN=Services,CN=Configuration," + d.base
}

// emptyList fills the mandatory revocation attributes of a
// certificationAuthority object, as Windows does.
var emptyList = []string{"\x00"}

// PublishCertificationAuthority publishes a root authority (DER) as
// trusted by the domain members (Certification Authorities), for logon
// (NTAuthCertificates, other authorities kept) and in AIA. name is the
// objects' name (the authority's common name).
func (d *Directory) PublishCertificationAuthority(ctx context.Context, name string, der []byte) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	base := d.pkiDN()
	for _, dn := range []string{
		"CN=" + ldap.EscapeDN(name) + ",CN=Certification Authorities," + base,
		"CN=" + ldap.EscapeDN(name) + ",CN=AIA," + base,
		"CN=NTAuthCertificates," + base,
	} {
		if err := ensureCACertificate(c, dn, der); err != nil {
			return fmt.Errorf("publish %s: %w", dn, err)
		}
	}
	return nil
}

// ensureCACertificate creates a certificationAuthority object or adds der
// to its cACertificate values.
func ensureCACertificate(c *ldap.Conn, dn string, der []byte) error {
	es, err := search(c, dn, ldap.ScopeBaseObject, "(objectClass=certificationAuthority)", []string{"cACertificate"})
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		return err
	}
	if len(es) == 0 {
		req := ldap.NewAddRequest(dn, nil)
		req.Attribute("objectClass", []string{"top", "certificationAuthority"})
		req.Attribute("cACertificate", []string{string(der)})
		req.Attribute("authorityRevocationList", emptyList)
		req.Attribute("certificateRevocationList", emptyList)
		return mapErr(c.Add(req))
	}
	for _, v := range es[0].GetRawAttributeValues("cACertificate") {
		if bytes.Equal(v, der) {
			return nil
		}
	}
	m := ldap.NewModifyRequest(dn, nil)
	m.Add("cACertificate", []string{string(der)})
	return mapErr(c.Modify(m))
}

// UnpublishNTAuth removes an authority from NTAuthCertificates: its
// certificates are no longer accepted for logon by Windows KDCs.
func (d *Directory) UnpublishNTAuth(ctx context.Context, der []byte) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	dn := "CN=NTAuthCertificates," + d.pkiDN()
	es, err := search(c, dn, ldap.ScopeBaseObject, "(objectClass=*)", []string{"cACertificate"})
	if errors.Is(err, directory.ErrNotFound) || (err == nil && len(es) == 0) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, v := range es[0].GetRawAttributeValues("cACertificate") {
		if bytes.Equal(v, der) {
			m := ldap.NewModifyRequest(dn, nil)
			m.Delete("cACertificate", []string{string(der)})
			return mapErr(c.Modify(m))
		}
	}
	return nil
}

// PublishRevocationList writes a CRL (DER) in CN=<name>,CN=<folder>,CN=CDP,
// the object of the certificates' LDAP CDP URL.
func (d *Directory) PublishRevocationList(ctx context.Context, folder, name string, der []byte) error {
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	parent := "CN=" + ldap.EscapeDN(folder) + ",CN=CDP," + d.pkiDN()
	es, err := search(c, parent, ldap.ScopeBaseObject, "(objectClass=*)", []string{"cn"})
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		return err
	}
	if len(es) == 0 {
		req := ldap.NewAddRequest(parent, nil)
		req.Attribute("objectClass", []string{"top", "container"})
		if err := mapErr(c.Add(req)); err != nil && !errors.Is(err, directory.ErrExists) {
			return fmt.Errorf("create %s: %w", parent, err)
		}
	}
	dn := "CN=" + ldap.EscapeDN(name) + "," + parent
	es, err = search(c, dn, ldap.ScopeBaseObject, "(objectClass=cRLDistributionPoint)", []string{"certificateRevocationList"})
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		return err
	}
	if len(es) == 0 {
		req := ldap.NewAddRequest(dn, nil)
		req.Attribute("objectClass", []string{"top", "cRLDistributionPoint"})
		req.Attribute("certificateRevocationList", []string{string(der)})
		return mapErr(c.Add(req))
	}
	if bytes.Equal(es[0].GetRawAttributeValue("certificateRevocationList"), der) {
		return nil
	}
	m := ldap.NewModifyRequest(dn, nil)
	m.Replace("certificateRevocationList", []string{string(der)})
	return mapErr(c.Modify(m))
}
