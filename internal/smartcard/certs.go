package smartcard

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: key identifiers (RFC 5280 4.2.1.2), not a signature.
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"
)

// Object identifiers.
var (
	oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
	// Microsoft: UPN in subjectAltName, smart card logon, SID (strong
	// mapping of KB5014754).
	oidMSUPN            = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	oidSmartcardLogon   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}
	oidNTDSCASecurity   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2}
	oidNTDSObjectSID    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2, 1}
	oidPKINITKDC        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 5}
	oidPKINITSAN        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 2}
	minRSABits          = 2048
	maxRSABits          = 4096
	krbNTSrvInst        = 2
	smartcardLogonUsage = []asn1.ObjectIdentifier{oidSmartcardLogon}
)

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// configDN is the configuration partition of a domain.
func configDN(domain string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSuffix(domain, ".")), ".")
	return "CN=Configuration,DC=" + strings.Join(parts, ",DC=")
}

// PKIServicesDN is "CN=Public Key Services" of the domain.
func PKIServicesDN(domain string) string {
	return "CN=Public Key Services,CN=Services," + configDN(domain)
}

// CDPDN is the directory object holding the revocation list.
func CDPDN(domain string) string {
	return "CN=" + CAName + ",CN=LibreDS,CN=CDP," + PKIServicesDN(domain)
}

// AIADN is the directory object holding the authority's certificate.
func AIADN(domain string) string { return "CN=" + CAName + ",CN=AIA," + PKIServicesDN(domain) }

// crlURL and caURL are the LDAP URLs written in the certificates (the
// Windows way: domain members read them from any controller).
func crlURL(domain string) string {
	return "ldap:///" + CDPDN(domain) + "?certificateRevocationList?base?objectClass=cRLDistributionPoint"
}

func caURL(domain string) string {
	return "ldap:///" + AIADN(domain) + "?cACertificate?base?objectClass=certificationAuthority"
}

// otherName is a GeneralName of type otherName ([0] IMPLICIT).
type otherName struct {
	TypeID asn1.ObjectIdentifier
	Value  asn1.RawValue `asn1:"tag:0,explicit"`
}

func otherNameValue(typeID asn1.ObjectIdentifier, inner []byte) (asn1.RawValue, error) {
	// The value is [0] EXPLICIT: wrapped here, Marshal writes FullBytes
	// as they are.
	b, err := asn1.Marshal(struct {
		TypeID asn1.ObjectIdentifier
		Value  asn1.RawValue
	}{typeID, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}})
	if err != nil {
		return asn1.RawValue{}, fmt.Errorf("otherName: %w", err)
	}
	// Re-tag the SEQUENCE as [0] IMPLICIT, constructed.
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(b, &seq); err != nil {
		return asn1.RawValue{}, fmt.Errorf("otherName: %w", err)
	}
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: seq.Bytes}, nil
}

func dnsName(name string) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(name)}
}

func generalNames(names ...asn1.RawValue) ([]byte, error) {
	b, err := asn1.Marshal(names)
	if err != nil {
		return nil, fmt.Errorf("subjectAltName: %w", err)
	}
	return b, nil
}

// upnSAN is a subjectAltName with the UPN (UTF8String).
func upnSAN(upn string) ([]byte, error) {
	inner, err := asn1.MarshalWithParams(upn, "utf8")
	if err != nil {
		return nil, fmt.Errorf("UPN: %w", err)
	}
	on, err := otherNameValue(oidMSUPN, inner)
	if err != nil {
		return nil, err
	}
	return generalNames(on)
}

// sidExtension is szOID_NTDS_CA_SECURITY_EXT: the account's SID, checked
// by the KDCs that enforce strong certificate mapping.
func sidExtension(sid string) ([]byte, error) {
	inner, err := asn1.Marshal([]byte(sid))
	if err != nil {
		return nil, fmt.Errorf("SID: %w", err)
	}
	on, err := otherNameValue(oidNTDSObjectSID, inner)
	if err != nil {
		return nil, err
	}
	return generalNames(on)
}

// krb5PrincipalName (RFC 4556 3.2.2).
type krb5PrincipalName struct {
	Realm         string        `asn1:"generalstring,explicit,tag:0"`
	PrincipalName principalName `asn1:"explicit,tag:1"`
}

type principalName struct {
	NameType   int      `asn1:"explicit,tag:0"`
	NameString []string `asn1:"generalstring,explicit,tag:1"`
}

// kdcSAN names the controller and the KDC principal krbtgt/REALM@REALM.
func kdcSAN(fqdn, domain string) ([]byte, error) {
	realm := strings.ToUpper(strings.TrimSuffix(domain, "."))
	inner, err := asn1.Marshal(krb5PrincipalName{Realm: realm,
		PrincipalName: principalName{NameType: krbNTSrvInst, NameString: []string{"krbtgt", realm}}})
	if err != nil {
		return nil, fmt.Errorf("KDC principal: %w", err)
	}
	on, err := otherNameValue(oidPKINITSAN, inner)
	if err != nil {
		return nil, err
	}
	return generalNames(dnsName(strings.ToLower(fqdn)), dnsName(strings.ToLower(domain)), on)
}

// checkKey accepts RSA keys of 2048 to 4096 bits: what PIV keys make and
// what every KDC (Samba's Heimdal included) verifies.
func checkKey(pub any) error {
	k, ok := pub.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: RSA key expected", ErrBadRequest)
	}
	if n := k.N.BitLen(); n < minRSABits || n > maxRSABits {
		return fmt.Errorf("%w: RSA key of %d bits", ErrBadRequest, n)
	}
	return nil
}

// ParseRequest reads a PEM or DER certificate request and checks its
// signature (proof that the card holds the private key) and its key.
func ParseRequest(data []byte) (*x509.CertificateRequest, error) {
	if b, _ := pem.Decode(data); b != nil {
		if b.Type != "CERTIFICATE REQUEST" && b.Type != "NEW CERTIFICATE REQUEST" {
			return nil, ErrBadRequest
		}
		data = b.Bytes
	}
	csr, err := x509.ParseCertificateRequest(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadRequest, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadRequest, err)
	}
	if err := checkKey(csr.PublicKey); err != nil {
		return nil, err
	}
	return csr, nil
}

func keyID(pub any) []byte {
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(b, &spki); err != nil {
		return nil
	}
	h := sha1.Sum(spki.Key.Bytes) //nolint:gosec // G401: key identifier, method 1 of RFC 5280.
	return h[:]
}

// UserCertRequest is what a logon certificate is made of.
type UserCertRequest struct {
	Login       string
	UPN         string
	SID         string
	DisplayName string
	Domain      string
	// Mail goes in a file's certificate, for S/MIME.
	Mail string
	// File: a certificate file (.p12), see fileTemplate.
	File      bool
	PublicKey any
	Validity  time.Duration
}

// userTemplate is the logon certificate: smart card logon and client
// authentication, the UPN in the subjectAltName, the SID extension, and
// the directory URLs of the revocation list and of the authority.
func userTemplate(r UserCertRequest, now time.Time, caNotAfter time.Time) (*x509.Certificate, error) {
	if r.File {
		return fileTemplate(r, now, caNotAfter)
	}
	if r.UPN == "" || !utf8.ValidString(r.UPN) || !strings.Contains(r.UPN, "@") {
		return nil, ErrAccount
	}
	san, err := upnSAN(r.UPN)
	if err != nil {
		return nil, err
	}
	exts := []pkix.Extension{{Id: oidSubjectAltName, Value: san}}
	if r.SID != "" {
		sidExt, err := sidExtension(r.SID)
		if err != nil {
			return nil, err
		}
		exts = append(exts, pkix.Extension{Id: oidNTDSCASecurity, Value: sidExt})
	}
	cn := r.DisplayName
	if cn == "" {
		cn = r.Login
	}
	notAfter := now.Add(r.Validity)
	if notAfter.After(caNotAfter) {
		notAfter = caNotAfter
	}
	return &x509.Certificate{
		SerialNumber:          newSerial(),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		UnknownExtKeyUsage:    smartcardLogonUsage,
		BasicConstraintsValid: true,
		SubjectKeyId:          keyID(r.PublicKey),
		CRLDistributionPoints: []string{crlURL(r.Domain)},
		IssuingCertificateURL: []string{caURL(r.Domain)},
		ExtraExtensions:       exts,
	}, nil
}

// fileTemplate is the certificate of a file (.p12): client authentication
// (single sign-on, EAP-TLS) and, with an e-mail address, S/MIME. It holds
// neither the UPN nor the SID nor the smart card logon usage, so that no
// KDC maps it to the account (PKINIT): a copied file opens no session.
// The card's database entry names the account.
func fileTemplate(r UserCertRequest, now time.Time, caNotAfter time.Time) (*x509.Certificate, error) {
	cn := r.DisplayName
	if cn == "" {
		cn = r.Login
	}
	if cn == "" {
		return nil, ErrAccount
	}
	validity := min(r.Validity, FileMaxValidity)
	notAfter := now.Add(validity)
	if notAfter.After(caNotAfter) {
		notAfter = caNotAfter
	}
	usage := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	var emails []string
	if m, err := mail.ParseAddress(r.Mail); err == nil && m.Address == r.Mail && utf8.ValidString(r.Mail) {
		emails = []string{r.Mail}
		usage = append(usage, x509.ExtKeyUsageEmailProtection)
	}
	return &x509.Certificate{
		SerialNumber:          newSerial(),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           usage,
		EmailAddresses:        emails,
		BasicConstraintsValid: true,
		SubjectKeyId:          keyID(r.PublicKey),
		CRLDistributionPoints: []string{crlURL(r.Domain)},
		IssuingCertificateURL: []string{caURL(r.Domain)},
	}, nil
}

// kdcTemplate is the KDC certificate of a controller (the "Kerberos
// Authentication" profile of Windows): KDC authentication, server and
// client authentication, smart card logon.
func kdcTemplate(fqdn, domain string, pub any, now time.Time, caNotAfter time.Time) (*x509.Certificate, error) {
	san, err := kdcSAN(fqdn, domain)
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(KDCValidity)
	if notAfter.After(caNotAfter) {
		notAfter = caNotAfter
	}
	return &x509.Certificate{
		SerialNumber:          newSerial(),
		Subject:               pkix.Name{CommonName: strings.ToLower(fqdn)},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidPKINITKDC, oidSmartcardLogon},
		BasicConstraintsValid: true,
		SubjectKeyId:          keyID(pub),
		CRLDistributionPoints: []string{crlURL(domain)},
		IssuingCertificateURL: []string{caURL(domain)},
		ExtraExtensions:       []pkix.Extension{{Id: oidSubjectAltName, Value: san}},
	}, nil
}

func sign(tmpl, ca *x509.Certificate, pub any, key any) ([]byte, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, key)
	if err != nil {
		return nil, fmt.Errorf("sign certificate: %w", err)
	}
	return der, nil
}

// CertUPN returns the UPN of a logon certificate ("" if none).
func CertUPN(c *x509.Certificate) string {
	for _, e := range c.Extensions {
		if !e.Id.Equal(oidSubjectAltName) {
			continue
		}
		var names []asn1.RawValue
		if _, err := asn1.Unmarshal(e.Value, &names); err != nil {
			return ""
		}
		for _, n := range names {
			if n.Class != asn1.ClassContextSpecific || n.Tag != 0 {
				continue
			}
			var on otherName
			if _, err := asn1.UnmarshalWithParams(n.FullBytes, &on, "tag:0"); err != nil || !on.TypeID.Equal(oidMSUPN) {
				continue
			}
			var upn string
			if _, err := asn1.UnmarshalWithParams(on.Value.FullBytes, &upn, "utf8"); err == nil {
				return upn
			}
			if _, err := asn1.UnmarshalWithParams(on.Value.Bytes, &upn, "utf8"); err == nil {
				return upn
			}
		}
	}
	return ""
}

func parsePEMCert(s string) (*x509.Certificate, error) {
	b, _ := pem.Decode([]byte(s))
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, ErrBadRequest
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	return c, nil
}
