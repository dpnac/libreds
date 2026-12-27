package sso

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// KindSAML is a SAML 2.0 application: LibreDS is its identity provider.
const KindSAML = "saml"

// NameID sent to a SAML application.
const (
	NameIDEmail      = "email"
	NameIDPersistent = "persistent"
	NameIDLogin      = "login"
	NameIDUPN        = "upn"
)

// Names of the attributes sent to a SAML application.
const (
	AttributesBasic  = "basic"
	AttributesOID    = "oid"
	AttributesClaims = "claims"
)

// What LibreDS signs in a SAML response.
const (
	SigningBoth      = "both"
	SigningAssertion = "assertion"
	SigningResponse  = "response"
)

// Bindings of the single logout service of a SAML application.
const (
	BindingRedirect = "redirect"
	BindingPost     = "post"
)

// SAMLConfig is the SAML side of an application. Its assertion consumer
// service URLs are the client's RedirectURIs (HTTP-POST binding; the
// first one is the default).
type SAMLConfig struct {
	EntityID   string `json:"entity_id"`
	SLOURL     string `json:"slo_url"`
	SLOBinding string `json:"slo_binding"`
	// Certificate (PEM) of the application: it checks its signed
	// requests and logout messages, and encrypts the assertions.
	Certificate string `json:"certificate"`
	// CertificateSubject and CertificateExpires describe it.
	CertificateSubject string     `json:"certificate_subject,omitempty"`
	CertificateExpires *time.Time `json:"certificate_expires,omitempty"`
	NameID             string     `json:"name_id"`
	Attributes         string     `json:"attributes"`
	Signing            string     `json:"signing"`
	Encrypt            bool       `json:"encrypt"`
	SignedRequests     bool       `json:"signed_requests"`
}

// SAMLInput sets the SAML side of an application; nil fields are kept.
type SAMLInput struct {
	EntityID       *string `json:"entity_id"`
	SLOURL         *string `json:"slo_url"`
	SLOBinding     *string `json:"slo_binding"`
	Certificate    *string `json:"certificate"`
	NameID         *string `json:"name_id"`
	Attributes     *string `json:"attributes"`
	Signing        *string `json:"signing"`
	Encrypt        *bool   `json:"encrypt"`
	SignedRequests *bool   `json:"signed_requests"`
}

func defaultSAML() *SAMLConfig {
	return &SAMLConfig{SLOBinding: BindingRedirect, NameID: NameIDEmail, Attributes: AttributesBasic, Signing: SigningBoth}
}

// clean applies in to c and checks the result.
func (in *SAMLInput) clean(c *SAMLConfig, fe FieldErrors) {
	if in == nil {
		in = &SAMLInput{}
	}
	if in.EntityID != nil {
		v := strings.TrimSpace(*in.EntityID)
		if len(v) > 1024 || strings.IndexFunc(v, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }) >= 0 {
			fe["entity_id"] = "invalid"
		}
		c.EntityID = v
	}
	if c.EntityID == "" && fe["entity_id"] == "" {
		fe["entity_id"] = "required"
	}
	if in.SLOURL != nil {
		v := strings.TrimSpace(*in.SLOURL)
		if v != "" && (!CheckRedirectURI(v) || len(v) > 2048) {
			fe["slo_url"] = "invalid"
		}
		c.SLOURL = v
	}
	if in.SLOBinding != nil {
		switch *in.SLOBinding {
		case BindingRedirect, BindingPost:
			c.SLOBinding = *in.SLOBinding
		default:
			fe["slo_binding"] = "invalid"
		}
	}
	if in.Certificate != nil {
		v := strings.TrimSpace(*in.Certificate)
		if v != "" {
			cert, err := parseCertificate(v)
			if err != nil {
				fe["certificate"] = "invalid"
			} else {
				v = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
			}
		}
		c.Certificate = v
	}
	if in.NameID != nil {
		switch *in.NameID {
		case NameIDEmail, NameIDPersistent, NameIDLogin, NameIDUPN:
			c.NameID = *in.NameID
		default:
			fe["name_id"] = "invalid"
		}
	}
	if in.Attributes != nil {
		switch *in.Attributes {
		case AttributesBasic, AttributesOID, AttributesClaims:
			c.Attributes = *in.Attributes
		default:
			fe["attributes"] = "invalid"
		}
	}
	if in.Signing != nil {
		switch *in.Signing {
		case SigningBoth, SigningAssertion, SigningResponse:
			c.Signing = *in.Signing
		default:
			fe["signing"] = "invalid"
		}
	}
	if in.Encrypt != nil {
		c.Encrypt = *in.Encrypt
	}
	if in.SignedRequests != nil {
		c.SignedRequests = *in.SignedRequests
	}
	if c.Certificate == "" && fe["certificate"] == "" {
		// Logout messages must be signed by the application, and the
		// assertions are encrypted to its key.
		switch {
		case c.SLOURL != "":
			fe["certificate"] = "required_for_slo"
		case c.Encrypt:
			fe["certificate"] = "required_for_encryption"
		case c.SignedRequests:
			fe["certificate"] = "required_for_signed_requests"
		}
	}
	if c.Encrypt && c.Certificate != "" && fe["certificate"] == "" {
		if cert, err := parseCertificate(c.Certificate); err == nil {
			if _, ok := cert.PublicKey.(*rsa.PublicKey); !ok {
				fe["encrypt"] = "rsa_required"
			}
		}
	}
	c.describe()
}

// describe fills the certificate's subject and expiry.
func (c *SAMLConfig) describe() {
	c.CertificateSubject, c.CertificateExpires = "", nil
	if c.Certificate == "" {
		return
	}
	cert, err := parseCertificate(c.Certificate)
	if err != nil {
		return
	}
	c.CertificateSubject = cert.Subject.String()
	t := cert.NotAfter
	c.CertificateExpires = &t
}

// parseCertificate reads one certificate: PEM, or the base64 DER that
// metadata documents carry.
func parseCertificate(v string) (*x509.Certificate, error) {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "-----BEGIN") {
		v = "-----BEGIN CERTIFICATE-----\n" + strings.Join(strings.Fields(v), "") + "\n-----END CERTIFICATE-----\n"
	}
	b, rest := pem.Decode([]byte(v))
	if b == nil || b.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("not one PEM certificate")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return cert, nil
}

const samlCols = `entity_id, slo_url, slo_binding, certificate, name_id, attributes, signing, encrypt, signed_requests`

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// attachSAML loads the SAML side of the SAML applications in cs.
func attachSAML(ctx context.Context, q querier, cs []Client) error {
	var ids []string
	for _, c := range cs {
		if c.Kind == KindSAML {
			ids = append(ids, c.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := q.Query(ctx, `SELECT client_id, `+samlCols+` FROM saml_clients WHERE client_id = ANY($1)`, ids)
	if err != nil {
		return fmt.Errorf("load saml clients: %w", err)
	}
	defer rows.Close()
	byID := map[string]*SAMLConfig{}
	for rows.Next() {
		var id string
		c := &SAMLConfig{}
		if err := rows.Scan(&id, &c.EntityID, &c.SLOURL, &c.SLOBinding, &c.Certificate, &c.NameID, &c.Attributes, &c.Signing, &c.Encrypt, &c.SignedRequests); err != nil {
			return fmt.Errorf("load saml clients: %w", err)
		}
		c.describe()
		byID[id] = c
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("load saml clients: %w", err)
	}
	for i := range cs {
		if c := byID[cs[i].ID]; c != nil {
			cs[i].SAML = c
		}
	}
	return nil
}

// saveSAML writes the SAML side of an application.
func saveSAML(ctx context.Context, tx pgx.Tx, id string, c *SAMLConfig) error {
	_, err := tx.Exec(ctx, `
INSERT INTO saml_clients (client_id, `+samlCols+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT (client_id) DO UPDATE SET entity_id = $2, slo_url = $3, slo_binding = $4, certificate = $5, name_id = $6,
       attributes = $7, signing = $8, encrypt = $9, signed_requests = $10`,
		id, c.EntityID, c.SLOURL, c.SLOBinding, c.Certificate, c.NameID, c.Attributes, c.Signing, c.Encrypt, c.SignedRequests)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return FieldErrors{"entity_id": "taken"}
	}
	if err != nil {
		return fmt.Errorf("save saml client: %w", err)
	}
	return nil
}

// samlClientByEntity returns the SAML application with this entity ID.
func (s *Service) samlClientByEntity(ctx context.Context, entityID string) (Client, error) {
	var id string
	err := s.pool.QueryRow(ctx, `SELECT client_id FROM saml_clients WHERE entity_id = $1`, entityID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	if err != nil {
		return Client{}, fmt.Errorf("find saml client: %w", err)
	}
	return s.Client(ctx, id)
}
