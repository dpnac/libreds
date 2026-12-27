package sso

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"log"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/crewjam/saml"
	"github.com/jackc/pgx/v5"
)

// Paths of the SAML identity provider, served by the console on the
// single sign-on's name.
const (
	SAMLMetadataPath = "/saml/metadata"
	SAMLSSOPath      = "/saml/sso"
	SAMLSLOPath      = "/saml/slo"
	// SAMLLaunchPath + client ID: sign-in started from LibreDS (Mon espace).
	SAMLLaunchPath = "/saml/launch/"
	// SAMLContinuePath + request ID: the response is posted to the
	// application once the user is signed in.
	SAMLContinuePath = "/saml/continue/"
	// SAMLLogoutPath: logout of the SAML applications of a session that
	// ended (?t=token).
	SAMLLogoutPath = "/saml/logout"
)

// samlKeyBits is the size of the signing key of the identity provider.
const samlKeyBits = 3072

// samlCertYears is how long its self-signed certificate is valid.
const samlCertYears = 10

// samlKey is the signing key of the identity provider.
type samlKey struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate
}

// samlKeyCache keeps the key once loaded.
type samlKeyCache struct {
	mu  sync.Mutex
	key *samlKey
}

func samlKeyAD() []byte { return []byte("saml-idp") }

// samlKey returns the signing key of the identity provider, created and
// stored (sealed with the master key) the first time.
func (s *Service) samlKey(ctx context.Context) (*samlKey, error) {
	s.samlKeys.mu.Lock()
	defer s.samlKeys.mu.Unlock()
	if s.samlKeys.key != nil {
		return s.samlKeys.key, nil
	}
	var sealed []byte
	var certPEM string
	err := s.pool.QueryRow(ctx, `SELECT key_sealed, certificate FROM saml_idp`).Scan(&sealed, &certPEM)
	if errors.Is(err, pgx.ErrNoRows) {
		sealed, certPEM, err = s.newSAMLKey()
		if err != nil {
			return nil, err
		}
		if _, err := s.pool.Exec(ctx, `INSERT INTO saml_idp (key_sealed, certificate) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING`, sealed, certPEM); err != nil {
			return nil, fmt.Errorf("store saml key: %w", err)
		}
		// Another console may have stored its own first: read it back.
		err = s.pool.QueryRow(ctx, `SELECT key_sealed, certificate FROM saml_idp`).Scan(&sealed, &certPEM)
	}
	if err != nil {
		return nil, fmt.Errorf("load saml key: %w", err)
	}
	der, err := s.box.Open(sealed, samlKeyAD())
	if err != nil {
		return nil, fmt.Errorf("open saml key: %w", err)
	}
	key, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse saml key: %w", err)
	}
	cert, err := parseCertificate(certPEM)
	if err != nil {
		return nil, fmt.Errorf("saml certificate: %w", err)
	}
	s.samlKeys.key = &samlKey{key: key, cert: cert}
	return s.samlKeys.key, nil
}

func (s *Service) newSAMLKey() ([]byte, string, error) {
	key, err := rsa.GenerateKey(rand.Reader, samlKeyBits)
	if err != nil {
		return nil, "", fmt.Errorf("generate saml key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, "", fmt.Errorf("serial: %w", err)
	}
	now := s.now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "LibreDS SAML identity provider"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(samlCertYears, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, "", fmt.Errorf("saml certificate: %w", err)
	}
	sealed, err := s.box.Seal(x509.MarshalPKCS1PrivateKey(key), samlKeyAD())
	if err != nil {
		return nil, "", fmt.Errorf("seal saml key: %w", err)
	}
	return sealed, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// SAMLInfo is what an administrator gives a SAML application.
type SAMLInfo struct {
	EntityID    string    `json:"entity_id"`
	MetadataURL string    `json:"metadata_url"`
	SSOURL      string    `json:"sso_url"`
	SLOURL      string    `json:"slo_url"`
	Certificate string    `json:"certificate"`
	SHA256      string    `json:"sha256"`
	Expires     time.Time `json:"expires"`
}

// SAMLInfo returns the addresses and the certificate of the identity
// provider (the key is created on first use).
func (s *Service) SAMLInfo(ctx context.Context) (SAMLInfo, error) {
	st, err := s.Settings(ctx)
	if err != nil {
		return SAMLInfo{}, err
	}
	if st.Issuer == "" {
		return SAMLInfo{}, ErrNotEnabled
	}
	k, err := s.samlKey(ctx)
	if err != nil {
		return SAMLInfo{}, err
	}
	sum := sha256.Sum256(k.cert.Raw)
	return SAMLInfo{
		EntityID: st.Issuer + SAMLMetadataPath, MetadataURL: st.Issuer + SAMLMetadataPath,
		SSOURL: st.Issuer + SAMLSSOPath, SLOURL: st.Issuer + SAMLSLOPath,
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k.cert.Raw})),
		SHA256:      fingerprint(sum[:]),
		Expires:     k.cert.NotAfter,
	}, nil
}

func fingerprint(b []byte) string {
	h := strings.ToUpper(hex.EncodeToString(b))
	parts := make([]string, 0, len(h)/2)
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// samlIdP builds the identity provider for the current settings. The
// SAML service must be enabled (the single sign-on is).
func (s *Service) samlIdP(ctx context.Context) (*saml.IdentityProvider, error) {
	st, err := s.enabled(ctx)
	if err != nil {
		return nil, err
	}
	k, err := s.samlKey(ctx)
	if err != nil {
		return nil, err
	}
	base, err := url.Parse(st.Issuer)
	if err != nil {
		return nil, fmt.Errorf("issuer: %w", err)
	}
	at := func(p string) url.URL { u := *base; u.Path = p; return u }
	stateKey := sha256.Sum256(append([]byte("libreds-saml-logout-state:"), x509.MarshalPKCS1PrivateKey(k.key)...))
	return &saml.IdentityProvider{
		Key:                     k.key,
		Certificate:             k.cert,
		Logger:                  log.New(slogWriter{s.log}, "saml: ", 0),
		MetadataURL:             at(SAMLMetadataPath),
		SSOURL:                  at(SAMLSSOPath),
		LogoutURL:               at(SAMLSLOPath),
		ServiceProviderProvider: samlProviders{s},
		SessionProvider:         samlSessions{s},
		AssertionMaker:          saml.DefaultAssertionMaker{},
		SignatureMethod:         "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
		NameIDFormats: []saml.NameIDFormat{
			saml.EmailAddressNameIDFormat, saml.PersistentNameIDFormat, saml.UnspecifiedNameIDFormat,
		},
		LogoutBindings:            []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding},
		RejectSHA1Signatures:      true,
		LogoutStateKey:            stateKey[:],
		ResponseFormTemplate:      samlResponseForm,
		LogoutRequestFormTemplate: samlLogoutForm,
		LogoutCompleteTemplate:    samlLogoutDone,
		HTTPClient:                &http.Client{Timeout: 10 * time.Second},
	}, nil
}

// slogWriter sends the messages of the SAML library to the log.
type slogWriter struct{ log *slog.Logger }

func (w slogWriter) Write(p []byte) (int, error) {
	w.log.Warn(strings.TrimSpace(string(p)))
	return len(p), nil
}

// SAML bindings in the metadata built for an application.
const (
	samlProtocol = "urn:oasis:names:tc:SAML:2.0:protocol"
)

// samlProviders gives the library the metadata of the SAML applications,
// built from their settings.
type samlProviders struct{ s *Service }

// GetServiceProvider implements saml.ServiceProviderProvider.
func (p samlProviders) GetServiceProvider(r *http.Request, entityID string) (*saml.EntityDescriptor, error) {
	c, err := p.s.samlClientByEntity(r.Context(), entityID)
	if errors.Is(err, ErrNotFound) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, err
	}
	if !c.Enabled || c.SAML == nil {
		return nil, os.ErrNotExist
	}
	return spMetadata(c)
}

// spMetadata is the metadata of a SAML application, as LibreDS knows it.
func spMetadata(c Client) (*saml.EntityDescriptor, error) {
	sc := c.SAML
	sp := saml.SPSSODescriptor{
		SSODescriptor: saml.SSODescriptor{
			RoleDescriptor: saml.RoleDescriptor{ProtocolSupportEnumeration: samlProtocol},
		},
	}
	if sc.SignedRequests {
		t := true
		sp.AuthnRequestsSigned = &t
	}
	if sc.Certificate != "" {
		cert, err := parseCertificate(sc.Certificate)
		if err != nil {
			return nil, fmt.Errorf("certificate of %s: %w", c.ID, err)
		}
		kd := saml.KeyDescriptor{Use: "signing", KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
			X509Certificates: []saml.X509Certificate{{Data: b64(cert.Raw)}},
		}}}
		sp.KeyDescriptors = append(sp.KeyDescriptors, kd)
		if sc.Encrypt {
			enc := kd
			enc.Use = "encryption"
			sp.KeyDescriptors = append(sp.KeyDescriptors, enc)
		}
	}
	if sc.SLOURL != "" {
		binding := saml.HTTPRedirectBinding
		if sc.SLOBinding == BindingPost {
			binding = saml.HTTPPostBinding
		}
		sp.SingleLogoutServices = []saml.Endpoint{{Binding: binding, Location: sc.SLOURL}}
	}
	for i, u := range c.RedirectURIs {
		def := i == 0
		sp.AssertionConsumerServices = append(sp.AssertionConsumerServices, saml.IndexedEndpoint{
			Binding: saml.HTTPPostBinding, Location: u, Index: i, IsDefault: &def,
		})
	}
	return &saml.EntityDescriptor{EntityID: sc.EntityID, SPSSODescriptors: []saml.SPSSODescriptor{sp}}, nil
}

// SAMLPageScript submits the form of the pages below; its hash is in
// their Content-Security-Policy.
const SAMLPageScript = `document.getElementById('f').submit();`

// SAMLPageCSP is the Content-Security-Policy of the pages that post a
// SAML message to an application.
var SAMLPageCSP = func() string {
	sum := sha256.Sum256([]byte(SAMLPageScript))
	return "default-src 'none'; script-src 'sha256-" + b64(sum[:]) + "'; style-src 'unsafe-inline'; form-action https: http:; base-uri 'none'; frame-ancestors 'none'"
}()

const samlPageHead = `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">` +
	`<title>Redirection — LibreDS</title><style>body{font-family:system-ui,sans-serif;display:flex;min-height:90vh;align-items:center;justify-content:center;color:#1f2937}` +
	`main{text-align:center}button{font:inherit;padding:8px 16px;border-radius:8px;border:1px solid #9ca3af;background:#fff;cursor:pointer}</style></head><body><main>`

const samlPageFoot = `</main><script>` + SAMLPageScript + `</script></body></html>`

var (
	samlResponseForm = template.Must(template.New("saml-response").Parse(samlPageHead +
		`<p>Redirection vers l’application…</p>` +
		`<form method="post" action="{{.URL}}" id="f">` +
		`<input type="hidden" name="SAMLResponse" value="{{.SAMLResponse}}">` +
		`{{if .RelayState}}<input type="hidden" name="RelayState" value="{{.RelayState}}">{{end}}` +
		`<noscript><button type="submit">Continuer</button></noscript></form>` + samlPageFoot))
	samlLogoutForm = template.Must(template.New("saml-logout").Parse(samlPageHead +
		`<p>Déconnexion des applications…</p>` +
		`<form method="post" action="{{.URL}}" id="f">` +
		`<input type="hidden" name="SAMLRequest" value="{{.SAMLRequest}}">` +
		`<noscript><button type="submit">Continuer</button></noscript></form>` + samlPageFoot))
	samlLogoutDone = template.Must(template.New("saml-logout-done").Parse(samlPageHead +
		`<p>Vous êtes déconnecté.</p>` +
		`{{if .Failed}}<p>Ces applications n’ont pas confirmé la déconnexion :</p><ul>{{range .Failed}}<li>{{.}}</li>{{end}}</ul>{{end}}` +
		`<p><a href="/connexion">Se connecter</a></p></main></body></html>`))
)

// WriteSAMLForm writes the page that posts a SAML response to an
// application (Content-Security-Policy: SAMLPageCSP).
func WriteSAMLForm(w http.ResponseWriter, form *SAMLForm) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return samlResponseForm.Execute(w, form) //nolint:wrapcheck // template error.
}
