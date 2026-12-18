package smartcard

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/testdb"
)

const (
	userGUID  = "6f1d2c3b-4a59-4e68-9d7c-8b9a0f1e2d3c"
	otherGUID = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	userSID   = "S-1-5-21-1111111111-2222222222-3333333333-1105"
)

type fakeDir map[string]directory.User

func (d fakeDir) User(_ context.Context, id string) (directory.User, error) {
	u, ok := d[id]
	if !ok {
		return u, directory.ErrNotFound
	}
	return u, nil
}

func newService(t *testing.T) (*Service, fakeDir) {
	t.Helper()
	box, err := secretbox.New(bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s := New(testdb.New(t), box)
	dir := fakeDir{
		userGUID:  {GUID: userGUID, Login: "claire.bernard", UPN: "claire.bernard@entreprise.fr", SID: userSID, DisplayName: "Claire Bernard", Enabled: true},
		otherGUID: {GUID: otherGUID, Login: "hugo.roux", UPN: "", Enabled: true},
	}
	s.Dir = func(context.Context) (Directory, error) { return dir, nil }
	s.Domain = func(context.Context) (string, error) { return "entreprise.lan", nil }
	s.Organization = func(context.Context) (string, error) { return "Entreprise", nil }
	return s, dir
}

func enable(t *testing.T, s *Service) Settings {
	t.Helper()
	on := true
	st, err := s.UpdateSettings(context.Background(), SettingsInput{Enabled: &on})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func request(t *testing.T, bits int) ([]byte, *rsa.PrivateKey) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "carte"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), k
}

func enroll(t *testing.T, s *Service, userID, renew, serial string) (Begun, Issued) {
	t.Helper()
	ctx := context.Background()
	e, err := s.NewEnrollment(ctx, userID, renew, false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Begin(ctx, strings.ToLower(e.Code), CardInfo{Serial: serial, Model: "YubiKey 5 NFC", Version: "5.7.1"})
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := request(t, 2048)
	is, err := s.Issue(ctx, b.Secret, csr)
	if err != nil {
		t.Fatal(err)
	}
	return b, is
}

func crlSerials(t *testing.T, s *Service) map[string]int {
	t.Helper()
	der, err := s.CRL(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	l, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, e := range l.RevokedCertificateEntries {
		out[serialHex(e.SerialNumber)] = e.ReasonCode
	}
	return out
}

func TestSettings(t *testing.T) {
	s, _ := newService(t)
	ctx := context.Background()
	st, err := s.Settings(ctx)
	if err != nil || st.Enabled || st.CA != "" || st.ValidityDays != 365 || !st.SelfEnroll {
		t.Fatalf("defaults = %+v, %v", st, err)
	}
	if _, err := s.NewEnrollment(ctx, userGUID, "", false); !errors.Is(err, ErrDisabled) {
		t.Fatalf("enrollment while off: %v", err)
	}
	bad := 10
	if _, err := s.UpdateSettings(ctx, SettingsInput{ValidityDays: &bad}); err == nil {
		t.Fatal("validity of 10 days accepted")
	}
	st = enable(t, s)
	c, err := parsePEMCert(st.CA)
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsCA || c.MaxPathLen != 0 || !c.MaxPathLenZero || c.Subject.CommonName != CAName || c.Subject.Organization[0] != "Entreprise" ||
		c.PublicKey.(*rsa.PublicKey).N.BitLen() != caBits || c.NotAfter.Before(time.Now().Add(19*365*24*time.Hour)) {
		t.Fatalf("CA = %+v", c.Subject)
	}
	off := false
	if st2, err := s.UpdateSettings(ctx, SettingsInput{Enabled: &off}); err != nil || st2.CA != st.CA {
		t.Fatalf("CA not kept: %v", err)
	}
	if st3 := enable(t, s); st3.CA != st.CA {
		t.Fatal("CA made again")
	}
}

func TestEnrollment(t *testing.T) {
	s, _ := newService(t)
	ctx := context.Background()
	st := enable(t, s)

	if _, err := s.NewEnrollment(ctx, otherGUID, "", false); !errors.Is(err, ErrAccount) {
		t.Fatalf("account without UPN: %v", err)
	}
	b, is := enroll(t, s, userGUID, "", "12345678")
	if len(b.PUK) != 8 || len(b.ManagementKey) != 2*ManagementKeyLen || b.Renewal || b.Login != "claire.bernard" {
		t.Fatalf("begun = %+v", b)
	}
	c, err := parsePEMCert(is.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := parsePEMCert(st.CA)
	if err := c.CheckSignatureFrom(ca); err != nil {
		t.Fatal(err)
	}
	if CertUPN(c) != "claire.bernard@entreprise.fr" || c.Subject.CommonName != "Claire Bernard" ||
		len(c.CRLDistributionPoints) != 1 || !strings.HasPrefix(c.CRLDistributionPoints[0], "ldap:///CN=LibreDS Smart Card CA,CN=LibreDS,CN=CDP,CN=Public Key Services,CN=Services,CN=Configuration,DC=entreprise,DC=lan?") {
		t.Fatalf("certificate: upn %q, cn %q, cdp %v", CertUPN(c), c.Subject.CommonName, c.CRLDistributionPoints)
	}
	if d := c.NotAfter.Sub(c.NotBefore); d < 364*24*time.Hour || d > 366*24*time.Hour {
		t.Fatalf("validity = %v", d)
	}
	if is.Card.Status != StatusActive || is.Card.CardSerial != "12345678" || is.Card.CertSerial != serialHex(c.SerialNumber) {
		t.Fatalf("card = %+v", is.Card)
	}
	// openssl reads the extensions as Windows does.
	if _, err := exec.LookPath("openssl"); err == nil {
		f := filepath.Join(t.TempDir(), "c.pem")
		if err := os.WriteFile(f, []byte(is.Certificate), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("openssl", "x509", "-in", f, "-noout", "-text").CombinedOutput()
		if err != nil {
			t.Fatalf("openssl: %v\n%s", err, out)
		}
		// OpenSSL 3.0 prints "UPN::" and the SID extension's OID; 3.5
		// prints "UPN:" and its name.
		for _, want := range []string{`othername: UPN::?claire\.bernard@entreprise\.fr`, "Microsoft Smartcard Login", "TLS Web Client Authentication",
			`(1\.3\.6\.1\.4\.1\.311\.25\.2|Microsoft NTDS CA Extension):`, regexp.QuoteMeta(userSID), "Digital Signature, Key Encipherment"} {
			if !regexp.MustCompile(want).Match(out) {
				t.Errorf("certificate lacks %q:\n%s", want, out)
			}
		}
	}

	// The code works once; the secret once.
	if _, err := s.Issue(ctx, b.Secret, nil); err == nil {
		t.Fatal("empty request accepted")
	}
	csr, _ := request(t, 2048)
	if _, err := s.Issue(ctx, b.Secret, csr); !errors.Is(err, ErrNotFound) {
		t.Fatalf("secret used twice: %v", err)
	}
	e, err := s.NewEnrollment(ctx, userGUID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Begin(ctx, e.Code, CardInfo{Serial: "12345678"}); !errors.Is(err, ErrCardInUse) {
		t.Fatalf("same card twice: %v", err)
	}
	// A refusal does not use the code up: the right card can follow.
	pending, err := s.Begin(ctx, e.Code, CardInfo{Serial: "87654321"})
	if err != nil {
		t.Fatalf("other card: %v", err)
	}
	// The enrollment stops there; the next one of the card gets the same
	// secrets (libreds-cli may have set them already).
	e, err = s.NewEnrollment(ctx, userGUID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.Begin(ctx, e.Code, CardInfo{Serial: "87654321"})
	if err != nil || again.PUK != pending.PUK || again.ManagementKey != pending.ManagementKey || again.Secret == pending.Secret {
		t.Fatalf("enrollment again: %v (secrets kept: %v)", err, again.PUK == pending.PUK)
	}
	if pending.ManagementKey == b.ManagementKey || pending.PUK == b.PUK {
		t.Fatal("two cards with the same secrets")
	}
	if _, err := s.Begin(ctx, e.Code, CardInfo{Serial: "55555555"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("code used twice: %v", err)
	}
	small, _ := request(t, 1024)
	if _, err := ParseRequest(small); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("1024-bit key: %v", err)
	}

	// Renewal: same card, the management key is given back (no PUK), the
	// former certificate is superseded.
	b2, is2 := enroll(t, s, userGUID, is.Card.ID, "12345678")
	if !b2.Renewal || b2.PUK != "" || b2.ManagementKey != b.ManagementKey || is2.Card.ID != is.Card.ID || is2.Card.CertSerial == is.Card.CertSerial {
		t.Fatalf("renewal = %+v %+v", b2, is2.Card)
	}
	if got := crlSerials(t, s); got[is.Card.CertSerial] != 4 || len(got) != 1 {
		t.Fatalf("CRL after renewal = %v", got)
	}
	e, err = s.NewEnrollment(ctx, userGUID, is.Card.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Begin(ctx, e.Code, CardInfo{Serial: "99999999"}); !errors.Is(err, ErrCardInUse) {
		t.Fatalf("renewal on another card: %v", err)
	}

	// Self enrollment can be turned off.
	off := false
	if _, err := s.UpdateSettings(ctx, SettingsInput{SelfEnroll: &off}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NewEnrollment(ctx, userGUID, "", true); !errors.Is(err, ErrSelfEnroll) {
		t.Fatalf("self enrollment while off: %v", err)
	}
	cards, err := s.Cards(ctx, userGUID)
	if err != nil || len(cards) != 3 || cards[1].Status != StatusPending || cards[2].Status != StatusPending {
		t.Fatalf("cards = %v, %v", cards, err)
	}
}

func TestLifecycle(t *testing.T) {
	s, dir := newService(t)
	ctx := context.Background()
	enable(t, s)
	first, is := enroll(t, s, userGUID, "", "11111111")
	id, serial := is.Card.ID, is.Card.CertSerial

	if _, err := s.Resume(ctx, id); !errors.Is(err, ErrState) {
		t.Fatalf("resume an active card: %v", err)
	}
	c, err := s.Suspend(ctx, id, "lost")
	if err != nil || c.Status != StatusSuspended {
		t.Fatalf("suspend = %+v, %v", c, err)
	}
	if got := crlSerials(t, s); got[serial] != 6 {
		t.Fatalf("CRL after suspension = %v", got)
	}
	if c, err = s.Resume(ctx, id); err != nil || c.Status != StatusActive {
		t.Fatalf("resume = %+v, %v", c, err)
	}
	if got := crlSerials(t, s); len(got) != 0 {
		t.Fatalf("CRL after resume = %v", got)
	}

	// The account's life: disabled suspends, deleted revokes.
	u := dir[userGUID]
	if _, err := s.RevokeCertificates(ctx, u, "password_reset"); err != nil {
		t.Fatal(err)
	}
	if c, _ = s.Card(ctx, id); c.Status != StatusActive {
		t.Fatalf("password reset changed the card: %+v", c)
	}
	if _, err := s.RevokeCertificates(ctx, u, "disabled"); err != nil {
		t.Fatal(err)
	}
	if c, _ = s.Card(ctx, id); c.Status != StatusSuspended || c.Reason != "account_disabled" {
		t.Fatalf("after disable: %+v", c)
	}
	if _, err := s.RevokeCertificates(ctx, u, "deleted"); err != nil {
		t.Fatal(err)
	}
	if c, _ = s.Card(ctx, id); c.Status != StatusRevoked || c.Reason != ReasonDeparture {
		t.Fatalf("after delete: %+v", c)
	}
	if got := crlSerials(t, s); got[serial] != 3 {
		t.Fatalf("CRL after delete = %v", got)
	}
	if _, err := s.Revoke(ctx, id, ReasonKeyCompromise); !errors.Is(err, ErrState) {
		t.Fatalf("revoke twice: %v", err)
	}
	if _, err := s.Revoke(ctx, id, "hold"); err == nil {
		t.Fatal("hold accepted as a revocation reason")
	}

	// A CRL is made again only when needed; its number grows.
	der1, _ := s.CRL(ctx)
	der2, _ := s.CRL(ctx)
	if !bytes.Equal(der1, der2) {
		t.Fatal("CRL made again without a change")
	}
	s.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	der3, _ := s.CRL(ctx)
	l1, _ := x509.ParseRevocationList(der1)
	l3, _ := x509.ParseRevocationList(der3)
	if l3.Number.Cmp(l1.Number) <= 0 || !l3.NextUpdate.After(l1.NextUpdate) {
		t.Fatalf("CRL numbers %v → %v", l1.Number, l3.Number)
	}
	if audit, _ := s.Cards(ctx, ""); len(audit) != 1 {
		t.Fatalf("cards = %v", audit)
	}

	// The revoked card given again keeps the secrets set on it.
	again, _ := enroll(t, s, userGUID, "", "11111111")
	if again.PUK != first.PUK || again.ManagementKey != first.ManagementKey {
		t.Fatal("revoked card enrolled again with new secrets")
	}
}

func TestKDCCertificate(t *testing.T) {
	s, _ := newService(t)
	ctx := context.Background()
	st := enable(t, s)
	csr, key := request(t, 2048)
	if _, _, err := s.KDCCertificate(ctx, "00000000-0000-0000-0000-000000000001", "dc1.ailleurs.test", "entreprise.lan", csr); err == nil {
		t.Fatal("name outside the domain accepted")
	}
	pool := s.pool
	if _, err := pool.Exec(ctx, `INSERT INTO domain_controllers (id, hostname, role, address) VALUES ('00000000-0000-0000-0000-000000000001', 'dc1', 'primary', '192.0.2.1')`); err != nil {
		t.Fatalf("controller row: %v", err)
	}
	certPEM, caPEM, err := s.KDCCertificate(ctx, "00000000-0000-0000-0000-000000000001", "DC1.entreprise.lan", "entreprise.lan", csr)
	if err != nil {
		t.Fatal(err)
	}
	if caPEM != st.CA {
		t.Fatal("other CA")
	}
	c, _ := parsePEMCert(certPEM)
	ca, _ := parsePEMCert(st.CA)
	if KDCNeedsCertificate(certPEM, ca, &key.PublicKey, "dc1.entreprise.lan", time.Now()) || !KDCNeedsCertificate(certPEM, ca, &key.PublicKey, "", time.Now().Add(340*24*time.Hour)) {
		t.Fatal("renewal check")
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	if !KDCNeedsCertificate(certPEM, ca, &other.PublicKey, "", time.Now()) {
		t.Fatal("new key not noticed")
	}
	if !KDCNeedsCertificate(certPEM, ca, &key.PublicKey, "dc2.entreprise.lan", time.Now()) {
		t.Fatal("new name not noticed")
	}
	if _, err := exec.LookPath("openssl"); err == nil {
		f := filepath.Join(t.TempDir(), "k.pem")
		_ = os.WriteFile(f, []byte(certPEM), 0o600)
		out, _ := exec.Command("openssl", "x509", "-in", f, "-noout", "-text").CombinedOutput()
		for _, want := range []string{"DNS:dc1.entreprise.lan", "DNS:entreprise.lan", "Signing KDC Response", "TLS Web Server Authentication"} {
			if !strings.Contains(string(out), want) {
				t.Errorf("KDC certificate lacks %q:\n%s", want, out)
			}
		}
	}
	// The principal krbtgt/REALM@REALM is in the subjectAltName.
	want := "06062b0601050202" // OID 1.3.6.1.5.2.2
	found := false
	for _, e := range c.Extensions {
		if e.Id.Equal(oidSubjectAltName) && strings.Contains(hex.EncodeToString(e.Value), want) &&
			bytes.Contains(e.Value, []byte("krbtgt")) && bytes.Contains(e.Value, []byte("ENTREPRISE.LAN")) {
			found = true
		}
	}
	if !found {
		t.Fatal("no KDC principal in the subjectAltName")
	}
	// A second certificate supersedes the first.
	if _, _, err := s.KDCCertificate(ctx, "00000000-0000-0000-0000-000000000001", "dc1.entreprise.lan", "entreprise.lan", csr); err != nil {
		t.Fatal(err)
	}
	if got := crlSerials(t, s); got[serialHex(c.SerialNumber)] != 4 {
		t.Fatalf("CRL = %v", got)
	}
}

type fakePublisher struct{ cas, crls int }

func (f *fakePublisher) PublishCertificationAuthority(_ context.Context, name string, _ []byte) error {
	if name != CAName {
		return errors.New("name")
	}
	f.cas++
	return nil
}

func (f *fakePublisher) PublishRevocationList(_ context.Context, folder, name string, der []byte) error {
	if folder != "LibreDS" || name != CAName {
		return errors.New("name")
	}
	if _, err := x509.ParseRevocationList(der); err != nil {
		return err
	}
	f.crls++
	return nil
}

func TestPublish(t *testing.T) {
	s, _ := newService(t)
	ctx := context.Background()
	f := &fakePublisher{}
	s.Publisher = func(context.Context) (Publisher, error) { return f, nil }
	if err := s.Publish(ctx); err != nil || f.cas != 0 {
		t.Fatalf("published while off: %v %+v", err, f)
	}
	enable(t, s)
	for range 2 {
		if err := s.Publish(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if f.cas != 1 || f.crls != 1 {
		t.Fatalf("published %+v", f)
	}
	_, is := enroll(t, s, userGUID, "", "22222222")
	if _, err := s.Suspend(ctx, is.Card.ID, "lost"); err != nil {
		t.Fatal(err)
	}
	if err := s.Publish(ctx); err != nil || f.cas != 1 || f.crls != 2 {
		t.Fatalf("after a suspension: %v %+v", err, f)
	}
}

func TestSync(t *testing.T) {
	s, _ := newService(t)
	ctx := context.Background()
	const id = "00000000-0000-0000-0000-000000000002"
	if _, err := s.pool.Exec(ctx, `INSERT INTO domain_controllers (id, hostname, role, address) VALUES ($1, 'dc2', 'replica', '192.0.2.2')`, id); err != nil {
		t.Fatalf("controller row: %v", err)
	}
	c := Controller{ID: id, Hostname: "dc2"}
	all := []string{dcproto.FeatureRADIUS, dcproto.FeatureSmartCard}
	// Off: nothing to apply.
	if p, err := s.Sync(ctx, c, "entreprise.lan", all, nil); err != nil || p != nil {
		t.Fatalf("disabled: %v %v", p, err)
	}
	enable(t, s)
	if p, err := s.Sync(ctx, c, "entreprise.lan", []string{dcproto.FeatureRADIUS}, nil); err != nil || p != nil {
		t.Fatalf("feature not announced: %v %v", p, err)
	}
	csr, _ := request(t, 2048)
	p, err := s.Sync(ctx, c, "entreprise.lan", all, &dcproto.SmartCardReport{CSR: string(csr)})
	if err != nil || p == nil || p.Certificate == "" || p.CA == "" || len(p.CRL) == 0 || p.Revision == "" {
		t.Fatalf("first sync: %+v %v", p, err)
	}
	if cert, _ := parsePEMCert(p.Certificate); cert == nil || cert.VerifyHostname("dc2.entreprise.lan") != nil {
		t.Fatal("KDC certificate name")
	}
	// The certificate in use is kept; the report is recorded.
	q, err := s.Sync(ctx, c, "entreprise.lan", all, &dcproto.SmartCardReport{CSR: string(csr), Certificate: p.Certificate, Revision: p.Revision, Error: "essai"})
	if err != nil || q.Certificate != "" || q.Revision != p.Revision {
		t.Fatalf("second sync: %+v %v", q, err)
	}
	var rev, msg string
	if err := s.pool.QueryRow(ctx, `SELECT revision, error FROM smartcard_kdc WHERE controller_id = $1`, id).Scan(&rev, &msg); err != nil || rev != p.Revision || msg != "essai" {
		t.Fatalf("report = %q %q %v", rev, msg, err)
	}
	// An error reported: not current; the right revision without error is.
	if l, err := s.Controllers(ctx); err != nil || len(l) != 1 || l[0].Current {
		t.Fatalf("controllers = %+v, %v", l, err)
	}
	if _, err := s.Sync(ctx, c, "entreprise.lan", all, &dcproto.SmartCardReport{Revision: p.Revision}); err != nil {
		t.Fatal(err)
	}
	if l, err := s.Controllers(ctx); err != nil || !l[0].Current {
		t.Fatalf("controllers = %+v, %v", l, err)
	}
	// A bad request does not fail the policy.
	if r, err := s.Sync(ctx, c, "entreprise.lan", all, &dcproto.SmartCardReport{CSR: "pas une demande"}); err != nil || r == nil || r.Certificate != "" {
		t.Fatalf("bad request: %+v %v", r, err)
	}
}

// TestTokenEnrollment: a card driven through its middleware gets no
// secret; a renewal recognizes it by its serial or by the certificate on
// it (another middleware may name it differently).
func TestTokenEnrollment(t *testing.T) {
	ctx := context.Background()
	s, _ := newService(t)
	enable(t, s)

	begin := func(renew string, info CardInfo) (Begun, error) {
		t.Helper()
		e, err := s.NewEnrollment(ctx, userGUID, renew, false)
		if err != nil {
			t.Fatal(err)
		}
		return s.Begin(ctx, e.Code, info)
	}
	if _, err := begin("", CardInfo{Kind: "pkcs15", Serial: "A1"}); err == nil {
		t.Fatal("unknown kind accepted")
	}
	b, err := begin("", CardInfo{Kind: KindToken, Serial: "0A1B2C3D", Model: "Token USB"})
	if err != nil {
		t.Fatal(err)
	}
	if b.PUK != "" || b.ManagementKey != "" || b.Renewal {
		t.Fatalf("token begun = %+v", b)
	}
	csr, _ := request(t, 2048)
	is, err := s.Issue(ctx, b.Secret, csr)
	if err != nil {
		t.Fatal(err)
	}
	if is.Card.CardKind != KindToken || is.Card.Status != StatusActive {
		t.Fatalf("token card = %+v", is.Card)
	}
	var puk, mk []byte
	if err := s.pool.QueryRow(ctx, `SELECT puk, management_key FROM smartcards WHERE id = $1`, is.Card.ID).Scan(&puk, &mk); err != nil || puk != nil || mk != nil {
		t.Fatalf("token secrets = %v %v %v", puk, mk, err)
	}

	// The same serial as a PIV card is another card; the token is in use.
	if _, err := begin("", CardInfo{Kind: KindToken, Serial: "0A1B2C3D"}); !errors.Is(err, ErrCardInUse) {
		t.Fatalf("token enrolled twice: %v", err)
	}
	if _, err := begin("", CardInfo{Serial: "0A1B2C3D"}); err != nil {
		t.Fatalf("PIV card with a token's serial: %v", err)
	}

	// Renewal under another name: refused without the certificate,
	// accepted with it; a PIV renewal of a token is refused.
	if _, err := begin(is.Card.ID, CardInfo{Kind: KindToken, Serial: "{guid}"}); !errors.Is(err, ErrCardInUse) {
		t.Fatalf("renewal of another token: %v", err)
	}
	if _, err := begin(is.Card.ID, CardInfo{Serial: "0A1B2C3D"}); !errors.Is(err, ErrCardInUse) {
		t.Fatalf("PIV renewal of a token: %v", err)
	}
	if _, err := begin(is.Card.ID, CardInfo{Kind: KindToken, Serial: "{guid}", Certificate: "pas un certificat"}); err == nil {
		t.Fatal("unreadable certificate accepted")
	}
	b2, err := begin(is.Card.ID, CardInfo{Kind: KindToken, Serial: "{guid}", Model: "Token USB", Certificate: is.Certificate})
	if err != nil || !b2.Renewal || b2.ManagementKey != "" {
		t.Fatalf("renewal with the certificate = %+v, %v", b2, err)
	}
	csr, _ = request(t, 2048)
	is2, err := s.Issue(ctx, b2.Secret, csr)
	if err != nil || is2.Card.ID != is.Card.ID || is2.Card.CertSerial == is.Card.CertSerial || is2.Card.CardSerial != "0A1B2C3D" {
		t.Fatalf("token renewal = %+v, %v", is2.Card, err)
	}
	if got := crlSerials(t, s); got[is.Card.CertSerial] != 4 {
		t.Fatalf("CRL after token renewal = %v", got)
	}
}
