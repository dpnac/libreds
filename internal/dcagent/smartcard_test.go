package dcagent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
)

// testAuthority is a stand-in for the console's smart card authority.
type testAuthority struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
	pem  string
}

func newTestAuthority(t *testing.T) testAuthority {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "LibreDS Smart Card CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(t, err)
	c, err := x509.ParseCertificate(der)
	must(t, err)
	return testAuthority{cert: c, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

func (ca testAuthority) crl(t *testing.T, number int64) []byte {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour)}, ca.cert, ca.key)
	must(t, err)
	return der
}

func (ca testAuthority) sign(t *testing.T, csrPEM string) string {
	t.Helper()
	b, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	must(t, err)
	must(t, csr.CheckSignature())
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "dc1.entreprise.lan"},
		DNSNames: []string{"dc1.entreprise.lan"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(12 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, csr.PublicKey, ca.key)
	must(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestSmartCardPKINIT(t *testing.T) {
	a, f := testAgent(t, "dc1", "ENTREPRISE.LAN")
	restarts := 0
	a.sambaRestart = func(context.Context) error { restarts++; return nil }
	ctx := context.Background()
	ca := newTestAuthority(t)

	var mu sync.Mutex
	on := true
	crl := ca.crl(t, 1)
	var reports []dcproto.SmartCardReport
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dcproto.PolicyRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		p := dcproto.Policy{NetBIOS: "ENTREPRISE", Sudo: []dcproto.SudoGrant{}}
		hasFeature := false
		for _, x := range req.Features {
			hasFeature = hasFeature || x == dcproto.FeatureSmartCard
		}
		if req.SmartCard != nil {
			reports = append(reports, *req.SmartCard)
		}
		if on && hasFeature {
			p.SmartCard = &dcproto.SmartCard{Revision: "r1", CA: ca.pem, CRL: crl}
			if rep := req.SmartCard; rep != nil && rep.CSR != "" && rep.Certificate == "" {
				p.SmartCard.Certificate = ca.sign(t, rep.CSR)
			}
		}
		_ = json.NewEncoder(w).Encode(p)
	}))
	t.Cleanup(srv.Close)
	a.state = State{URL: srv.URL, Secret: "s3"}
	a.client = srv.Client()

	// First round: the key is made, its request sent at once, the
	// certificate installed and Samba restarted with the drop-in.
	must(t, a.syncPolicy(ctx))
	if restarts != 1 {
		t.Fatalf("restarts = %d", restarts)
	}
	conf := read(t, a.pkinitFile("kdc.conf"))
	for _, want := range []string{"enable-pkinit = yes", "pkinit_identity = FILE:" + a.pkinitFile("kdc.pem") + "," + a.pkinitFile("kdc.key"),
		"pkinit_anchors = FILE:" + a.pkinitFile("ca.pem"), "pkinit_revoke = FILE:" + a.pkinitFile("crl.der"), "pkinit_principal_in_certificate = yes"} {
		if !strings.Contains(conf, want) {
			t.Errorf("kdc.conf lacks %q:\n%s", want, conf)
		}
	}
	if got := read(t, a.pkinitDropIn()); !strings.Contains(got, "Environment=KRB5_CONFIG="+a.Paths.Krb5Conf+":"+a.pkinitFile("kdc.conf")) {
		t.Fatalf("drop-in = %q", got)
	}
	if !f.has("systemctl daemon-reload") {
		t.Fatalf("no daemon-reload: %v", f.calls)
	}
	for name, mode := range map[string]os.FileMode{"": 0o700, "kdc.key": 0o600} {
		path := a.pkinitDir()
		if name != "" {
			path = a.pkinitFile(name)
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != mode {
			t.Fatalf("%s: %v %v", path, st.Mode(), err)
		}
	}

	// Nothing changed: no restart; the report carries the revision and the
	// certificate in use.
	must(t, a.syncPolicy(ctx))
	last := reports[len(reports)-1]
	if restarts != 1 || last.Revision != "r1" || last.Certificate == "" || last.CSR == "" || last.Error != "" {
		t.Fatalf("restarts = %d, report = %+v", restarts, last)
	}

	// A new CRL is written in place, without a restart.
	mu.Lock()
	crl = ca.crl(t, 2)
	mu.Unlock()
	must(t, a.syncPolicy(ctx))
	if restarts != 1 || read(t, a.pkinitFile("crl.der")) != string(crl) {
		t.Fatalf("CRL: restarts = %d", restarts)
	}

	// A failed restart is tried again at the next round.
	if err := os.Remove(a.pkinitFile("applied")); err != nil {
		t.Fatal(err)
	}
	a.sambaRestart = func(context.Context) error { return errors.New("échec") }
	if err := a.syncPolicy(ctx); err == nil || !strings.Contains(err.Error(), "cartes à puce") {
		t.Fatalf("err = %v", err)
	}
	a.sambaRestart = func(context.Context) error { restarts++; return nil }
	must(t, a.syncPolicy(ctx))
	if restarts != 2 {
		t.Fatalf("restarts = %d", restarts)
	}

	// Off: drop-in and files removed, Samba restarted without PKINIT.
	mu.Lock()
	on = false
	mu.Unlock()
	must(t, a.syncPolicy(ctx))
	if restarts != 3 {
		t.Fatalf("restarts = %d", restarts)
	}
	for _, p := range []string{a.pkinitDropIn(), a.pkinitDir()} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left behind", p)
		}
	}
	must(t, a.syncPolicy(ctx))
	if restarts != 3 {
		t.Fatalf("restarted while off: %d", restarts)
	}
	if last := reports[len(reports)-1]; last.CSR != "" || last.Certificate != "" {
		t.Fatalf("report while off = %+v", last)
	}
}

func TestSmartCardRefused(t *testing.T) {
	a, _ := testAgent(t, "dc1", "ENTREPRISE.LAN")
	a.sambaRestart = func(context.Context) error { t.Fatal("Samba restarted"); return nil }
	ctx := context.Background()
	ca, other := newTestAuthority(t), newTestAuthority(t)
	csr, err := a.pkinitCSR()
	must(t, err)
	// Signed by another authority, or for another key: refused.
	p := &dcproto.SmartCard{Revision: "r", CA: ca.pem, CRL: ca.crl(t, 1), Certificate: other.sign(t, csr)}
	if err := a.applySmartCard(ctx, p); err == nil || !strings.Contains(err.Error(), "autre autorité") {
		t.Fatalf("other CA: %v", err)
	}
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	p.Certificate = ca.sign(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})))
	if err := a.applySmartCard(ctx, p); err == nil || !strings.Contains(err.Error(), "autre clé") {
		t.Fatalf("other key: %v", err)
	}
	p.Certificate, p.CRL = ca.sign(t, csr), []byte("pas une CRL")
	if err := a.applySmartCard(ctx, p); err == nil || !strings.Contains(err.Error(), "révocation") {
		t.Fatalf("bad CRL: %v", err)
	}
	if _, err := os.Stat(a.pkinitDropIn()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("drop-in written")
	}
}
