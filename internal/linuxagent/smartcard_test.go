package linuxagent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/agentproto"
)

func testSmartCardPolicy(t *testing.T, crlNumber int64) *agentproto.SmartCardPolicy {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "LibreDS Smart Card CA", Organization: []string{"Entreprise"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(crlNumber), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour)}, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	return &agentproto.SmartCardPolicy{CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), CRL: crl}
}

func TestSSSDSmartCard(t *testing.T) {
	p := testPolicy
	p.SmartCard = &agentproto.SmartCardPolicy{}
	c := SSSDConf(p, "srv-web1")
	for _, want := range []string{
		"certificate_verification = no_ocsp, crl_file=" + scCRLFile, "[pam]\npam_cert_auth = True\npam_cert_db_path = " + scCAFile,
		"[certmap/example.test/libreds]", "matchrule = &&<ISSUER>^CN=LibreDS Smart Card CA(,|$)<EKU>clientAuth,1.3.6.1.4.1.311.20.2.2",
		"maprule = (|(userPrincipalName={subject_principal})(sAMAccountName={subject_principal.short_name}))",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("sssd.conf lacks %q:\n%s", want, c)
		}
	}
	if strings.Contains(SSSDConf(testPolicy, "srv-web1"), "pam_cert_auth") {
		t.Error("smart cards on without a policy")
	}
	// SSSD's own check, when installed.
	if _, err := exec.LookPath("sssctl"); err == nil && os.Geteuid() == 0 {
		dir := t.TempDir()
		f := filepath.Join(dir, "sssd.conf")
		if err := os.Mkdir(filepath.Join(dir, "conf.d"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("sssctl", "config-check", "-c", f).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "Issues identified by validators: 0") {
			t.Errorf("sssctl config-check: %v\n%s", err, out)
		}
	}
}

func TestApplySmartCard(t *testing.T) {
	r := &fakeRunner{}
	a := newTestAgent(t, r)
	for _, d := range []string{"/etc/sssd", pamConfigs} {
		if err := os.MkdirAll(a.path(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	st := &agent.State{}
	if err := a.Apply(ctx, st, testPolicy, true); err != nil {
		t.Fatal(err)
	}
	if r.ran("pam-auth-update --package --remove libreds-smartcard") {
		t.Fatalf("PAM touched while off: %v", r.calls)
	}
	// On: files, sssd.conf, PAM profile.
	p := testPolicy
	p.SmartCard = testSmartCardPolicy(t, 1)
	r.calls = nil
	if err := a.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	ca, _ := os.ReadFile(a.path(scCAFile))
	crl, _ := os.ReadFile(a.path(scCRLFile))
	if string(ca) != p.SmartCard.CA || !strings.HasPrefix(string(crl), "-----BEGIN X509 CRL-----") {
		t.Fatalf("CA %q, CRL %q", ca, crl)
	}
	if prof, _ := os.ReadFile(a.path(pamSmartCard)); !strings.Contains(string(prof), "pam_sss.so try_cert_auth") {
		t.Fatalf("PAM profile = %q", prof)
	}
	if !r.ran("systemctl restart sssd") || !r.ran("pam-auth-update --package --enable libreds-smartcard") {
		t.Fatalf("calls = %v", r.calls)
	}
	// A new CRL: written, nothing restarted (p11_child reads it at each
	// logon).
	p.SmartCard.CRL = testSmartCardPolicy(t, 2).CRL
	p.SmartCard.CA = string(ca)
	r.calls = nil
	if err := a.Apply(ctx, st, p, false); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("calls = %v", r.calls)
	}
	if got, _ := os.ReadFile(a.path(scCRLFile)); string(got) == string(crl) {
		t.Fatal("CRL not replaced")
	}
	// A bad CRL: refused.
	p.SmartCard.CRL = []byte("x")
	if err := a.Apply(ctx, st, p, false); err == nil || !strings.Contains(err.Error(), "cartes à puce") {
		t.Fatalf("err = %v", err)
	}
	// Off: files and profile removed, SSSD restarted.
	r.calls = nil
	if err := a.Apply(ctx, st, testPolicy, false); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{scCAFile, scCRLFile, pamSmartCard} {
		if _, err := os.Stat(a.path(f)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left behind", f)
		}
	}
	if !r.ran("systemctl restart sssd") || !r.ran("pam-auth-update --package --remove libreds-smartcard") {
		t.Fatalf("calls = %v", r.calls)
	}
}
