package dcagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/selftls"
)

func consoleCert(t *testing.T, host string) dcproto.ConsoleCert {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	must(t, err)
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	must(t, err)
	return dcproto.ConsoleCert{
		Hostname: host,
		CertPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})),
	}
}

func TestConsoleCerts(t *testing.T) {
	a, _ := testAgent(t, "dc2", "ENTREPRISE.LAN")
	root := filepath.Dir(filepath.Dir(a.Paths.StateDir))
	a.Paths.ConsoleTLSDir = filepath.Join(root, "var/lib/libreds/tls/public")
	run := func(p dcproto.ConsoleCertsPayload) dcproto.JobResult {
		t.Helper()
		b, err := json.Marshal(p)
		must(t, err)
		return a.runJob(context.Background(), dcproto.Job{ID: 1, Kind: dcproto.JobConsoleCerts, Payload: b})
	}
	c := consoleCert(t, "portail.entreprise.fr")
	p := dcproto.ConsoleCertsPayload{Generation: 1, Certs: []dcproto.ConsoleCert{c}}

	// No console on this host: nothing to do.
	if res := run(p); !res.OK || !strings.Contains(res.Output, "pas de console") {
		t.Fatalf("without console: %+v", res)
	}
	must(t, os.MkdirAll(filepath.Join(root, "var/lib/libreds"), 0o750))
	res := run(p)
	if !res.OK || !strings.Contains(res.Output, "portail.entreprise.fr") {
		t.Fatalf("install: %+v", res)
	}
	if strings.Contains(res.Output, "PRIVATE KEY") {
		t.Error("the key is in the job output")
	}
	if got := read(t, filepath.Join(a.Paths.ConsoleTLSDir, "portail.entreprise.fr.key")); got != c.KeyPEM {
		t.Error("key not installed")
	}
	if res := run(p); !res.OK || !strings.Contains(res.Output, "déjà à jour") {
		t.Errorf("again: %+v", res)
	}
	if res := run(dcproto.ConsoleCertsPayload{Generation: 2, Certs: []dcproto.ConsoleCert{}}); !res.OK || !strings.Contains(res.Output, "retirés") {
		t.Errorf("removal: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(a.Paths.ConsoleTLSDir, "portail.entreprise.fr.crt")); !os.IsNotExist(err) {
		t.Errorf("certificate left: %v", err)
	}
	bad := c
	bad.Hostname = "../../etc/x"
	if res := run(dcproto.ConsoleCertsPayload{Generation: 3, Certs: []dcproto.ConsoleCert{bad}}); res.OK {
		t.Error("path in host name accepted")
	}
}

func TestConsoleIssuedCert(t *testing.T) {
	a, _ := testAgent(t, "dc2", "ENTREPRISE.LAN")
	root := filepath.Dir(filepath.Dir(a.Paths.StateDir))
	a.Paths.ConsoleTLSDir = filepath.Join(root, "var/lib/libreds/tls/public")
	tlsDir := filepath.Dir(a.Paths.ConsoleTLSDir)
	if names := consoleNames(tlsDir); names != nil {
		t.Fatalf("names without console = %v", names)
	}
	// The console's own certificate gives the names to announce.
	if _, err := selftls.Ensure(tlsDir, []string{"dc2.entreprise.lan", "dc2", "10.0.1.6"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := consoleNames(tlsDir); strings.Join(got, " ") != "dc2.entreprise.lan dc2 10.0.1.6" {
		t.Fatalf("names = %v", got)
	}
	if f := a.facts(context.Background()); len(f.ConsoleNames) != 3 {
		t.Fatalf("facts = %+v", f)
	}
	primary := filepath.Join(t.TempDir(), "tls")
	if _, err := selftls.Ensure(primary, []string{"dc1"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	ic, err := selftls.Issue(primary, []string{"dc2", "dc2.entreprise.lan"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(dcproto.ConsoleCertsPayload{Generation: 1, Certs: []dcproto.ConsoleCert{},
		Console: &dcproto.IssuedConsoleCert{Names: []string{"dc2", "dc2.entreprise.lan"}, CertPEM: ic.CertPEM, KeyPEM: ic.KeyPEM}})
	must(t, err)
	res := a.runJob(context.Background(), dcproto.Job{ID: 1, Kind: dcproto.JobConsoleCerts, Payload: b})
	if !res.OK || !strings.Contains(res.Output, "dc2.entreprise.lan") || strings.Contains(res.Output, "PRIVATE KEY") {
		t.Fatalf("install: %+v", res)
	}
	if st, err := os.Stat(filepath.Join(tlsDir, selftls.IssuedKey)); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %v, %v", st, err)
	}
	if _, err := selftls.LoadIssued(tlsDir, time.Now()); err != nil {
		t.Fatalf("console cannot load it: %v", err)
	}
	// A broken pair is refused and leaves the installed one.
	b, err = json.Marshal(dcproto.ConsoleCertsPayload{Generation: 2, Certs: []dcproto.ConsoleCert{},
		Console: &dcproto.IssuedConsoleCert{CertPEM: ic.CertPEM, KeyPEM: "x"}})
	must(t, err)
	if res := a.runJob(context.Background(), dcproto.Job{ID: 2, Kind: dcproto.JobConsoleCerts, Payload: b}); res.OK {
		t.Fatal("broken certificate accepted")
	}
	if got := read(t, filepath.Join(tlsDir, selftls.IssuedKey)); got != ic.KeyPEM {
		t.Error("installed key replaced")
	}
}

func TestFactsConsoleVersion(t *testing.T) {
	a, f := testAgent(t, "dc2", "ENTREPRISE.LAN")
	f.out["dpkg-query -W -f=${Version} libreds"] = "0.4.8\n"
	if got := a.facts(context.Background()).Console; got != "0.4.8" {
		t.Fatalf("console version = %q", got)
	}
}
