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
