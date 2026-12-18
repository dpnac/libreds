package dcagent

import (
	"bytes"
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
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/dpnac/libreds/internal/dcproto"
)

// Smart card logon (PKINIT): Samba's KDC (Heimdal) reads a [kdc] section
// from a second krb5.conf file, named with /etc/krb5.conf in KRB5_CONFIG
// by a systemd drop-in, so /etc/krb5.conf itself is left alone. The KDC
// key never leaves the controller: the console signs a certificate for
// its request. The CRL is replaced in place (the KDC reads it again);
// anything else changed restarts samba-ad-dc.

// pkinitKeyBits is the size of the KDC's RSA key.
const pkinitKeyBits = 2048

// pkinitHeader starts the files the companion writes.
const pkinitHeader = "# Managed by libreds-dc (LibreDS): local changes are overwritten.\n"

// pkinitRuntime is the state of PKINIT between two policy requests.
type pkinitRuntime struct {
	mu sync.Mutex
	// csr is the request for the current key, made once.
	csr    string
	csrKey []byte
	// revision applied and last error, reported to the console.
	revision string
	err      string
}

func (a *Agent) pkinitDir() string { return filepath.Join(a.Paths.StateDir, "pkinit") }

func (a *Agent) pkinitFile(name string) string { return filepath.Join(a.pkinitDir(), name) }

func (a *Agent) pkinitDropIn() string {
	return filepath.Join(a.Paths.SystemdDir, "samba-ad-dc.service.d", "libreds-pkinit.conf")
}

// pkinitConf is the [kdc] section that turns PKINIT on.
func (a *Agent) pkinitConf() string {
	f := a.pkinitFile
	return pkinitHeader + "# Smart card logon (PKINIT) of Samba's KDC.\n[kdc]\n" +
		"\tenable-pkinit = yes\n" +
		"\tpkinit_identity = FILE:" + f("kdc.pem") + "," + f("kdc.key") + "\n" +
		"\tpkinit_anchors = FILE:" + f("ca.pem") + "\n" +
		"\tpkinit_revoke = FILE:" + f("crl.der") + "\n" +
		// The client's name must be the one of its certificate (UPN), and
		// the reply bound to the request (Windows' variant included).
		"\tpkinit_principal_in_certificate = yes\n" +
		"\tpkinit_win2k_require_binding = yes\n"
}

func (a *Agent) pkinitUnit() string {
	krb5 := a.Paths.Krb5Conf
	if krb5 == "" {
		krb5 = "/etc/krb5.conf"
	}
	return pkinitHeader + "# Smart card logon: the KDC reads its PKINIT settings from a second file.\n" +
		"[Service]\nEnvironment=KRB5_CONFIG=" + krb5 + ":" + a.pkinitFile("kdc.conf") + "\n"
}

// pkinitKey returns the KDC's key, made when absent.
func (a *Agent) pkinitKey() (*rsa.PrivateKey, error) {
	path := a.pkinitFile("kdc.key")
	data, err := os.ReadFile(path) //nolint:gosec // path from Paths.
	if err == nil {
		b, _ := pem.Decode(data)
		if b != nil {
			if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
				if rk, ok := k.(*rsa.PrivateKey); ok {
					return rk, nil
				}
			}
		}
		a.Log.Warn("unreadable KDC key replaced", "file", path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if err := a.pkinitMkdir(); err != nil {
		return nil, err
	}
	k, err := rsa.GenerateKey(rand.Reader, pkinitKeyBits)
	if err != nil {
		return nil, fmt.Errorf("KDC key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, fmt.Errorf("KDC key: %w", err)
	}
	if err := writeFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	a.Log.Info("KDC key created for smart card logon", "file", path)
	return k, nil
}

func (a *Agent) pkinitMkdir() error {
	if err := os.MkdirAll(a.pkinitDir(), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", a.pkinitDir(), err)
	}
	if err := os.Chmod(a.pkinitDir(), 0o700); err != nil { //nolint:gosec // a directory: 0700 is root only.
		return fmt.Errorf("chmod %s: %w", a.pkinitDir(), err)
	}
	return nil
}

// smartcardReport is sent with the policy request. Until the console
// asked for PKINIT once (key absent), it carries no request.
func (a *Agent) smartcardReport() *dcproto.SmartCardReport {
	t := &a.pkinit
	t.mu.Lock()
	rep := &dcproto.SmartCardReport{Revision: t.revision, Error: t.err}
	t.mu.Unlock()
	if _, err := os.Stat(a.pkinitFile("kdc.key")); err != nil {
		return rep
	}
	if cert, err := os.ReadFile(a.pkinitFile("kdc.pem")); err == nil { //nolint:gosec // path from Paths.
		rep.Certificate = string(cert)
	}
	csr, err := a.pkinitCSR()
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.CSR = csr
	return rep
}

// pkinitCSR is a request for the KDC key; the console decides the names.
func (a *Agent) pkinitCSR() (string, error) {
	k, err := a.pkinitKey()
	if err != nil {
		return "", err
	}
	pub := x509.MarshalPKCS1PublicKey(&k.PublicKey)
	t := &a.pkinit
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.csr != "" && bytes.Equal(t.csrKey, pub) {
		return t.csr, nil
	}
	host, _ := a.hostname()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: host}}, k)
	if err != nil {
		return "", fmt.Errorf("KDC certificate request: %w", err)
	}
	t.csr, t.csrKey = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), pub
	return t.csr, nil
}

func (a *Agent) setPKINIT(revision string, err error) {
	t := &a.pkinit
	t.mu.Lock()
	defer t.mu.Unlock()
	t.revision, t.err = revision, ""
	if err != nil {
		t.err = err.Error()
	}
}

// applySmartCard configures PKINIT, or removes it when the console sends
// nothing (smart cards off).
func (a *Agent) applySmartCard(ctx context.Context, p *dcproto.SmartCard) error {
	var err error
	if p == nil {
		err = a.removePKINIT(ctx)
	} else {
		err = a.configurePKINIT(ctx, p)
	}
	if err != nil {
		err = fmt.Errorf("cartes à puce : %w", err)
		a.setPKINIT("", err)
		return err
	}
	if p == nil {
		a.setPKINIT("", nil)
	} else {
		a.setPKINIT(p.Revision, nil)
	}
	return nil
}

// errNoKDCCertificate: the console has not signed a certificate yet.
var errNoKDCCertificate = errors.New("certificat KDC pas encore reçu de la console")

func (a *Agent) configurePKINIT(ctx context.Context, p *dcproto.SmartCard) error {
	k, err := a.pkinitKey()
	if err != nil {
		return err
	}
	ca, err := parseCertPEM([]byte(p.CA))
	if err != nil {
		return fmt.Errorf("autorité reçue illisible : %w", err)
	}
	if _, err := x509.ParseRevocationList(p.CRL); err != nil {
		return fmt.Errorf("liste de révocation reçue illisible : %w", err)
	}
	certPEM := []byte(p.Certificate)
	if p.Certificate == "" {
		certPEM, _ = os.ReadFile(a.pkinitFile("kdc.pem")) //nolint:gosec // path from Paths.
	}
	if len(certPEM) == 0 {
		return errNoKDCCertificate
	}
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return fmt.Errorf("certificat KDC illisible : %w", err)
	}
	if err := cert.CheckSignatureFrom(ca); err != nil {
		return fmt.Errorf("certificat KDC d'une autre autorité : %w", err)
	}
	if !k.PublicKey.Equal(cert.PublicKey) {
		if p.Certificate == "" {
			// A new key: the console signs it at the next request.
			return errNoKDCCertificate
		}
		return errors.New("certificat KDC signé pour une autre clé")
	}
	// The CRL alone: read again by the KDC, no restart.
	if err := a.pkinitWrite("crl.der", p.CRL, 0o644); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{"ca.pem", []byte(p.CA)}, {"kdc.pem", certPEM}, {"kdc.conf", []byte(a.pkinitConf())}} {
		if err := a.pkinitWrite(f.name, f.data, 0o644); err != nil {
			return err
		}
	}
	unit := []byte(a.pkinitUnit())
	if cur, err := os.ReadFile(a.pkinitDropIn()); err != nil || !bytes.Equal(cur, unit) { //nolint:gosec // path from Paths.
		if err := writeFile(a.pkinitDropIn(), unit, 0o644); err != nil {
			return err
		}
		if _, err := a.runner.Run(ctx, nil, "systemctl", "daemon-reload"); err != nil {
			return fmt.Errorf("systemctl daemon-reload : %w", err)
		}
	}
	// Restart Samba when what it read at start changed (applied records
	// what it runs with, so a failed restart is tried again).
	want := a.pkinitDigest(unit)
	applied, _ := os.ReadFile(a.pkinitFile("applied")) //nolint:gosec // path from Paths.
	if string(applied) == want {
		return nil
	}
	if err := a.restartSamba(ctx); err != nil {
		return err
	}
	a.Log.Info("smart card logon (PKINIT) configured, Samba restarted", "kdc_certificate_until", cert.NotAfter)
	return writeFile(a.pkinitFile("applied"), []byte(want), 0o600)
}

// pkinitDigest sums what Samba reads at start: the drop-in, the [kdc]
// section, the KDC certificate and key, the authority.
func (a *Agent) pkinitDigest(unit []byte) string {
	h := sha256.New()
	h.Write(unit)
	for _, name := range []string{"kdc.conf", "kdc.pem", "kdc.key", "ca.pem"} {
		data, _ := os.ReadFile(a.pkinitFile(name)) //nolint:gosec // path from Paths.
		h.Write(data)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (a *Agent) pkinitWrite(name string, data []byte, mode os.FileMode) error {
	if cur, err := os.ReadFile(a.pkinitFile(name)); err == nil && bytes.Equal(cur, data) { //nolint:gosec // path from Paths.
		return nil
	}
	if err := a.pkinitMkdir(); err != nil {
		return err
	}
	return writeFile(a.pkinitFile(name), data, mode)
}

func (a *Agent) restartSamba(ctx context.Context) error {
	if a.sambaRestart != nil {
		return a.sambaRestart(ctx)
	}
	if out, err := a.runner.Run(ctx, nil, "systemctl", "restart", "samba-ad-dc"); err != nil {
		return fmt.Errorf("samba-ad-dc non relancé : %s", firstLine(out+" "+err.Error()))
	}
	return nil
}

// removePKINIT turns PKINIT off: the drop-in goes, Samba restarts if it
// ran with PKINIT, then the files go.
func (a *Agent) removePKINIT(ctx context.Context) error {
	err := os.Remove(a.pkinitDropIn())
	switch {
	case err == nil:
		if _, err := a.runner.Run(ctx, nil, "systemctl", "daemon-reload"); err != nil {
			return fmt.Errorf("systemctl daemon-reload : %w", err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("remove %s: %w", a.pkinitDropIn(), err)
	}
	if _, err := os.Stat(a.pkinitFile("applied")); err == nil {
		if err := a.restartSamba(ctx); err != nil {
			return err
		}
		a.Log.Info("smart card logon (PKINIT) turned off, Samba restarted")
	}
	if err := os.RemoveAll(a.pkinitDir()); err != nil {
		return fmt.Errorf("remove %s: %w", a.pkinitDir(), err)
	}
	t := &a.pkinit
	t.mu.Lock()
	t.csr, t.csrKey = "", nil
	t.mu.Unlock()
	return nil
}

func parseCertPEM(data []byte) (*x509.Certificate, error) {
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, errors.New("PEM CERTIFICATE attendu")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return c, nil
}
