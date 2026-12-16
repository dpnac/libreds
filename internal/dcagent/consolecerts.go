package dcagent

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/pubcert"
	"github.com/dpnac/libreds/internal/selftls"
)

// consoleUser owns the console's files.
const consoleUser = "libreds"

// consoleCerts installs the public endpoints' certificates for the LibreDS
// console of this host. The console reloads them by itself.
func (a *Agent) consoleCerts(l *log, p dcproto.ConsoleCertsPayload) error {
	dir := a.Paths.ConsoleTLSDir
	tlsDir := filepath.Dir(dir)
	data := filepath.Dir(tlsDir)
	if _, err := os.Stat(data); errors.Is(err, fs.ErrNotExist) {
		l.printf("pas de console LibreDS sur cet hôte (%s absent) : rien à installer", data)
		return nil
	}
	uid, gid := -1, -1
	if u, err := user.Lookup(consoleUser); err == nil {
		uid, _ = strconv.Atoi(u.Uid)
		gid, _ = strconv.Atoi(u.Gid)
	} else {
		l.printf("utilisateur %s introuvable : fichiers laissés à root", consoleUser)
	}
	if _, err := os.Stat(tlsDir); errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(tlsDir, 0o750); err != nil {
			return fmt.Errorf("création de %s : %w", tlsDir, err)
		}
		if uid >= 0 {
			if err := os.Chown(tlsDir, uid, gid); err != nil {
				return fmt.Errorf("propriétaire de %s : %w", tlsDir, err)
			}
		}
	}
	changed, err := pubcert.Write(dir, p.Certs, uid, gid)
	if err != nil {
		return fmt.Errorf("certificats de la console : %w", err)
	}
	if p.Console != nil {
		if err := writeIssued(tlsDir, *p.Console, uid, gid); err != nil {
			return err
		}
		l.printf("certificat de la console émis par l'autorité du contrôleur principal installé (%s) ; la console le charge d'elle-même",
			strings.Join(p.Console.Names, ", "))
	}
	names := make([]string, 0, len(p.Certs))
	for _, c := range p.Certs {
		names = append(names, c.Hostname)
	}
	switch {
	case !changed:
		l.printf("certificats publics déjà à jour (%d)", len(names))
	case len(names) == 0:
		l.printf("certificats publics retirés de %s", dir)
	default:
		l.printf("certificats publics installés dans %s : %s ; la console les charge d'elle-même", dir, strings.Join(names, ", "))
	}
	return nil
}

// consoleNames returns the names of the automatic certificate of this
// host's console (tlsDir/console.crt), or nil when there is none.
func consoleNames(tlsDir string) []string {
	data, err := os.ReadFile(filepath.Join(tlsDir, selftls.LeafCert))
	if err != nil {
		return nil
	}
	b, _ := pem.Decode(data)
	if b == nil {
		return nil
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil
	}
	names := slices.Clone(c.DNSNames)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	return names
}

// writeIssued installs the certificate issued by the primary for this
// host's console (selftls.IssuedCert and IssuedKey in tlsDir).
func writeIssued(tlsDir string, c dcproto.IssuedConsoleCert, uid, gid int) error {
	if _, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM)); err != nil {
		return fmt.Errorf("certificat de la console invalide : %w", err)
	}
	for _, f := range []struct {
		name, data string
		mode       os.FileMode
	}{
		{selftls.IssuedKey, c.KeyPEM, 0o600},
		{selftls.IssuedCert, c.CertPEM, 0o644},
	} {
		path := filepath.Join(tlsDir, f.name)
		tmp, err := os.CreateTemp(tlsDir, "."+f.name+".*")
		if err != nil {
			return fmt.Errorf("écriture de %s : %w", path, err)
		}
		_, werr := tmp.WriteString(f.data)
		if err := errors.Join(werr, tmp.Close()); err != nil {
			_ = os.Remove(tmp.Name())
			return fmt.Errorf("écriture de %s : %w", path, err)
		}
		if err := os.Chmod(tmp.Name(), f.mode); err != nil {
			_ = os.Remove(tmp.Name())
			return fmt.Errorf("droits de %s : %w", path, err)
		}
		if uid >= 0 {
			if err := os.Chown(tmp.Name(), uid, gid); err != nil {
				_ = os.Remove(tmp.Name())
				return fmt.Errorf("propriétaire de %s : %w", path, err)
			}
		}
		if err := os.Rename(tmp.Name(), path); err != nil {
			_ = os.Remove(tmp.Name())
			return fmt.Errorf("écriture de %s : %w", path, err)
		}
	}
	return nil
}
