package dcagent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/pubcert"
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
