package linuxagent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/sshkrl"
)

// SSH certificate authority: sshd trusts the user CA for directory
// accounts only (ssh-principals) and presents a host certificate. Keys and
// passwords keep working beside them.

const (
	sshdConfig    = "/etc/ssh/sshd_config"
	sshdDropIn    = "/etc/ssh/sshd_config.d/libreds.conf"
	sshUserCAFile = "/etc/ssh/libreds_user_ca.pub"
	// sshRevoked lists the revoked user certificates (KRL); sshd refuses
	// every key when RevokedKeys names a missing file, so it is always
	// written, empty when nothing is revoked.
	sshRevoked = "/etc/ssh/libreds_revoked.krl"
	sshHostKey = "/etc/ssh/ssh_host_ed25519_key.pub"
	// sshHostCert is the agent's own file: sshd pairs it with the host key
	// it certifies.
	sshHostCert = "/etc/ssh/libreds_host_cert.pub"
	// PrincipalsCommand is the command sshd runs to know the principals a
	// user certificate must hold for an account.
	PrincipalsCommand = "/usr/bin/libreds-agent"
	passwdFile        = "/etc/passwd"
)

// SSHDConf is the sshd drop-in; withCert adds the host certificate.
func SSHDConf(withCert bool) string {
	var b strings.Builder
	b.WriteString(header)
	b.WriteString("TrustedUserCAKeys " + sshUserCAFile + "\n")
	b.WriteString("RevokedKeys " + sshRevoked + "\n")
	b.WriteString("AuthorizedPrincipalsCommand " + PrincipalsCommand + " ssh-principals %u\n")
	b.WriteString("AuthorizedPrincipalsCommandUser nobody\n")
	if withCert {
		b.WriteString("HostCertificate " + sshHostCert + "\n")
	}
	return b.String()
}

// sshInstalled: the OpenSSH server is there.
func (a *Linux) sshInstalled() bool {
	_, err := os.Stat(a.path(sshdConfig))
	return err == nil
}

// SSHHostKey implements agent.SSHHostSystem: the ed25519 host key and the
// certificate the agent installed for it.
func (a *Linux) SSHHostKey() (agentproto.SSHHost, bool) {
	if !a.sshInstalled() {
		return agentproto.SSHHost{}, false
	}
	key, err := os.ReadFile(a.path(sshHostKey))
	if err != nil || len(bytes.TrimSpace(key)) == 0 {
		return agentproto.SSHHost{}, false
	}
	cert, _ := os.ReadFile(a.path(sshHostCert))
	return agentproto.SSHHost{PublicKey: strings.TrimSpace(string(key)), Certificate: strings.TrimSpace(string(cert))}, true
}

// InstallSSHHostCertificate implements agent.SSHHostSystem: it checks that
// the certificate is for the host key, writes it and reloads sshd.
func (a *Linux) InstallSSHHostCertificate(ctx context.Context, st *agent.State, cert string) error {
	h, ok := a.SSHHostKey()
	if !ok {
		return errors.New("clé d'hôte SSH ed25519 absente")
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cert))
	if err != nil {
		return fmt.Errorf("certificat d'hôte illisible : %w", err)
	}
	hk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(h.PublicKey))
	if err != nil {
		return fmt.Errorf("clé d'hôte illisible : %w", err)
	}
	c, isCert := k.(*ssh.Certificate)
	if !isCert || c.CertType != ssh.HostCert || !bytes.Equal(c.Key.Marshal(), hk.Marshal()) {
		return errors.New("le certificat reçu n'est pas celui de la clé d'hôte")
	}
	if err := agent.WriteAtomic(a.path(sshHostCert), []byte(strings.TrimSpace(cert)+"\n"), 0o644); err != nil {
		return err //nolint:wrapcheck // explicit.
	}
	return a.applySSH(ctx, st.Policy.SSH, true)
}

// applySSH writes or removes the sshd configuration; reload forces a reload
// (new host certificate).
func (a *Linux) applySSH(ctx context.Context, p *agentproto.SSHPolicy, reload bool) error {
	if !a.sshInstalled() {
		return nil
	}
	if p == nil || len(p.UserCAKeys) == 0 {
		return a.removeSSH(ctx)
	}
	main, err := os.ReadFile(a.path(sshdConfig))
	if err != nil {
		return fmt.Errorf("lire %s : %w", sshdConfig, err)
	}
	if !includesDropIns(string(main)) {
		return fmt.Errorf("%s n'inclut pas /etc/ssh/sshd_config.d/*.conf : certificats SSH non configurés", sshdConfig)
	}
	ca := header + strings.Join(p.UserCAKeys, "\n") + "\n"
	caChanged, err := a.put(sshUserCAFile, []byte(ca), 0o644)
	if err != nil {
		return err
	}
	krl, err := revocationList(p)
	if err != nil {
		return err
	}
	// sshd reads the list for each connection: no reload needed.
	// Binary, without the agent's header: written as is (put would keep
	// the former list as an administrator's file).
	krlChanged := false
	if cur, err := os.ReadFile(a.path(sshRevoked)); err != nil || !bytes.Equal(cur, krl) {
		if err := agent.WriteAtomic(a.path(sshRevoked), krl, 0o644); err != nil {
			return err //nolint:wrapcheck // explicit.
		}
		krlChanged = true
	}
	if krlChanged {
		a.Log.Info("certificats SSH révoqués mis à jour", "nombre", len(p.RevokedSerials))
	}
	_, certErr := os.Stat(a.path(sshHostCert))
	conf := SSHDConf(certErr == nil)
	old, oldErr := os.ReadFile(a.path(sshdDropIn))
	confChanged, err := a.put(sshdDropIn, []byte(conf), 0o644)
	if err != nil {
		return err
	}
	if !caChanged && !confChanged && !reload {
		return nil
	}
	if _, err := a.Run(ctx, "sshd", "-t"); err != nil {
		// Never leave sshd with a configuration it refuses.
		if oldErr == nil {
			_ = agent.WriteAtomic(a.path(sshdDropIn), old, 0o644)
		} else {
			_ = os.Remove(a.path(sshdDropIn))
		}
		return fmt.Errorf("configuration refusée par sshd -t : %w", err)
	}
	if confChanged || caChanged {
		a.Log.Info("certificats SSH configurés", "fichier", sshdDropIn)
	}
	return a.reloadSSHD(ctx)
}

// revocationList is the KRL of the policy's revoked user certificates.
func revocationList(p *agentproto.SSHPolicy) ([]byte, error) {
	cas := make([]ssh.PublicKey, 0, len(p.UserCAKeys))
	for _, line := range p.UserCAKeys {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("clé de l'autorité SSH illisible : %w", err)
		}
		cas = append(cas, k)
	}
	// Fixed version and date: the same list gives the same file.
	return sshkrl.Marshal(cas, p.RevokedSerials, 1, time.Unix(0, 0)), nil
}

// removeSSH removes what the agent wrote for the authority.
func (a *Linux) removeSSH(ctx context.Context) error {
	removed := false
	for _, f := range []string{sshdDropIn, sshUserCAFile, sshHostCert, sshRevoked} {
		err := os.Remove(a.path(f))
		switch {
		case err == nil:
			removed = true
		case !errors.Is(err, os.ErrNotExist):
			return fmt.Errorf("retirer %s : %w", f, err)
		}
	}
	if !removed {
		return nil
	}
	a.Log.Info("certificats SSH retirés")
	return a.reloadSSHD(ctx)
}

// reloadSSHD reloads the running sshd (ssh on Debian, sshd elsewhere);
// with socket activation each connection reads the configuration.
func (a *Linux) reloadSSHD(ctx context.Context) error {
	for _, unit := range []string{"ssh", "sshd"} {
		if a.active(ctx, unit) {
			if _, err := a.Run(ctx, "systemctl", "reload", unit); err != nil {
				return fmt.Errorf("recharger %s : %w", unit, err)
			}
			return nil
		}
	}
	return nil
}

// includesDropIns tells whether sshd_config reads sshd_config.d.
func includesDropIns(conf string) bool {
	for _, l := range strings.Split(conf, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && strings.EqualFold(f[0], "Include") && strings.Contains(l, "sshd_config.d/") {
			return true
		}
	}
	return false
}

// Principals writes the principals a user certificate must hold to open a
// session as user: none for local accounts (root, accounts in /etc/passwd),
// the name itself for directory accounts. sshd runs it as nobody.
func Principals(w io.Writer, user string, passwd io.Reader) error {
	if user == "" || strings.ContainsFunc(user, func(r rune) bool { return r <= ' ' || r == ':' || r == 0x7f }) {
		return nil
	}
	sc := bufio.NewScanner(passwd)
	for sc.Scan() {
		name, _, _ := strings.Cut(sc.Text(), ":")
		if name == user {
			return nil
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read %s: %w", passwdFile, err)
	}
	_, err := fmt.Fprintln(w, strings.ToLower(user))
	return err //nolint:wrapcheck // stdout.
}

// SSHPrincipals is the ssh-principals command.
func SSHPrincipals(w io.Writer, user string) error {
	f, err := os.Open(passwdFile)
	if err != nil {
		return fmt.Errorf("open %s: %w", passwdFile, err)
	}
	defer f.Close()
	return Principals(w, user, f)
}
