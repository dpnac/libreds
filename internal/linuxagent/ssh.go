package linuxagent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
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
//
// SSH public keys of directory accounts (Policy.SSHKeys): one
// authorized_keys file per account in sshKeysDir, added to sshd's
// AuthorizedKeysFile.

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
	// sshKeysDir holds the agent's authorized_keys files, named after the
	// account as sshd knows it (%u).
	sshKeysDir    = "/etc/ssh/libreds_authorized_keys"
	sshdDropInDir = "/etc/ssh/sshd_config.d"
	// defaultKeysFiles is sshd's default AuthorizedKeysFile.
	defaultKeysFiles = ".ssh/authorized_keys .ssh/authorized_keys2"
)

// SSHDOptions say what the sshd drop-in holds.
type SSHDOptions struct {
	// CA: the user certificate authority (TrustedUserCAKeys, RevokedKeys,
	// principals command).
	CA bool
	// HostCert: the host certificate.
	HostCert bool
	// KeysFiles is the AuthorizedKeysFile value; empty: not set.
	KeysFiles string
}

// SSHDConf is the sshd drop-in.
func SSHDConf(o SSHDOptions) string {
	var b strings.Builder
	b.WriteString(header)
	if o.KeysFiles != "" {
		b.WriteString("AuthorizedKeysFile " + o.KeysFiles + "\n")
	}
	if o.CA {
		b.WriteString("TrustedUserCAKeys " + sshUserCAFile + "\n")
		b.WriteString("RevokedKeys " + sshRevoked + "\n")
		b.WriteString("AuthorizedPrincipalsCommand " + PrincipalsCommand + " ssh-principals %u\n")
		b.WriteString("AuthorizedPrincipalsCommandUser nobody\n")
	}
	if o.HostCert {
		b.WriteString("HostCertificate " + sshHostCert + "\n")
	}
	return b.String()
}

// WritesSSHKeys implements agent.SSHKeysSystem.
func (a *Linux) WritesSSHKeys() bool { return true }

// sshInstalled: the OpenSSH server is there.
func (a *Linux) sshInstalled() bool {
	_, err := os.Stat(a.path(sshdConfig))
	return err == nil
}

// sshdTestTimeout bounds sshd -T, run at every sync.
const sshdTestTimeout = 10 * time.Second

// sshPassword reads the effective configuration of sshd (sshd -T) and
// tells whether it accepts passwords: agentproto.SSHPasswordAllowed or
// SSHPasswordRefused, empty without sshd or when it cannot be read.
func (a *Linux) sshPassword() string {
	if !a.sshInstalled() {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), sshdTestTimeout)
	defer cancel()
	out, err := a.Run(ctx, "sshd", "-T")
	if err != nil {
		return ""
	}
	return SSHPasswordFrom(out)
}

// SSHPasswordFrom reads the output of sshd -T: passwords are accepted by
// PasswordAuthentication, or by keyboard-interactive when sshd asks PAM.
func SSHPasswordFrom(out []byte) string {
	v := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		k, val, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok {
			v[strings.ToLower(k)] = strings.ToLower(strings.TrimSpace(val))
		}
	}
	pw, ok := v["passwordauthentication"]
	if !ok {
		return ""
	}
	kbd := v["kbdinteractiveauthentication"]
	if kbd == "" {
		kbd = v["challengeresponseauthentication"] // OpenSSH before 8.7
	}
	if pw == "yes" || (kbd == "yes" && v["usepam"] == "yes") {
		return agentproto.SSHPasswordAllowed
	}
	return agentproto.SSHPasswordRefused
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
	return a.applySSH(ctx, st.Policy, true)
}

// applySSH writes or removes the sshd configuration (certificate
// authority, account keys); reload forces a reload (new host
// certificate).
func (a *Linux) applySSH(ctx context.Context, pol agentproto.Policy, reload bool) error {
	if !a.sshInstalled() {
		return nil
	}
	p := pol.SSH
	withCA := p != nil && len(p.UserCAKeys) > 0
	withKeys := len(pol.SSHKeys) > 0
	if err := a.applySSHKeys(pol); err != nil {
		return err
	}
	if !withCA && !withKeys {
		return a.removeSSH(ctx)
	}
	main, err := os.ReadFile(a.path(sshdConfig))
	if err != nil {
		return fmt.Errorf("lire %s : %w", sshdConfig, err)
	}
	if !includesDropIns(string(main)) {
		return fmt.Errorf("%s n'inclut pas /etc/ssh/sshd_config.d/*.conf : SSH non configuré", sshdConfig)
	}
	caChanged := false
	if withCA {
		if caChanged, err = a.applySSHCA(p); err != nil {
			return err
		}
	} else if caChanged, err = a.removeFiles(sshUserCAFile, sshHostCert, sshRevoked); err != nil {
		return err
	}
	_, certErr := os.Stat(a.path(sshHostCert))
	o := SSHDOptions{CA: withCA, HostCert: withCA && certErr == nil}
	if withKeys {
		if o.KeysFiles, err = a.keysFiles(string(main)); err != nil {
			return err
		}
	}
	conf := SSHDConf(o)
	old, oldErr := os.ReadFile(a.path(sshdDropIn))
	confChanged, err := a.put(sshdDropIn, []byte(conf), 0o644)
	if err != nil {
		return err
	}
	if !caChanged && !confChanged && !reload {
		return a.checkKeysFile(ctx, withKeys)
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
		a.Log.Info("configuration SSH mise à jour", "fichier", sshdDropIn)
	}
	if err := a.reloadSSHD(ctx); err != nil {
		return err
	}
	return a.checkKeysFile(ctx, withKeys)
}

// checkKeysFile asks sshd which AuthorizedKeysFile it uses, each time its
// configuration files change: sshd keeps the first value it reads, so a
// value set in sshd_config before its Include, or by a tool rewriting it
// later, would hide the accounts' keys without a word.
func (a *Linux) checkKeysFile(ctx context.Context, withKeys bool) error {
	if !withKeys {
		a.sshdChecked = ""
		return nil
	}
	seen := a.sshdFingerprint()
	if seen == a.sshdChecked {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, sshdTestTimeout)
	defer cancel()
	out, err := a.Run(ctx, "sshd", "-T")
	if err != nil {
		return fmt.Errorf("sshd -T : %w", err)
	}
	if v, ok := sshdOption(out, "authorizedkeysfile"); ok && !slices.Contains(strings.Fields(v), sshKeysDir+"/%u") {
		return fmt.Errorf("sshd cherche les clés dans « %s » sans %s/%%u : AuthorizedKeysFile est défini avant l'Include de %s ; les clés des comptes sont refusées",
			v, sshKeysDir, sshdConfig)
	}
	a.sshdChecked = seen
	return nil
}

// sshdOption reads an option of the output of sshd -T.
func sshdOption(out []byte, name string) (string, bool) {
	for _, l := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		if strings.EqualFold(k, name) {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// sshdFingerprint sums sshd_config and its drop-ins.
func (a *Linux) sshdFingerprint() string {
	h := sha256.New()
	main, _ := os.ReadFile(a.path(sshdConfig))
	h.Write(main)
	entries, _ := os.ReadDir(a.path(sshdDropInDir))
	for _, e := range entries {
		data, _ := os.ReadFile(filepath.Join(a.path(sshdDropInDir), e.Name()))
		fmt.Fprintf(h, "\x00%s\x00%d\x00", e.Name(), len(data))
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// applySSHCA writes the user CA keys and the revocation list; it reports
// whether the keys changed (sshd reads the list at each connection).
func (a *Linux) applySSHCA(p *agentproto.SSHPolicy) (bool, error) {
	ca := header + strings.Join(p.UserCAKeys, "\n") + "\n"
	caChanged, err := a.put(sshUserCAFile, []byte(ca), 0o644)
	if err != nil {
		return false, err
	}
	krl, err := revocationList(p)
	if err != nil {
		return false, err
	}
	// Binary, without the agent's header: written as is (put would keep
	// the former list as an administrator's file).
	if cur, err := os.ReadFile(a.path(sshRevoked)); err != nil || !bytes.Equal(cur, krl) {
		if err := agent.WriteAtomic(a.path(sshRevoked), krl, 0o644); err != nil {
			return false, err //nolint:wrapcheck // explicit.
		}
		a.Log.Info("certificats SSH révoqués mis à jour", "nombre", len(p.RevokedSerials))
	}
	return caChanged, nil
}

// removeFiles removes files of the agent; it reports whether one was
// there.
func (a *Linux) removeFiles(files ...string) (bool, error) {
	removed := false
	for _, f := range files {
		err := os.Remove(a.path(f))
		switch {
		case err == nil:
			removed = true
		case !errors.Is(err, os.ErrNotExist):
			return removed, fmt.Errorf("retirer %s : %w", f, err)
		}
	}
	return removed, nil
}

// accountFiles are the names sshd may give an account (%u): SSSD reports
// the name the client logged in with, in lower case: the login, with the
// domain (always without short names), NETBIOS\login or the UPN. A name
// of a local account (/etc/passwd) is left out: NSS reads the local file
// first, so the directory account's keys would open the local account.
func accountFiles(u agentproto.SSHUserKeys, p agentproto.Policy, local map[string]bool) []string {
	login := strings.ToLower(strings.TrimSpace(u.User))
	if login == "" || strings.ContainsAny(login, "@\\") {
		return nil
	}
	domain := strings.ToLower(p.Domain.Name)
	names := []string{login + "@" + domain}
	if p.ShortNames {
		names = append([]string{login}, names...)
	}
	if nb := strings.ToLower(p.Domain.NetBIOS); nb != "" {
		names = append(names, nb+"\\"+login)
	}
	if upn := strings.ToLower(strings.TrimSpace(u.UPN)); strings.Count(upn, "@") == 1 && !strings.HasPrefix(upn, "@") && !strings.HasSuffix(upn, "@") {
		names = append(names, upn)
	}
	var out []string
	for _, n := range names {
		ok := domain != "" || !strings.HasSuffix(n, "@")
		ok = ok && !strings.HasPrefix(n, ".") && !strings.ContainsFunc(n, func(r rune) bool { return r == '/' || r < ' ' || r == 0x7f || r == ':' })
		if ok && !local[n] && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// localAccounts lists the names of /etc/passwd.
func (a *Linux) localAccounts() map[string]bool {
	out := map[string]bool{}
	data, err := os.ReadFile(a.path(passwdFile))
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(data), "\n") {
		if name, _, ok := strings.Cut(l, ":"); ok && name != "" {
			out[strings.ToLower(name)] = true
		}
	}
	return out
}

// applySSHKeys writes one authorized_keys file per name of each account of
// the policy and removes the others; sshd reads them at each connection. A
// name two accounts claim is left out.
func (a *Linux) applySSHKeys(p agentproto.Policy) error {
	dir := a.path(sshKeysDir)
	if len(p.SSHKeys) == 0 {
		if _, err := os.Stat(dir); err == nil {
			if err := os.RemoveAll(dir); err != nil {
				return fmt.Errorf("retirer %s : %w", sshKeysDir, err)
			}
			a.Log.Info("clés SSH des comptes retirées")
		}
		return nil
	}
	if err := mkdirPublic(dir); err != nil {
		return err
	}
	local := a.localAccounts()
	files := map[string]string{}
	owner := map[string]string{}
	clash := map[string]bool{}
	for _, u := range p.SSHKeys {
		names := accountFiles(u, p, local)
		if len(names) == 0 {
			a.Log.Warn("compte ignoré pour les clés SSH", "compte", u.User)
			continue
		}
		var b strings.Builder
		b.WriteString(header)
		for _, k := range u.Keys {
			if k = strings.TrimSpace(k); k != "" && !strings.ContainsAny(k, "\r\n\x00") {
				b.WriteString(k + "\n")
			}
		}
		for _, n := range names {
			if o, ok := owner[n]; ok && o != u.User {
				clash[n] = true
				continue
			}
			owner[n], files[n] = u.User, b.String()
		}
	}
	for n := range clash {
		a.Log.Warn("nom porté par deux comptes : clés SSH non écrites sous ce nom", "nom", n)
		delete(files, n)
	}
	written := 0
	for name, content := range files {
		f := filepath.Join(dir, name)
		if cur, err := os.ReadFile(f); err == nil && string(cur) == content {
			if st, err := os.Lstat(f); err == nil && st.Mode().IsRegular() && st.Mode().Perm() == 0o644 {
				continue
			}
		}
		if err := agent.WriteAtomic(f, []byte(content), 0o644); err != nil {
			return err //nolint:wrapcheck // explicit.
		}
		written++
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("lire %s : %w", sshKeysDir, err)
	}
	removed := 0
	for _, e := range entries {
		if _, ok := files[e.Name()]; !ok {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return fmt.Errorf("retirer %s : %w", e.Name(), err)
			}
			removed++
		}
	}
	if written > 0 || removed > 0 {
		a.Log.Info("clés SSH des comptes mises à jour", "fichiers", len(files), "écrits", written, "retirés", removed)
	}
	return nil
}

// keysFiles is the AuthorizedKeysFile of the drop-in: what sshd used so
// far (the other drop-ins, then sshd_config, else the default) followed by
// the agent's directory. sshd keeps the first value it reads: a drop-in
// read before the agent's that sets it would hide the accounts' keys.
func (a *Linux) keysFiles(main string) (string, error) {
	ours := sshKeysDir + "/%u"
	base := ""
	entries, _ := os.ReadDir(a.path(sshdDropInDir))
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".conf") || filepath.Join(sshdDropInDir, name) == sshdDropIn {
			continue
		}
		data, err := os.ReadFile(filepath.Join(a.path(sshdDropInDir), name))
		if err != nil {
			continue
		}
		if v := authorizedKeysFile(string(data)); v != "" {
			if name < filepath.Base(sshdDropIn) {
				return "", fmt.Errorf("%s/%s définit AuthorizedKeysFile avant %s : les clés des comptes ne seraient pas lues", sshdDropInDir, name, sshdDropIn)
			}
			if base == "" {
				base = v
			}
		}
	}
	if v := authorizedKeysFile(main); v != "" && base == "" {
		base = v
	}
	if base == "" {
		base = defaultKeysFiles
	}
	var out []string
	for _, f := range strings.Fields(base) {
		if !strings.EqualFold(f, "none") && f != ours {
			out = append(out, f)
		}
	}
	return strings.Join(append(out, ours), " "), nil
}

// authorizedKeysFile returns the AuthorizedKeysFile of a configuration,
// outside Match blocks; "" if none.
func authorizedKeysFile(conf string) string {
	for _, l := range strings.Split(conf, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if strings.EqualFold(f[0], "Match") {
			return ""
		}
		if strings.EqualFold(f[0], "AuthorizedKeysFile") && len(f) > 1 {
			return strings.Join(f[1:], " ")
		}
	}
	return ""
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

// removeSSH removes what the agent wrote for sshd.
func (a *Linux) removeSSH(ctx context.Context) error {
	removed, err := a.removeFiles(sshdDropIn, sshUserCAFile, sshHostCert, sshRevoked)
	if err != nil || !removed {
		return err
	}
	a.Log.Info("configuration SSH retirée")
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
