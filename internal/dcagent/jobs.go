package dcagent

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
)

// checkHostname refuses to touch a host whose name is not the planned one.
func (a *Agent) checkHostname(want string) error {
	h, err := a.hostname()
	if err != nil {
		return fmt.Errorf("nom d'hôte : %w", err)
	}
	short, _, _ := strings.Cut(strings.ToLower(h), ".")
	if short != want {
		return fmt.Errorf("le nom d'hôte de la machine est %q, la console attend %q", short, want)
	}
	return nil
}

// provisionedRealm returns the realm of an existing Samba AD configuration.
func (a *Agent) provisionedRealm(_ context.Context) string {
	if !exists(filepath.Join(a.Paths.SambaPriv, "sam.ldb")) {
		return ""
	}
	f, err := os.Open(a.Paths.SambaConf)
	if err != nil {
		return "?"
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "realm") {
			return strings.ToUpper(strings.TrimSpace(v))
		}
	}
	return "?"
}

// prepareHost stops the file-server services and moves smb.conf aside:
// samba-ad-dc runs its own smbd.
func (a *Agent) prepareHost(ctx context.Context, l *log) error {
	for _, args := range [][]string{
		{"disable", "--now", "smbd", "nmbd", "winbind"},
		{"mask", "smbd", "nmbd", "winbind"},
	} {
		if _, err := a.run(ctx, l, nil, "systemctl", args...); err != nil {
			l.printf("(ignoré : ces services peuvent ne pas être installés)")
		}
	}
	if exists(a.Paths.SambaConf) {
		if err := backup(l, a.Paths.SambaConf); err != nil {
			return err
		}
		if err := os.Remove(a.Paths.SambaConf); err != nil {
			return fmt.Errorf("retirer %s : %w", a.Paths.SambaConf, err)
		}
	}
	return nil
}

// ensureHosts makes each fqdn resolve to its address in /etc/hosts. It
// drops every other mapping of these names and of this host's short name,
// and the Debian 127.0.1.1 alias of this host: Samba must neither register
// nor reach itself on a loopback or another address. Other names on the
// same lines are kept. It reports whether the file changed.
func (a *Agent) ensureHosts(l *log, entries map[string]string, self string) (bool, error) {
	data, err := os.ReadFile(a.Paths.Hosts)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("lire %s : %w", a.Paths.Hosts, err)
	}
	want := hostsContent(string(data), entries, self)
	if want == string(data) {
		return false, nil
	}
	if err := backup(l, a.Paths.Hosts); err != nil {
		return false, err
	}
	names := make([]string, 0, len(entries))
	for fqdn, addr := range entries {
		names = append(names, fqdn+" → "+addr)
	}
	slices.Sort(names)
	l.printf("%s : %s", a.Paths.Hosts, strings.Join(names, ", "))
	if err := writeFile(a.Paths.Hosts, []byte(want), 0o644); err != nil {
		return true, err
	}
	a.keepHosts(l)
	return true, nil
}

// hostsContent is /etc/hosts with the entries of ensureHosts.
func hostsContent(data string, entries map[string]string, self string) string {
	self = strings.ToLower(self)
	var out []string
	for _, line := range strings.Split(strings.TrimRight(data, "\n"), "\n") {
		body, comment, _ := strings.Cut(line, "#")
		fields := strings.Fields(body)
		if len(fields) < 2 {
			if line != "" || len(out) > 0 {
				out = append(out, line)
			}
			continue
		}
		var keep []string
		for _, name := range fields[1:] {
			lower := strings.ToLower(name)
			short, _, _ := strings.Cut(lower, ".")
			_, managed := entries[lower]
			if managed || lower == self || (fields[0] == "127.0.1.1" && short == self) {
				continue
			}
			keep = append(keep, name)
		}
		switch {
		case len(keep) == len(fields)-1:
			out = append(out, line)
		case len(keep) > 0:
			kept := fields[0] + "\t" + strings.Join(keep, " ")
			if c := strings.TrimSpace(comment); c != "" {
				kept += " # " + c
			}
			out = append(out, kept)
		}
	}
	names := make([]string, 0, len(entries))
	for fqdn := range entries {
		names = append(names, fqdn)
	}
	slices.Sort(names)
	for _, fqdn := range names {
		short, _, _ := strings.Cut(fqdn, ".")
		out = append(out, entries[fqdn]+"\t"+fqdn+" "+short+" # libreds-dc")
	}
	return strings.Join(out, "\n") + "\n"
}

// keepHosts stops cloud-init from rewriting /etc/hosts at boot: cloud
// images regenerate it with the 127.0.1.1 alias.
func (a *Agent) keepHosts(l *log) {
	if a.Paths.CloudCfgD == "" || !exists(a.Paths.CloudCfgD) {
		return
	}
	path := filepath.Join(a.Paths.CloudCfgD, "99-libreds-dc.cfg")
	const conf = "# libreds-dc: /etc/hosts is managed by libreds-dc.\nmanage_etc_hosts: false\n"
	if cur, err := os.ReadFile(path); err == nil && string(cur) == conf {
		return
	}
	if err := writeFile(path, []byte(conf), 0o644); err != nil {
		l.printf("cloud-init : %v", err)
		return
	}
	l.printf("%s : cloud-init ne réécrit plus /etc/hosts", path)
}

// resolvedHeader marks the files libreds-dc writes for name resolution.
const resolvedHeader = "# libreds-dc"

// nameservers returns the upstream resolvers of this host: those of
// resolv.conf, unless libreds-dc wrote it (they are the controllers), and
// with systemd-resolved, its upstream servers (resolv.conf then only
// holds its local stub, 127.0.0.53).
func (a *Agent) nameservers() []string {
	var ns []string
	for _, path := range []string{a.Paths.ResolvConf, a.Paths.ResolvedUpstream} {
		data, err := os.ReadFile(path)
		if err != nil || strings.HasPrefix(string(data), resolvedHeader) {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "nameserver" && !slices.Contains(ns, f[1]) {
				ns = append(ns, f[1])
			}
		}
	}
	return ns
}

// forwarder picks the upstream DNS server for Samba: the first resolver
// that is neither loopback, nor this host, nor one of the controllers.
func (a *Agent) forwarder(exclude ...string) string {
	own := a.addresses()
	for _, ns := range a.nameservers() {
		ip, err := netip.ParseAddr(ns)
		if err != nil || ip.IsLoopback() || slices.Contains(exclude, ns) || slices.Contains(own, ns) {
			continue
		}
		return ns
	}
	return ""
}

// resolvedManaged reports whether systemd-resolved manages resolv.conf (a
// symlink to its stub or upstream file, as on most cloud images).
func (a *Agent) resolvedManaged() bool {
	target, err := os.Readlink(a.Paths.ResolvConf)
	return err == nil && strings.Contains(target, "systemd/resolve")
}

func (a *Agent) resolvedDropInPath() string {
	return filepath.Join(a.Paths.ResolvedConfD, "libreds-dc.conf")
}

// ensureResolved sends the domain's names (and only them) to servers
// through systemd-resolved; it reports whether it changed anything.
func (a *Agent) ensureResolved(ctx context.Context, l *log, domain string, servers ...string) (bool, error) {
	want := resolvedHeader + ": the names of " + domain + " are resolved by the domain controllers.\n" +
		"[Resolve]\nDNS=" + strings.Join(servers, " ") + "\nDomains=~" + domain + "\n"
	if cur, err := os.ReadFile(a.resolvedDropInPath()); err == nil && string(cur) == want {
		return false, nil
	}
	if err := writeFile(a.resolvedDropInPath(), []byte(want), 0o644); err != nil {
		return false, err
	}
	l.printf("%s : les noms de %s sont résolus par %s (systemd-resolved)", a.resolvedDropInPath(), domain, strings.Join(servers, ", "))
	if _, err := a.run(ctx, l, nil, "systemctl", "restart", "systemd-resolved"); err != nil {
		return true, err
	}
	return true, nil
}

// repairResolvedDir opens the drop-in directory to systemd-resolved when
// a 0.1.1 companion created it readable by root only (UMask=0077): the
// drop-in was then ignored. It reports whether it changed anything.
func (a *Agent) repairResolvedDir(ctx context.Context, l *log) (bool, error) {
	dir := a.Paths.ResolvedConfD
	fi, err := os.Stat(dir)
	if err != nil {
		return false, nil //nolint:nilerr // no directory: nothing to repair.
	}
	if !exists(a.resolvedDropInPath()) || fi.Mode().Perm()&0o005 == 0o005 {
		return false, nil
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // read by systemd-resolved.
		return false, fmt.Errorf("chmod %s: %w", dir, err)
	}
	if err := os.Chmod(a.resolvedDropInPath(), 0o644); err != nil { //nolint:gosec // read by systemd-resolved.
		return false, fmt.Errorf("chmod %s: %w", a.resolvedDropInPath(), err)
	}
	l.printf("%s : lisible par systemd-resolved (0755), qui ignorait le routage du domaine", dir)
	if _, err := a.run(ctx, l, nil, "systemctl", "restart", "systemd-resolved"); err != nil {
		return true, err
	}
	return true, nil
}

// setResolvers makes the domain resolvable through servers: in resolv.conf,
// or with systemd-resolved, in a drop-in that leaves the other names to
// the host's usual servers. Another tool managing resolv.conf: it only
// logs what to do.
func (a *Agent) setResolvers(ctx context.Context, l *log, domain string, servers ...string) error {
	if a.resolvedManaged() {
		_, err := a.ensureResolved(ctx, l, domain, servers...)
		return err
	}
	if fi, err := os.Lstat(a.Paths.ResolvConf); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		l.printf("%s est géré par un autre outil : configurez-y les serveurs DNS %s et le domaine %s",
			a.Paths.ResolvConf, strings.Join(servers, ", "), domain)
		return nil
	}
	if err := backup(l, a.Paths.ResolvConf); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString(resolvedHeader + "\nsearch " + domain + "\n")
	for _, s := range servers {
		b.WriteString("nameserver " + s + "\n")
	}
	l.printf("%s : %s", a.Paths.ResolvConf, strings.Join(servers, ", "))
	return writeFile(a.Paths.ResolvConf, []byte(b.String()), 0o644)
}

// startSamba enables the AD DC service.
func (a *Agent) startSamba(ctx context.Context, l *log) error {
	if _, err := a.run(ctx, l, nil, "systemctl", "unmask", "samba-ad-dc"); err != nil {
		return err
	}
	if _, err := a.run(ctx, l, nil, "systemctl", "enable", "samba-ad-dc"); err != nil {
		return err
	}
	_, err := a.run(ctx, l, nil, "systemctl", "restart", "samba-ad-dc")
	return err
}

// configureChrony lets chrony sign NTP replies for domain members.
func (a *Agent) configureChrony(ctx context.Context, l *log) {
	conf := "# libreds-dc: signed NTP for domain members\nntpsigndsocket " + a.Paths.NTPSignd + "\nallow\n"
	if err := writeFile(filepath.Join(a.Paths.ChronyConfD, "libreds-dc.conf"), []byte(conf), 0o644); err != nil {
		l.printf("chrony non configuré : %v", err)
		return
	}
	_, _ = a.run(ctx, l, nil, "chown", "root:_chrony", a.Paths.NTPSignd)
	_, _ = a.run(ctx, l, nil, "chmod", "0750", a.Paths.NTPSignd)
	if _, err := a.run(ctx, l, nil, "systemctl", "restart", "chrony"); err != nil {
		l.printf("chrony non redémarré : %v", err)
	}
}

// waitForTLS waits for Samba to generate its LDAPS certificates and the
// listener to accept connections, then returns the CA certificate.
func (a *Agent) waitForTLS(ctx context.Context, l *log, address string) (string, error) {
	ca := filepath.Join(a.Paths.SambaPriv, "tls", "ca.pem")
	deadline := time.Now().Add(3 * time.Minute)
	for {
		// Samba opens the port before it has finished writing its
		// certificates: only a handshake verified against a complete CA
		// file proves both are ready.
		pem, err := os.ReadFile(ca)
		if err == nil {
			err = a.checkTLS(ctx, address, pem)
			if err == nil {
				l.printf("LDAPS disponible sur %s:%s", address, a.ldapsPort)
				return string(pem), nil
			}
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("LDAPS n'a pas démarré (certificat %s, port %s sur %s) : %w", ca, a.ldapsPort, address, err)
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("attente de LDAPS : %w", ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
}

// checkTLS completes a TLS handshake with the local LDAPS listener and
// verifies its certificate chain against caPEM. Samba's certificates carry
// the host name in the CN only, so the name itself is not checked here.
func (a *Agent) checkTLS(ctx context.Context, address string, caPEM []byte) error {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("certificat d'autorité incomplet")
	}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 3 * time.Second},
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // the chain is verified in VerifyConnection.
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("aucun certificat présenté")
				}
				inter := x509.NewCertPool()
				for _, c := range cs.PeerCertificates[1:] {
					inter.AddCert(c)
				}
				_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter})
				return err //nolint:wrapcheck // reported as is.
			},
		},
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(address, a.ldapsPort))
	if err != nil {
		return fmt.Errorf("connexion LDAPS : %w", err)
	}
	return conn.Close() //nolint:wrapcheck // nothing to add.
}

// provision creates the domain on the primary. A host already provisioned
// for the same realm is accepted (rerun after a lost result).
func (a *Agent) provision(ctx context.Context, l *log, p dcproto.ProvisionPayload) (string, error) {
	if err := a.checkHostname(p.Hostname); err != nil {
		return "", err
	}
	fqdn := p.Hostname + "." + p.DNSDomain
	switch realm := a.provisionedRealm(ctx); realm {
	case "":
	case strings.ToUpper(p.Realm):
		l.printf("domaine %s déjà présent sur cette machine : reprise", realm)
		if err := a.startSamba(ctx, l); err != nil {
			return "", err
		}
		return a.waitForTLS(ctx, l, p.Address)
	default:
		return "", fmt.Errorf("un autre domaine (%s) est déjà installé sur cette machine", realm)
	}
	fwd := a.forwarder(p.Address)
	if err := a.prepareHost(ctx, l); err != nil {
		return "", err
	}
	if _, err := a.ensureHosts(l, map[string]string{fqdn: p.Address}, p.Hostname); err != nil {
		return "", err
	}
	args := []string{"domain", "provision",
		"--realm=" + p.Realm, "--domain=" + p.Domain, "--server-role=dc",
		"--dns-backend=SAMBA_INTERNAL", "--use-rfc2307",
		"--host-name=" + p.Hostname, "--host-ip=" + p.Address,
	}
	if fwd != "" {
		args = append(args, "--option=dns forwarder = "+fwd)
	}
	args = append(args, a.bindOptions(p.Address)...)
	if _, err := a.run(ctx, l, nil, "samba-tool", args...); err != nil {
		return "", fmt.Errorf("samba-tool domain provision : %w", err)
	}
	// samba-tool only takes the password on its command line, readable by
	// every local user in /proc: the domain is created with a generated
	// one, then Administrator's is set through the standard input.
	if _, err := a.runInput(ctx, l, p.AdminPassword, "python3", "-c", setAdminPasswordPy, a.Paths.SambaConf); err != nil {
		return "", fmt.Errorf("mot de passe de l'administrateur : %w", err)
	}
	// Administrator is the emergency access, kept in a vault: its password
	// must not expire under the domain's default policy (42 days).
	if _, err := a.run(ctx, l, nil, "samba-tool", "user", "setexpiry", "Administrator", "--noexpiry"); err != nil {
		return "", fmt.Errorf("samba-tool user setexpiry : %w", err)
	}
	if _, err := a.ensureDropIn(ctx, l, p.Address); err != nil {
		return "", err
	}
	if err := a.installKrb5(l); err != nil {
		return "", err
	}
	if err := a.startSamba(ctx, l); err != nil {
		return "", err
	}
	if err := a.setResolvers(ctx, l, p.DNSDomain, "127.0.0.1"); err != nil {
		return "", err
	}
	a.configureChrony(ctx, l)
	return a.waitForTLS(ctx, l, p.Address)
}

// setAdminPasswordPy sets Administrator's password from the standard input,
// as samba-tool user setpassword does, on the local database.
//
//nolint:gosec // G101: a script, not a credential.
const setAdminPasswordPy = `import sys
from samba.param import LoadParm
from samba.auth import system_session
from samba.samdb import SamDB
lp = LoadParm()
lp.load(sys.argv[1])
db = SamDB(url=lp.private_path("sam.ldb"), session_info=system_session(), lp=lp)
db.setpassword("(&(objectClass=user)(sAMAccountName=Administrator))", sys.stdin.read(), False)
print("mot de passe de Administrator défini")
`

// installKrb5 installs the krb5.conf generated by samba-tool.
func (a *Agent) installKrb5(l *log) error {
	data, err := os.ReadFile(filepath.Join(a.Paths.SambaPriv, "krb5.conf"))
	if err != nil {
		return fmt.Errorf("krb5.conf généré introuvable : %w", err)
	}
	if err := backup(l, a.Paths.Krb5Conf); err != nil {
		return err
	}
	l.printf("%s installé", a.Paths.Krb5Conf)
	return writeFile(a.Paths.Krb5Conf, data, 0o644)
}

// join makes this host a replica of the domain.
func (a *Agent) join(ctx context.Context, l *log, p dcproto.JoinPayload) (string, error) {
	if err := a.checkHostname(p.Hostname); err != nil {
		return "", err
	}
	switch realm := a.provisionedRealm(ctx); realm {
	case "":
	case strings.ToUpper(p.Realm):
		l.printf("cette machine est déjà contrôleur de %s : reprise", realm)
		if err := a.startSamba(ctx, l); err != nil {
			return "", err
		}
		return a.waitForTLS(ctx, l, p.Address)
	default:
		return "", fmt.Errorf("un autre domaine (%s) est déjà installé sur cette machine", realm)
	}
	fwd := a.forwarder(p.Address, p.PrimaryAddress)
	if err := a.prepareHost(ctx, l); err != nil {
		return "", err
	}
	primary := p.PrimaryHostname + "." + p.DNSDomain
	if _, err := a.ensureHosts(l, map[string]string{
		p.Hostname + "." + p.DNSDomain: p.Address,
		primary:                        p.PrimaryAddress,
	}, p.Hostname); err != nil {
		return "", err
	}
	// Resolve the domain through the primary while joining.
	if err := a.setResolvers(ctx, l, p.DNSDomain, p.PrimaryAddress); err != nil {
		return "", err
	}
	krb := "[libdefaults]\n\tdefault_realm = " + p.Realm + "\n\tdns_lookup_realm = false\n\tdns_lookup_kdc = true\n"
	if err := backup(l, a.Paths.Krb5Conf); err != nil {
		return "", err
	}
	if err := writeFile(a.Paths.Krb5Conf, []byte(krb), 0o644); err != nil {
		return "", err
	}
	args := []string{"domain", "join", p.DNSDomain, "DC",
		"--server=" + primary, "-U", p.Domain + `\` + p.User,
		"--dns-backend=SAMBA_INTERNAL", "--option=idmap_ldb:use rfc2307 = yes",
	}
	if fwd != "" {
		args = append(args, "--option=dns forwarder = "+fwd)
	}
	args = append(args, a.bindOptions(p.Address)...)
	// The password goes through the environment, not the command line.
	if _, err := a.run(ctx, l, []string{"PASSWD=" + p.Password}, "samba-tool", args...); err != nil {
		return "", fmt.Errorf("samba-tool domain join : %w", err)
	}
	if _, err := a.ensureDropIn(ctx, l, p.Address); err != nil {
		return "", err
	}
	if err := a.startSamba(ctx, l); err != nil {
		return "", err
	}
	if err := a.setResolvers(ctx, l, p.DNSDomain, "127.0.0.1", p.PrimaryAddress); err != nil {
		return "", err
	}
	a.configureChrony(ctx, l)
	return a.waitForTLS(ctx, l, p.Address)
}

// sysvolSource serves SYSVOL read-only over rsync to the replicas: with
// TLS, the rsync module listens on the loopback and the companion serves
// it through TLS (sysvoltls.go); without, to the replicas' addresses
// (older replicas).
func (a *Agent) sysvolSource(ctx context.Context, l *log, p dcproto.SysvolSourcePayload) error {
	for _, r := range p.Replicas {
		if _, err := netip.ParseAddr(r); err != nil {
			return fmt.Errorf("adresse de réplica invalide : %q", r)
		}
	}
	secrets := filepath.Join(a.Paths.StateDir, "rsyncd.secrets")
	listen, allow := "", strings.Join(p.Replicas, " ")
	if p.TLS {
		listen = fmt.Sprintf("address = 127.0.0.1\nport = %d\n", dcproto.SysvolLocalPort)
		allow = "127.0.0.1"
	}
	conf := fmt.Sprintf(`# libreds-dc: SYSVOL, read-only, for the replicas
uid = root
gid = root
use chroot = yes
max connections = 4
pid file = /run/libreds-dc-rsyncd.pid
%s
[sysvol]
	path = %s
	comment = SYSVOL (LibreDS)
	read only = yes
	auth users = %s
	secrets file = %s
	hosts allow = %s
	hosts deny = *
`, listen, a.Paths.Sysvol, dcproto.SysvolUser, secrets, allow)
	if err := writeFile(secrets, []byte(dcproto.SysvolUser+":"+p.Secret+"\n"), 0o600); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(a.Paths.StateDir, "rsyncd.conf"), []byte(conf), 0o644); err != nil {
		return err
	}
	if !p.TLS {
		// rsync takes the port back.
		if err := a.sysvolProxy.configure(a.baseContext(), a.Log.Warn, false, nil, ""); err != nil {
			return err
		}
	}
	a.state.SysvolSource = &SysvolSourceConfig{Replicas: p.Replicas, TLS: p.TLS}
	if err := a.saveState(); err != nil {
		return err
	}
	if p.TLS {
		l.printf("module rsync [sysvol] servi en TLS (port %d) à : %s", dcproto.SysvolPort, strings.Join(p.Replicas, ", "))
	} else {
		l.printf("module rsync [sysvol] ouvert à : %s", strings.Join(p.Replicas, ", "))
	}
	if _, err := a.run(ctx, l, nil, "systemctl", "enable", "libreds-dc-rsyncd"); err != nil {
		return err
	}
	if _, err := a.run(ctx, l, nil, "systemctl", "restart", "libreds-dc-rsyncd"); err != nil {
		return err
	}
	if p.TLS {
		if err := a.sysvolProxy.configure(a.baseContext(), a.Log.Warn, true, p.Replicas, p.Secret); err != nil {
			return err
		}
	}
	a.setSysvol(&dcproto.SysvolStatus{Role: "source", OK: true})
	return nil
}

// baseContext is Run's context: what must outlive a job.
func (a *Agent) baseContext() context.Context {
	if a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}

// serveSysvolTLS opens the SYSVOL TLS listener of the primary when its
// configuration asks for it (after a restart of the companion), with the
// secret of rsyncd.secrets.
func (a *Agent) serveSysvolTLS(ctx context.Context) error {
	src := a.state.SysvolSource
	if src == nil || !src.TLS {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(a.Paths.StateDir, "rsyncd.secrets"))
	if err != nil {
		return fmt.Errorf("SYSVOL secret: %w", err)
	}
	_, secret, _ := strings.Cut(strings.TrimSpace(string(data)), ":")
	return a.sysvolProxy.configure(ctx, a.Log.Warn, true, src.Replicas, secret)
}

// sysvolTarget configures the periodic pull on a replica and runs a first
// one.
func (a *Agent) sysvolTarget(ctx context.Context, l *log, p dcproto.SysvolTargetPayload) error {
	if _, err := netip.ParseAddr(p.PrimaryAddress); err != nil {
		return fmt.Errorf("adresse du contrôleur principal invalide : %q", p.PrimaryAddress)
	}
	if err := writeFile(a.rsyncPasswordFile(), []byte(p.Secret+"\n"), 0o600); err != nil {
		return err
	}
	a.state.Sysvol = &SysvolConfig{PrimaryAddress: p.PrimaryAddress, IntervalSeconds: p.IntervalSeconds, TLS: p.TLS}
	if err := a.saveState(); err != nil {
		return err
	}
	l.printf("SYSVOL tiré de %s toutes les %d s", p.PrimaryAddress, max(p.IntervalSeconds, 60))
	// The primary receives its sysvol_source job at the same time: give it
	// a minute or so to open the share.
	const attempts = 6
	for i := 1; ; i++ {
		err := a.pullSysvol(ctx, l)
		if err == nil || i == attempts {
			return err
		}
		l.printf("SYSVOL : le principal n'est pas encore prêt (essai %d/%d), nouvel essai dans %s", i, attempts, a.sysvolRetry)
		select {
		case <-ctx.Done():
			return fmt.Errorf("SYSVOL : %w", ctx.Err())
		case <-time.After(a.sysvolRetry):
		}
	}
}

func (a *Agent) rsyncPasswordFile() string { return filepath.Join(a.Paths.StateDir, "rsync.password") }

// pullSysvol copies SYSVOL from the primary, then resets its ACLs from
// the local idmap when something changed.
func (a *Agent) pullSysvol(ctx context.Context, l *log) error {
	if l == nil {
		l = &log{}
	}
	cfg := a.state.Sysvol
	if cfg == nil {
		return errors.New("SYSVOL non configuré")
	}
	src := "rsync://" + dcproto.SysvolUser + "@" + cfg.PrimaryAddress + "/sysvol/"
	var env []string
	if cfg.TLS {
		// rsync reaches the primary through this program's TLS tunnel.
		env = []string{"RSYNC_CONNECT_PROG=" + shellQuote(a.sysvolHelper) + " sysvol-connect %H"}
	}
	out, err := a.run(ctx, l, env, "rsync", "-rlt", "--delete-after", "--itemize-changes", "--timeout=120",
		"--password-file="+a.rsyncPasswordFile(), src, strings.TrimSuffix(a.Paths.Sysvol, "/")+"/")
	if err == nil && strings.TrimSpace(out) != "" {
		_, err = a.run(ctx, l, nil, "samba-tool", "ntacl", "sysvolreset")
	}
	now := time.Now().UTC()
	st := &dcproto.SysvolStatus{Role: "target", OK: err == nil}
	if err != nil {
		st.Error = err.Error()
		if prev := a.getSysvol(); prev != nil {
			st.LastSync = prev.LastSync
		}
	} else {
		st.LastSync = &now
	}
	a.setSysvol(st)
	return err
}

func (a *Agent) setSysvol(s *dcproto.SysvolStatus) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sysvol = s
}

func (a *Agent) getSysvol() *dcproto.SysvolStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sysvol
}

// localAddresses lists the host's global unicast addresses.
func localAddresses() []string {
	var out []string
	for _, p := range localPrefixes() {
		if p.Addr().IsGlobalUnicast() {
			out = append(out, p.Addr().String())
		}
	}
	return out
}

// localPrefixes are the host's addresses with their prefix length.
func localPrefixes() []netip.Prefix {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, ad := range addrs {
		if p, err := netip.ParsePrefix(ad.String()); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// shellQuote quotes s for sh.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
