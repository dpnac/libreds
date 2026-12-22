package linuxagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/agent"
	"github.com/dpnac/libreds/internal/agentproto"
)

// header starts every file the agent writes.
const header = "# Managed by libreds-agent (LibreDS): local changes are overwritten.\n"

// Managed files.
const (
	resolvedDropIn = "/etc/systemd/resolved.conf.d/libreds.conf"
	resolvConf     = "/etc/resolv.conf"
	chronyDir      = "/etc/chrony/conf.d"
	chronyFile     = "/etc/chrony/conf.d/libreds.conf"
	krb5Conf       = "/etc/krb5.conf"
	sssdConf       = "/etc/sssd/sssd.conf"
	sudoersFile    = "/etc/sudoers.d/libreds"
	// Trusted root authorities: Debian and derivatives, then Red Hat and
	// derivatives (used when the directory exists).
	debianCADir = "/usr/local/share/ca-certificates"
	rhelCADir   = "/etc/pki/ca-trust/source/anchors"
	// caPrefix starts the name of the certificates the agent writes.
	caPrefix = "libreds-"
	// origSuffix keeps the file found before the agent's first write.
	origSuffix = ".libreds-orig"
)

// mkdirPublic creates a world-readable directory (and parents) whatever
// the umask, and repairs one left private.
func mkdirPublic(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: configuration directory read by services.
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302: configuration directory read by services.
		return fmt.Errorf("chmod %s: %w", dir, err)
	}
	return nil
}

// put writes a managed file when its content or mode differs, keeping
// the original once. It reports whether it changed the file.
func (a *Linux) put(path string, data []byte, mode os.FileMode) (bool, error) {
	return a.putMode(path, data, mode, func(m os.FileMode) bool { return m == mode })
}

// sssdConfModeOK accepts the modes SSSD gives its own configuration:
// SSSD 2.10 (Debian 13) runs as the sssd user and its unit runs
// "chown -R root:sssd /etc/sssd" and "chmod -R g+r /etc/sssd" at each
// start. Rewriting 0640 back to 0600 would restart SSSD in a loop: only a
// file others can read, or the group write, is repaired.
func sssdConfModeOK(m os.FileMode) bool { return m&0o600 == 0o600 && m&^0o640 == 0 }

// putMode is put with the modes accepted for a file in place.
func (a *Linux) putMode(path string, data []byte, mode os.FileMode, modeOK func(os.FileMode) bool) (bool, error) {
	p := a.path(path)
	old, err := os.ReadFile(p)
	reason := "création"
	if err == nil {
		reason = "contenu modifié"
		if bytes.Equal(old, data) {
			st, serr := os.Stat(p)
			if serr == nil && modeOK(st.Mode().Perm()) {
				return false, nil
			}
			if serr == nil {
				reason = fmt.Sprintf("droits %04o remplacés par %04o", st.Mode().Perm(), mode)
			}
		}
	}
	if err == nil && !bytes.HasPrefix(old, []byte(header)) {
		if _, serr := os.Stat(p + origSuffix); errors.Is(serr, os.ErrNotExist) {
			if err := os.WriteFile(p+origSuffix, old, 0o600); err != nil { //nolint:gosec // G703: fixed system paths.
				return false, fmt.Errorf("keep %s: %w", path, err)
			}
		}
	}
	if err := mkdirPublic(filepath.Dir(p)); err != nil {
		return false, err
	}
	if err := agent.WriteAtomic(p, data, mode); err != nil {
		return false, err //nolint:wrapcheck // explicit.
	}
	a.Log.Info("fichier géré réécrit", "fichier", path, "raison", reason)
	return true, nil
}

// Apply writes the configuration for a policy and restarts what changed.
// first is the run right after the domain join.
// Apply implements agent.System.
func (a *Linux) Apply(ctx context.Context, st *agent.State, p agentproto.Policy, first bool) error {
	if st.ManageDNS && !first {
		if err := a.applyDNS(ctx, st, p.Domain); err != nil {
			return fmt.Errorf("DNS : %w", err)
		}
	}
	if st.ManageNTP && !first {
		if err := a.applyNTP(ctx, st, p.Domain); err != nil {
			return fmt.Errorf("NTP : %w", err)
		}
	}
	if _, err := a.applyKerberos(p.Domain); err != nil {
		return fmt.Errorf("kerberos : %w", err)
	}
	if err := a.applyTrust(ctx, p.TrustedCAs); err != nil {
		return fmt.Errorf("autorités de certification : %w", err)
	}
	if err := a.applyBrowsers(st, p.IntegratedAuthHosts); err != nil {
		return fmt.Errorf("navigateurs : %w", err)
	}
	// The authority's file tells whether smart cards were on before.
	_, scErr := os.Stat(a.path(scCAFile))
	scWasOn := scErr == nil
	if err := a.applySmartCardFiles(p.SmartCard); err != nil {
		return fmt.Errorf("cartes à puce : %w", err)
	}
	if err := a.applyHosts(p.Domain.Name); err != nil {
		return fmt.Errorf("/etc/hosts : %w", err)
	}
	host, err := a.shortHostname()
	if err != nil {
		return err
	}
	conf := SSSDConf(p, host)
	old, _ := os.ReadFile(a.path(sssdConf))
	changed, err := a.putMode(sssdConf, []byte(conf), 0o600, sssdConfModeOK)
	if err != nil {
		return err
	}
	// A failed restart of SSSD does not stop the rest (sudo, SSH keys):
	// it is reported with their errors and tried again at the next run.
	var errs []error
	if changed || first || a.sssdRestart {
		if !first && namesChanged(string(old), conf) {
			// Names change form: drop what SSSD cached under the old one.
			_, _ = a.Run(ctx, "sss_cache", "-E")
		}
		// enable only when needed: on Debian it goes through
		// systemd-sysv-install, which reloads systemd (daemon-reload).
		var err error
		if _, qerr := a.Run(ctx, "systemctl", "is-enabled", "--quiet", "sssd"); qerr != nil {
			if _, err = a.Run(ctx, "systemctl", "enable", "sssd"); err == nil {
				a.Log.Info("SSSD activé dans systemd")
			}
		}
		if err == nil {
			_, err = a.Run(ctx, "systemctl", "restart", "sssd")
		}
		if a.sssdRestart = err != nil; err != nil {
			errs = append(errs, fmt.Errorf("SSSD : %w", err))
		} else {
			a.Log.Info("SSSD redémarré", "raison", restartReason(changed, first))
		}
	}
	if err := a.applySmartCardPAM(ctx, p.SmartCard != nil, scWasOn); err != nil {
		errs = append(errs, fmt.Errorf("cartes à puce : %w", err))
	}
	if err := a.applySudo(ctx, p); err != nil {
		errs = append(errs, err)
	}
	if err := a.applySSH(ctx, p, false); err != nil {
		errs = append(errs, fmt.Errorf("SSH : %w", err))
	}
	return errors.Join(errs...)
}

// restartReason says why SSSD is restarted, for the journal.
func restartReason(changed, first bool) string {
	switch {
	case first:
		return "jonction au domaine"
	case changed:
		return "sssd.conf réécrit"
	}
	return "nouvel essai après un échec"
}

// applyTrust installs the policy's root authorities in the system's trust
// store (libreds-<fingerprint>.crt) and removes the agent's others, then
// rebuilds the store when something changed.
func (a *Linux) applyTrust(ctx context.Context, pems []string) error {
	cas, err := agent.ParseTrustedCAs(pems)
	if err != nil {
		return err //nolint:wrapcheck // explicit.
	}
	dir, update := debianCADir, []string{"update-ca-certificates"}
	if fi, err := os.Stat(a.path(rhelCADir)); err == nil && fi.IsDir() {
		dir, update = rhelCADir, []string{"update-ca-trust", "extract"}
	}
	want := map[string]bool{}
	changed := false
	for _, c := range cas {
		name := caPrefix + c.SHA256[:16] + ".crt"
		want[name] = true
		p := a.path(filepath.Join(dir, name))
		data := c.PEM()
		if old, err := os.ReadFile(p); err == nil && bytes.Equal(old, data) {
			continue
		}
		if err := mkdirPublic(a.path(dir)); err != nil {
			return err
		}
		if err := agent.WriteAtomic(p, data, 0o644); err != nil {
			return err //nolint:wrapcheck // explicit.
		}
		a.Log.Info("autorité de certification racine ajoutée", "nom", c.Name, "fichier", filepath.Join(dir, name))
		changed = true
	}
	entries, err := os.ReadDir(a.path(dir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lire %s : %w", dir, err)
	}
	for _, e := range entries {
		n := e.Name()
		if !strings.HasPrefix(n, caPrefix) || !strings.HasSuffix(n, ".crt") || want[n] {
			continue
		}
		if err := os.Remove(a.path(filepath.Join(dir, n))); err != nil {
			return fmt.Errorf("retirer %s : %w", n, err)
		}
		a.Log.Info("autorité de certification racine retirée", "fichier", filepath.Join(dir, n))
		changed = true
	}
	if !changed {
		return nil
	}
	if out, err := a.Run(ctx, update[0], update[1:]...); err != nil {
		return fmt.Errorf("%s : %w %s", update[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

func namesChanged(old, conf string) bool {
	line := func(s string) string {
		for _, l := range strings.Split(s, "\n") {
			if strings.HasPrefix(l, "use_fully_qualified_names") {
				return l
			}
		}
		return ""
	}
	return line(old) != "" && line(old) != line(conf)
}

// ------------------------------------------------------------ DNS and time

func (a *Linux) active(ctx context.Context, unit string) bool {
	_, err := a.Run(ctx, "systemctl", "is-active", "--quiet", unit)
	return err == nil
}

// applyDNS sends the domain's queries to its controllers: with
// systemd-resolved, only those of the domain (the server keeps its
// resolvers for the rest); otherwise, through /etc/resolv.conf (the
// controllers forward the other names).
func (a *Linux) applyDNS(ctx context.Context, st *agent.State, d agentproto.Domain) error {
	var addrs []string
	for _, c := range d.Controllers {
		addrs = append(addrs, c.Address)
	}
	if len(addrs) == 0 {
		return errors.New("aucun contrôleur actif")
	}
	st.ManageDNS = true
	if a.active(ctx, "systemd-resolved") {
		conf := header + "[Resolve]\nDNS=" + strings.Join(addrs, " ") + "\nDomains=~" + d.Name + "\n"
		changed, err := a.put(resolvedDropIn, []byte(conf), 0o644)
		if err != nil || !changed {
			return err
		}
		_, err = a.Run(ctx, "systemctl", "restart", "systemd-resolved")
		return err
	}
	fi, err := os.Lstat(a.path(resolvConf))
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("/etc/resolv.conf est géré par un autre service : faites résoudre le domaine par ses contrôleurs, puis relancez avec --no-dns")
	}
	// The resolver found before the agent's first write (kept as
	// .libreds-orig), else the current one.
	orig, err := os.ReadFile(a.path(resolvConf + origSuffix))
	if err != nil {
		orig, _ = os.ReadFile(a.path(resolvConf))
	}
	_, err = a.put(resolvConf, []byte(ResolvConf(d.Name, addrs, string(orig))), 0o644)
	return err
}

// ResolvConf returns /etc/resolv.conf: the controllers first, which also
// answer for the other names, then one of the system's former servers as
// a fallback, so that a server whose controllers are only reachable
// through a VPN can still resolve the VPN's own names to bring it up.
// glibc moves to the next server only when one does not answer, never
// on a negative answer: while a controller answers, the fallback is not
// asked. resolv.conf takes three servers.
func ResolvConf(domain string, controllers []string, orig string) string {
	fallback := fallbackResolver(orig, controllers)
	limit := 3
	if fallback != "" {
		limit = 2
	}
	var b strings.Builder
	b.WriteString(header + "search " + domain + "\n")
	for i, ad := range controllers {
		if i == limit {
			break
		}
		b.WriteString("nameserver " + ad + "\n")
	}
	if fallback != "" {
		b.WriteString("nameserver " + fallback + "\n")
	}
	// A silent controller costs one second, not five, before the next.
	b.WriteString("options timeout:1 attempts:2\n")
	return b.String()
}

// fallbackResolver returns the first server of a former resolv.conf that
// is neither a controller nor systemd-resolved's stub (unused when the
// agent writes resolv.conf, since resolved is not running).
func fallbackResolver(orig string, controllers []string) string {
	if strings.HasPrefix(orig, header) {
		return "" // already the agent's: the original is unknown
	}
	for _, l := range strings.Split(orig, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		ip := net.ParseIP(f[1])
		if ip == nil || ip.IsUnspecified() || f[1] == "127.0.0.53" || f[1] == "127.0.0.54" {
			continue
		}
		if slices.ContainsFunc(controllers, func(c string) bool {
			cip := net.ParseIP(c)
			return cip != nil && cip.Equal(ip)
		}) {
			continue
		}
		return ip.String()
	}
	return ""
}

// applyNTP synchronises the clock on the controllers: Kerberos refuses a
// clock more than five minutes off.
func (a *Linux) applyNTP(ctx context.Context, st *agent.State, d agentproto.Domain) error {
	if _, err := os.Stat(a.path(chronyDir)); err != nil {
		a.Log.Warn("chrony sans /etc/chrony/conf.d : horloge non configurée par l'agent")
		return nil //nolint:nilerr // no chrony configuration directory: leave time alone.
	}
	st.ManageNTP = true
	conf := header
	for _, c := range d.Controllers {
		conf += "server " + c.Address + " iburst prefer\n"
	}
	changed, err := a.put(chronyFile, []byte(conf), 0o644)
	if err != nil || !changed {
		return err
	}
	if _, err := a.Run(ctx, "systemctl", "restart", "chrony"); err != nil {
		if _, err2 := a.Run(ctx, "systemctl", "restart", "chronyd"); err2 != nil {
			return err
		}
	}
	// Wait up to a minute for the clock (a failure is not fatal: the
	// join says if the clock is still off).
	_, _ = a.Run(ctx, "chronyc", "waitsync", "6", "5")
	return nil
}

// ------------------------------------------------------------ Kerberos

// Krb5Conf returns /etc/krb5.conf for the domain.
func Krb5Conf(d agentproto.Domain) string {
	var b strings.Builder
	b.WriteString(header)
	fmt.Fprintf(&b, "[libdefaults]\n    default_realm = %s\n    dns_lookup_realm = false\n    dns_lookup_kdc = true\n    rdns = false\n\n", d.Realm)
	fmt.Fprintf(&b, "[realms]\n    %s = {\n", d.Realm)
	for _, c := range d.Controllers {
		fmt.Fprintf(&b, "        kdc = %s\n", c.Hostname)
	}
	if len(d.Controllers) > 0 {
		fmt.Fprintf(&b, "        admin_server = %s\n", d.Controllers[0].Hostname)
	}
	fmt.Fprintf(&b, "    }\n\n[domain_realm]\n    .%s = %s\n    %s = %s\n", d.Name, d.Realm, d.Name, d.Realm)
	return b.String()
}

func (a *Linux) applyKerberos(d agentproto.Domain) (bool, error) {
	if d.Realm == "" || d.Name == "" {
		return false, errors.New("domaine inconnu")
	}
	return a.put(krb5Conf, []byte(Krb5Conf(d)), 0o644)
}

// ------------------------------------------------------------ SSSD

// SSSDConf returns /etc/sssd/sssd.conf for a policy.
func SSSDConf(p agentproto.Policy, host string) string {
	d := p.Domain
	var b strings.Builder
	b.WriteString(header)
	fmt.Fprintf(&b, "[sssd]\nservices = nss, pam\ndomains = %s\n", d.Name)
	if p.SmartCard != nil {
		// The authority's CRL; it has no OCSP responder.
		b.WriteString("certificate_verification = no_ocsp, crl_file=" + scCRLFile + "\n")
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "[domain/%s]\nid_provider = ad\nauth_provider = ad\nchpass_provider = ad\n", d.Name)
	fmt.Fprintf(&b, "ad_domain = %s\nkrb5_realm = %s\nad_hostname = %s.%s\n", d.Name, d.Realm, host, d.Name)
	var servers []string
	for _, c := range d.Controllers {
		servers = append(servers, c.Hostname)
	}
	if len(servers) > 0 {
		fmt.Fprintf(&b, "ad_server = %s\n", strings.Join(servers, ", "))
	}
	b.WriteString("ldap_id_mapping = true\ncache_credentials = true\nkrb5_store_password_if_offline = true\ndefault_shell = /bin/bash\n")
	// Access is decided by the LibreDS rules below, not by GPOs.
	b.WriteString("ad_gpo_access_control = disabled\n")
	// sudo rules are the agent's sudoers file: SSSD must not read sudoRole
	// objects, which anyone allowed to write in a part of the directory
	// could create.
	b.WriteString("sudo_provider = none\n")
	if p.ShortNames {
		b.WriteString("use_fully_qualified_names = false\nfallback_homedir = /home/%u\n")
	} else {
		b.WriteString("use_fully_qualified_names = true\nfallback_homedir = /home/%d/%u\n")
	}
	if len(p.LoginGroups) == 0 {
		// No rule applies to this server: no directory account may log in.
		b.WriteString("access_provider = deny\n")
	} else {
		fmt.Fprintf(&b, "access_provider = simple\nsimple_allow_groups = %s\n", strings.Join(p.LoginGroups, ", "))
	}
	if p.SmartCard != nil {
		b.WriteString(sssdSmartCard(d.Name))
	}
	return b.String()
}

// ------------------------------------------------------------ sudo

// sudoGroup escapes a group name for sudoers (names hold letters,
// digits, spaces and ._- only: see the console's validation).
func sudoGroup(name string, p agentproto.Policy) string {
	if !p.ShortNames {
		name += "@" + p.Domain.Name
	}
	var b strings.Builder
	for _, r := range name {
		if r == ' ' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// sudoUser is the name sudo knows a directory account by; false when
// the login holds other characters than a-z, 0-9 and ._- (the console
// sends none).
func sudoUser(login string, p agentproto.Policy) (string, bool) {
	if login == "" || login[0] == '-' || strings.ContainsFunc(login, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && !strings.ContainsRune("._-", r)
	}) {
		return "", false
	}
	if !p.ShortNames {
		login += "@" + p.Domain.Name
	}
	return login, true
}

// Sudoers returns /etc/sudoers.d/libreds for a policy at now ("" when no
// group nor account may use sudo). With notAfter, temporary elevations end
// at their time by sudo's own check (NOTAFTER), whatever the agent does;
// sudo-rs knows no NOTAFTER, and there the agent removes them.
func Sudoers(p agentproto.Policy, now time.Time, notAfter bool) string {
	elev := agent.ActiveElevations(p, now)
	if len(p.Sudo) == 0 && len(elev) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(header)
	for _, g := range p.Sudo {
		cmd := "ALL"
		if g.NoPassword {
			cmd = "NOPASSWD: ALL"
		}
		fmt.Fprintf(&b, "%%%s ALL=(ALL:ALL) %s\n", sudoGroup(g.Group, p), cmd)
	}
	if len(elev) > 0 {
		b.WriteString("# Temporary elevations approved in LibreDS (end in UTC)\n")
	}
	for _, e := range elev {
		user, ok := sudoUser(e.User, p)
		if !ok {
			continue
		}
		cmd := "ALL"
		if e.NoPassword {
			cmd = "NOPASSWD: ALL"
		}
		if notAfter {
			fmt.Fprintf(&b, "%s ALL=(ALL:ALL) NOTAFTER=%s %s\n", user, e.Until.Format("20060102150405Z"), cmd)
		} else {
			fmt.Fprintf(&b, "# until %s, removed by libreds-agent\n%s ALL=(ALL:ALL) %s\n", e.Until.Format(time.RFC3339), user, cmd)
		}
	}
	return b.String()
}

func (a *Linux) applySudo(ctx context.Context, p agentproto.Policy) error {
	now := a.now()
	conf := Sudoers(p, now, !a.plainSudo)
	path := a.path(sudoersFile)
	if conf == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", sudoersFile, err)
		}
		return nil
	}
	if old, err := os.ReadFile(path); err == nil && string(old) == conf {
		return nil
	}
	err := a.checkSudoers(ctx, conf)
	if plain := Sudoers(p, now, false); err != nil && !a.plainSudo && plain != conf {
		// sudo-rs refuses NOTAFTER: the agent ends the elevations itself.
		if a.checkSudoers(ctx, plain) == nil {
			a.plainSudo = true
			if a.Log != nil {
				a.Log.Info("sudo without NOTAFTER (sudo-rs): the agent removes ended elevations itself")
			}
			conf, err = plain, nil
			if old, rerr := os.ReadFile(path); rerr == nil && string(old) == conf {
				return nil
			}
		}
	}
	if err != nil {
		return err
	}
	return agent.WriteAtomic(path, []byte(conf), 0o440)
}

// checkSudoers runs visudo on conf before sudo reads it: a broken sudoers
// file locks everyone out of sudo. Files with a dot are not read by sudo.
func (a *Linux) checkSudoers(ctx context.Context, conf string) error {
	path := a.path(sudoersFile)
	if err := mkdirPublic(filepath.Dir(path)); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), ".libreds.check")
	if err := os.WriteFile(tmp, []byte(conf), 0o440); err != nil { //nolint:gosec // G306: sudoers mode.
		return fmt.Errorf("write sudoers: %w", err)
	}
	defer os.Remove(tmp) //nolint:errcheck // best effort.
	if _, err := a.Run(ctx, "visudo", "-cf", tmp); err != nil {
		return fmt.Errorf("règles sudo refusées par visudo : %w", err)
	}
	return nil
}

// ------------------------------------------------------------ PAM

// enableMkhomedir creates the home directory at the first login.
func (a *Linux) enableMkhomedir(ctx context.Context) error {
	if _, err := a.Run(ctx, "pam-auth-update", "--enable", "mkhomedir"); err == nil {
		return nil
	}
	if _, err := a.Run(ctx, "authselect", "select", "sssd", "with-mkhomedir", "--force"); err != nil {
		return fmt.Errorf("création des dossiers personnels (pam_mkhomedir) : %w", err)
	}
	_, _ = a.Run(ctx, "systemctl", "enable", "--now", "oddjobd")
	return nil
}

// ------------------------------------------------------------ facts

func (a *Linux) shortHostname() (string, error) {
	h, err := a.Hostname()
	if err != nil {
		return "", fmt.Errorf("host name: %w", err)
	}
	h, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(h)), ".")
	if h == "" {
		return "", errors.New("nom d'hôte vide")
	}
	return h, nil
}

// Facts implements agent.System.
func (a *Linux) Facts(st *agent.State) agentproto.Facts {
	f := agentproto.Facts{Platform: agentproto.PlatformLinux, Arch: runtime.GOARCH, Addresses: []string{}}
	f.Hostname, _ = a.shortHostname()
	if st.Policy.Domain.Name != "" && f.Hostname != "" {
		f.FQDN = f.Hostname + "." + st.Policy.Domain.Name
	}
	if data, err := os.ReadFile(a.path("/etc/os-release")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			v = strings.Trim(v, `"`)
			switch k {
			case "PRETTY_NAME":
				f.OS = v
			case "ID":
				f.OSID = v
			case "VERSION_ID":
				f.OSVersion = v
			}
		}
	}
	if data, err := os.ReadFile(a.path("/proc/sys/kernel/osrelease")); err == nil {
		f.Kernel = strings.TrimSpace(string(data))
	}
	f.SSHPassword = a.sshPassword()
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, ad := range addrs {
			if ipn, ok := ad.(*net.IPNet); ok && ipn.IP.IsGlobalUnicast() {
				f.Addresses = append(f.Addresses, ipn.IP.String())
			}
		}
	}
	return f
}
