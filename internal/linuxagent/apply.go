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
	"strings"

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
	// origSuffix keeps the file found before the agent's first write.
	origSuffix = ".libreds-orig"
)

// writeAtomic writes data to path through a temporary file.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	// WriteFile keeps the mode of an existing file and applies the umask.
	if err := os.Chmod(tmp, mode); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename %s: %w", path, err)
	}
	return nil
}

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

// put writes a managed file when its content differs, keeping the
// original once. It reports whether it changed the file.
func (a *Agent) put(path string, data []byte, mode os.FileMode) (bool, error) {
	p := a.path(path)
	old, err := os.ReadFile(p)
	if err == nil && bytes.Equal(old, data) {
		if st, err := os.Stat(p); err == nil && st.Mode().Perm() == mode {
			return false, nil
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
	return true, writeAtomic(p, data, mode)
}

// Apply writes the configuration for a policy and restarts what changed.
// first is the run right after the domain join.
func (a *Agent) Apply(ctx context.Context, p agentproto.Policy, first bool) error {
	if a.state.ManageDNS && !first {
		if err := a.applyDNS(ctx, p.Domain); err != nil {
			return fmt.Errorf("DNS : %w", err)
		}
	}
	if a.state.ManageNTP && !first {
		if err := a.applyNTP(ctx, p.Domain); err != nil {
			return fmt.Errorf("NTP : %w", err)
		}
	}
	if _, err := a.applyKerberos(p.Domain); err != nil {
		return fmt.Errorf("kerberos : %w", err)
	}
	host, err := a.shortHostname()
	if err != nil {
		return err
	}
	conf := SSSDConf(p, host)
	old, _ := os.ReadFile(a.path(sssdConf))
	changed, err := a.put(sssdConf, []byte(conf), 0o600)
	if err != nil {
		return err
	}
	if changed || first {
		if !first && namesChanged(string(old), conf) {
			// Names change form: drop what SSSD cached under the old one.
			_, _ = a.Run(ctx, "sss_cache", "-E")
		}
		if _, err := a.Run(ctx, "systemctl", "enable", "sssd"); err != nil {
			return err
		}
		if _, err := a.Run(ctx, "systemctl", "restart", "sssd"); err != nil {
			return fmt.Errorf("SSSD : %w", err)
		}
	}
	return a.applySudo(ctx, p)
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

func (a *Agent) active(ctx context.Context, unit string) bool {
	_, err := a.Run(ctx, "systemctl", "is-active", "--quiet", unit)
	return err == nil
}

// applyDNS sends the domain's queries to its controllers: with
// systemd-resolved, only those of the domain (the server keeps its
// resolvers for the rest); otherwise, through /etc/resolv.conf (the
// controllers forward the other names).
func (a *Agent) applyDNS(ctx context.Context, d agentproto.Domain) error {
	var addrs []string
	for _, c := range d.Controllers {
		addrs = append(addrs, c.Address)
	}
	if len(addrs) == 0 {
		return errors.New("aucun contrôleur actif")
	}
	a.state.ManageDNS = true
	if a.active(ctx, "systemd-resolved") {
		conf := header + "[Resolve]\nDNS=" + strings.Join(addrs, " ") + "\nDomains=~" + d.Name + "\n"
		changed, err := a.put(resolvedDropIn, []byte(conf), 0o644)
		if err != nil || !changed {
			return err
		}
		_, err = a.Run(ctx, "systemctl", "restart", "systemd-resolved")
		return err
	}
	st, err := os.Lstat(a.path(resolvConf))
	if err == nil && st.Mode()&os.ModeSymlink != 0 {
		return errors.New("/etc/resolv.conf est géré par un autre service : faites résoudre le domaine par ses contrôleurs, puis relancez avec --no-dns")
	}
	conf := header + "search " + d.Name + "\n"
	for i, ad := range addrs {
		if i == 3 {
			break // resolv.conf takes three servers
		}
		conf += "nameserver " + ad + "\n"
	}
	_, err = a.put(resolvConf, []byte(conf), 0o644)
	return err
}

// applyNTP synchronises the clock on the controllers: Kerberos refuses a
// clock more than five minutes off.
func (a *Agent) applyNTP(ctx context.Context, d agentproto.Domain) error {
	if _, err := os.Stat(a.path(chronyDir)); err != nil {
		a.Log.Warn("chrony sans /etc/chrony/conf.d : horloge non configurée par l'agent")
		return nil //nolint:nilerr // no chrony configuration directory: leave time alone.
	}
	a.state.ManageNTP = true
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

func (a *Agent) applyKerberos(d agentproto.Domain) (bool, error) {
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
	fmt.Fprintf(&b, "[sssd]\nservices = nss, pam\ndomains = %s\n\n", d.Name)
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
	return b.String()
}

// ------------------------------------------------------------ sudo

// sudoGroup escapes a group name for sudoers (names hold letters,
// digits, spaces and ._-' only: see the console's validation).
func sudoGroup(name string, p agentproto.Policy) string {
	if !p.ShortNames {
		name += "@" + p.Domain.Name
	}
	var b strings.Builder
	for _, r := range name {
		if r == ' ' || r == '\'' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Sudoers returns /etc/sudoers.d/libreds for a policy ("" when no group
// may use sudo).
func Sudoers(p agentproto.Policy) string {
	if len(p.Sudo) == 0 {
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
	return b.String()
}

func (a *Agent) applySudo(ctx context.Context, p agentproto.Policy) error {
	conf := Sudoers(p)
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
	// Check the file before sudo reads it: a broken sudoers file locks
	// everyone out of sudo. Files with a dot are not read by sudo.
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
	return writeAtomic(path, []byte(conf), 0o440)
}

// ------------------------------------------------------------ PAM

// enableMkhomedir creates the home directory at the first login.
func (a *Agent) enableMkhomedir(ctx context.Context) error {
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

func (a *Agent) shortHostname() (string, error) {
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

// Facts describes the server.
func (a *Agent) Facts() agentproto.Facts {
	f := agentproto.Facts{Arch: runtime.GOARCH, AgentVersion: a.Version, Addresses: []string{}}
	f.Hostname, _ = a.shortHostname()
	if a.state.Policy.Domain.Name != "" && f.Hostname != "" {
		f.FQDN = f.Hostname + "." + a.state.Policy.Domain.Name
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
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, ad := range addrs {
			if ipn, ok := ad.(*net.IPNet); ok && ipn.IP.IsGlobalUnicast() {
				f.Addresses = append(f.Addresses, ipn.IP.String())
			}
		}
	}
	return f
}
