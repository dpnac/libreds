package dcagent

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/dpnac/libreds/internal/dcproto"
)

// Samba listens on the controller's declared address only (plus the
// loopback): on a host with a public address and a private one (overlay,
// VPN), the directory must not be reachable from the Internet nor
// registered in DNS under the public address.

// bindOptions are the smb.conf options passed at provision and join.
func (a *Agent) bindOptions(address string) []string {
	return []string{"--option=interfaces = lo " + a.ifaceSpec(address), "--option=bind interfaces only = yes"}
}

// ifaceSpec is the "interfaces" entry for address: with its prefix length.
// Samba matches a bare address against the interfaces it detects, and it
// skips point-to-point interfaces without a peer address (WireGuard, so
// VPN overlays): it would then listen on the loopback only. Given as
// address/length, the interface is taken as is.
func (a *Agent) ifaceSpec(address string) string {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return address
	}
	bits := -1
	if a.prefixes != nil {
		for _, p := range a.prefixes() {
			if p.Addr() == addr {
				bits = p.Bits()
			}
		}
	}
	if bits < 0 {
		bits = 24
		if addr.Is6() {
			bits = 64
		}
	}
	// Samba reads an address that is its network's first or last one as a
	// broadcast address and looks for a detected interface again (a /32,
	// for instance): use a wider network then. The length only sizes
	// NetBIOS broadcasts.
	for ; bits > 0; bits-- {
		if usableIn(addr, bits) {
			break
		}
	}
	return netip.PrefixFrom(addr, bits).String()
}

// usableIn reports whether addr is neither the first nor the last address
// of its network of length bits.
func usableIn(addr netip.Addr, bits int) bool {
	b := addr.AsSlice()
	allZero, allOne := true, true
	for i := bits; i < len(b)*8; i++ {
		bit := b[i/8]>>(7-uint(i%8))&1 == 1
		allZero = allZero && !bit
		allOne = allOne && bit
	}
	return !allZero && !allOne
}

// dropInPath is the systemd drop-in that makes samba-ad-dc wait for the
// controller's address.
func (a *Agent) dropInPath() string {
	return filepath.Join(a.Paths.SystemdDir, "samba-ad-dc.service.d", "libreds-dc.conf")
}

// dropIn waits, before Samba starts, for the declared address to be up:
// it may sit on an interface that comes later (a VPN), and Samba
// binds only to addresses present when it starts.
func dropIn(address string) string {
	return "# libreds-dc: Samba listens on " + address + " only; wait for it at boot.\n" +
		"[Unit]\nWants=network-online.target\nAfter=network-online.target\n\n" +
		"[Service]\nExecStartPre=/bin/sh -c 'for i in $$(seq 60); do [ -n \"$$(ip -o addr show to " + address +
		")\" ] && exit 0; sleep 1; done; echo \"" + address + " absente : Samba démarre sans elle\" >&2'\n"
}

// ensureDropIn installs the drop-in; it reports whether it changed.
func (a *Agent) ensureDropIn(ctx context.Context, l *log, address string) (bool, error) {
	want := dropIn(address)
	if cur, err := os.ReadFile(a.dropInPath()); err == nil && string(cur) == want {
		return false, nil
	}
	if err := writeFile(a.dropInPath(), []byte(want), 0o644); err != nil {
		return false, err
	}
	l.printf("%s : Samba attend l'adresse %s avant de se lancer", a.dropInPath(), address)
	if _, err := a.run(ctx, l, nil, "systemctl", "daemon-reload"); err != nil {
		return true, err
	}
	return true, nil
}

// smbKey normalises an smb.conf parameter name ("bind interfaces only").
func smbKey(line string) (string, string, bool) {
	k, v, ok := strings.Cut(line, "=")
	if !ok {
		return "", "", false
	}
	return strings.ToLower(strings.Join(strings.Fields(k), "")), strings.TrimSpace(v), true
}

// ensureBindConf sets interfaces and bind interfaces only in the [global]
// section of smb.conf; it reports whether it changed.
func (a *Agent) ensureBindConf(l *log, address string) (bool, error) {
	data, err := os.ReadFile(a.Paths.SambaConf)
	if err != nil {
		return false, fmt.Errorf("lire %s : %w", a.Paths.SambaConf, err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	global, section := -1, ""
	var ifaces, bindOnly string
	var keep []string
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			section = strings.ToLower(strings.Trim(t, "[] "))
			if section == "global" {
				global = len(keep)
			}
		}
		if section == "global" {
			if k, v, ok := smbKey(t); ok && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, ";") {
				switch k {
				case "interfaces":
					ifaces = v
					continue
				case "bindinterfacesonly":
					bindOnly = strings.ToLower(v)
					continue
				}
			}
		}
		keep = append(keep, line)
	}
	if global < 0 {
		return false, fmt.Errorf("%s : section [global] introuvable", a.Paths.SambaConf)
	}
	want := "lo " + a.ifaceSpec(address)
	if strings.Join(strings.Fields(ifaces), " ") == want && (bindOnly == "yes" || bindOnly == "true") {
		return false, nil
	}
	out := append([]string{}, keep[:global+1]...)
	out = append(out, "\tinterfaces = "+want, "\tbind interfaces only = yes")
	out = append(out, keep[global+1:]...)
	if err := backup(l, a.Paths.SambaConf); err != nil {
		return false, err
	}
	if err := writeFile(a.Paths.SambaConf, []byte(strings.Join(out, "\n")+"\n"), 0o644); err != nil {
		return false, err
	}
	l.printf("%s : Samba n'écoute plus que sur %s et la boucle locale (interfaces = %s)", a.Paths.SambaConf, address, want)
	return true, nil
}

// ensureForwarder gives Samba's DNS an upstream server for the names
// outside the domain when smb.conf has none (a controller provisioned
// while systemd-resolved hid the upstream servers); an existing value is
// kept. It reports whether it changed.
func (a *Agent) ensureForwarder(l *log, exclude ...string) (bool, error) {
	conf, err := a.readSmbGlobal()
	if err != nil {
		return false, err
	}
	if conf.params["dnsforwarder"] != "" {
		return false, nil
	}
	fwd := a.forwarder(exclude...)
	if fwd == "" {
		l.printf("DNS : aucun serveur amont trouvé ; les noms hors du domaine ne sont pas résolus par Samba (dns forwarder dans %s)", a.Paths.SambaConf)
		return false, nil
	}
	if err := a.addSmbGlobal(l, conf, "dns forwarder = "+fwd); err != nil {
		return false, err
	}
	l.printf("%s : les noms hors du domaine sont transmis à %s (dns forwarder)", a.Paths.SambaConf, fwd)
	return true, nil
}

// smbGlobal is smb.conf with the position and parameters of its [global]
// section (keys normalised by smbKey, comments ignored).
type smbGlobal struct {
	lines  []string
	global int
	params map[string]string
}

func (a *Agent) readSmbGlobal() (smbGlobal, error) {
	data, err := os.ReadFile(a.Paths.SambaConf)
	if err != nil {
		return smbGlobal{}, fmt.Errorf("lire %s : %w", a.Paths.SambaConf, err)
	}
	c := smbGlobal{lines: strings.Split(strings.TrimRight(string(data), "\n"), "\n"), global: -1, params: map[string]string{}}
	section := ""
	for i, line := range c.lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			section = strings.ToLower(strings.Trim(t, "[] "))
			if section == "global" {
				c.global = i
			}
			continue
		}
		if section == "global" && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, ";") {
			if k, v, ok := smbKey(t); ok {
				c.params[k] = v
			}
		}
	}
	if c.global < 0 {
		return smbGlobal{}, fmt.Errorf("%s : section [global] introuvable", a.Paths.SambaConf)
	}
	return c, nil
}

// addSmbGlobal writes smb.conf with params added at the top of [global].
func (a *Agent) addSmbGlobal(l *log, c smbGlobal, params ...string) error {
	out := append([]string{}, c.lines[:c.global+1]...)
	for _, p := range params {
		out = append(out, "\t"+p)
	}
	out = append(out, c.lines[c.global+1:]...)
	if err := backup(l, a.Paths.SambaConf); err != nil {
		return err
	}
	return writeFile(a.Paths.SambaConf, []byte(strings.Join(out, "\n")+"\n"), 0o644)
}

// bindAddress limits an installed controller to its declared address,
// then removes the DNS records Samba registered for its other addresses.
// It also repairs what older companions left out: Samba's DNS forwarder,
// with systemd-resolved the routing of the domain's names, and the
// sessions of the domain administrators on the controller.
func (a *Agent) bindAddress(ctx context.Context, l *log, p dcproto.BindPayload) error {
	if _, err := netip.ParseAddr(p.Address); err != nil {
		return fmt.Errorf("adresse invalide : %q", p.Address)
	}
	if a.provisionedRealm(ctx) == "" {
		return fmt.Errorf("aucun domaine n'est installé sur cette machine")
	}
	confChanged, err := a.ensureBindConf(l, p.Address)
	if err != nil {
		return err
	}
	fwdChanged, err := a.ensureForwarder(l, p.Address)
	if err != nil {
		return err
	}
	logonChanged, err := a.ensureAdminLogon(ctx, l)
	if err != nil {
		return err
	}
	confChanged = confChanged || fwdChanged || logonChanged
	unitChanged, err := a.ensureDropIn(ctx, l, p.Address)
	if err != nil {
		return err
	}
	if p.DNSDomain != "" && a.resolvedManaged() && !exists(a.resolvedDropInPath()) {
		if _, err := a.ensureResolved(ctx, l, p.DNSDomain, "127.0.0.1"); err != nil {
			return err
		}
	}
	if _, err := a.repairResolvedDir(ctx, l); err != nil {
		return err
	}
	if p.Hostname != "" && p.DNSDomain != "" {
		// Samba reaches itself by name: on the declared address too.
		if _, err := a.ensureHosts(l, map[string]string{strings.ToLower(p.Hostname + "." + p.DNSDomain): p.Address}, p.Hostname); err != nil {
			return err
		}
	}
	restart := confChanged || unitChanged
	if !restart {
		pem, err := os.ReadFile(filepath.Join(a.Paths.SambaPriv, "tls", "ca.pem"))
		if err == nil {
			err = a.checkTLS(ctx, p.Address, pem)
		}
		if err == nil {
			l.printf("Samba écoute déjà sur %s uniquement", p.Address)
		} else {
			l.printf("Samba ne répond pas sur %s (%v) : on le relance", p.Address, err)
			restart = true
		}
	}
	if restart {
		if _, err := a.run(ctx, l, nil, "systemctl", "restart", "samba-ad-dc"); err != nil {
			return err
		}
		if _, err := a.waitForTLS(ctx, l, p.Address); err != nil {
			return err
		}
	}
	for _, msg := range a.checkListening(ctx, p.Address) {
		l.printf("Attention : %s", msg)
	}
	a.removeOtherRecords(ctx, l, p)
	return nil
}

// removeOtherRecords deletes the A/AAAA records that point to this host's
// other addresses (registered before Samba was limited to one).
func (a *Agent) removeOtherRecords(ctx context.Context, l *log, p dcproto.BindPayload) {
	names := [][2]string{
		{p.DNSDomain, "@"}, {p.DNSDomain, p.Hostname},
		{p.DNSDomain, "DomainDnsZones"}, {p.DNSDomain, "ForestDnsZones"},
		{"_msdcs." + p.DNSDomain, "gc"},
	}
	removed := 0
	for _, ip := range a.addresses() {
		if ip == p.Address {
			continue
		}
		typ := "A"
		if addr, err := netip.ParseAddr(ip); err == nil && addr.Is6() {
			typ = "AAAA"
		}
		for _, n := range names {
			// Absent records fail: only deletions are logged.
			if _, err := a.runner.Run(ctx, nil, "samba-tool", "dns", "delete", "127.0.0.1", n[0], n[1], typ, ip, "-P"); err == nil {
				l.printf("DNS : %s %s %s → %s supprimé", n[1], n[0], typ, ip)
				removed++
			}
		}
	}
	if removed == 0 {
		l.printf("DNS : aucun enregistrement vers une autre adresse de cette machine")
	}
}
