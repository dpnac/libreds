package linuxagent

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// The computer's own name must resolve without DNS: SSSD's domain
// provider (and Kerberos) look it up when they start, and a server whose
// DNS is only reachable through a VPN would wait past SSSD's start-up
// deadline while the tunnel is down. Debian puts the host's name on
// 127.0.1.1; a machine cloned from a template keeps the template's.
const (
	hostsFile = "/etc/hosts"
	// hostsLoopback is the address Debian reserves for the host's name.
	hostsLoopback = "127.0.1.1"
	// hostsMark ends the line the agent writes.
	hostsMark = "# libreds-agent"
)

// HostsFile returns /etc/hosts with the computer's names: unchanged when a
// line already gives the full name, otherwise the 127.0.1.1 lines
// (another host's names) replaced by one with fqdn and short. Other lines,
// comments included, are kept as they are.
func HostsFile(cur, fqdn, short string) string {
	fqdn, short = strings.ToLower(fqdn), strings.ToLower(short)
	lines := strings.Split(strings.TrimSuffix(cur, "\n"), "\n")
	if cur == "" {
		lines = []string{"127.0.0.1\tlocalhost"}
	}
	for _, l := range lines {
		addr, names := hostsEntry(l)
		if addr != "" && containsFold(names, fqdn) {
			return cur
		}
	}
	ours := hostsLoopback + "\t" + fqdn + " " + short + "\t" + hostsMark
	out := make([]string, 0, len(lines)+1)
	placed := false
	for _, l := range lines {
		if addr, _ := hostsEntry(l); addr == hostsLoopback {
			if !placed {
				out = append(out, ours)
				placed = true
			}
			continue
		}
		out = append(out, l)
	}
	if !placed {
		// After the IPv4 loopback line when there is one, as Debian does.
		at := len(out)
		for i, l := range out {
			if addr, _ := hostsEntry(l); addr == "127.0.0.1" {
				at = i + 1
				break
			}
		}
		out = append(out[:at], append([]string{ours}, out[at:]...)...)
	}
	return strings.Join(out, "\n") + "\n"
}

// hostsEntry splits a hosts line into its address and names; a comment
// or blank line has no address.
func hostsEntry(l string) (string, []string) {
	l, _, _ = strings.Cut(l, "#")
	f := strings.Fields(l)
	if len(f) < 2 {
		return "", nil
	}
	return f[0], f[1:]
}

func containsFold(names []string, name string) bool {
	for _, n := range names {
		if strings.EqualFold(strings.TrimSuffix(n, "."), name) {
			return true
		}
	}
	return false
}

// applyHosts makes the computer's full and short names resolve locally;
// the original file is kept once with the .libreds-orig suffix.
func (a *Linux) applyHosts(domain string) error {
	host, err := a.shortHostname()
	if err != nil {
		return err
	}
	if domain == "" {
		return errors.New("domaine inconnu")
	}
	fqdn := host + "." + strings.ToLower(domain)
	old, err := os.ReadFile(a.path(hostsFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lire %s : %w", hostsFile, err)
	}
	conf := HostsFile(string(old), fqdn, host)
	if conf == string(old) {
		return nil
	}
	if _, err := a.put(hostsFile, []byte(conf), 0o644); err != nil {
		return err
	}
	a.Log.Info("nom de l'ordinateur ajouté à /etc/hosts", "nom", fqdn)
	return nil
}
