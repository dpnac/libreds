package dcagent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/pkgupdate"
)

// Health collects the controller's state.
func (a *Agent) Health(ctx context.Context) dcproto.Health {
	h := dcproto.Health{CheckedAt: time.Now().UTC()}
	if out, err := a.runner.Run(ctx, nil, "samba", "--version"); err == nil {
		h.SambaVersion = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "Version "))
	}
	realm := a.provisionedRealm(ctx)
	if realm == "" {
		h.Errors = append(h.Errors, "aucun domaine installé")
		h.Sysvol = a.getSysvol()
		return h
	}
	if err := a.reconcileHosts(realm); err != nil {
		h.Errors = append(h.Errors, err.Error())
	}
	out, err := a.runner.Run(ctx, nil, "systemctl", "is-active", "samba-ad-dc")
	h.SambaRunning = err == nil && strings.TrimSpace(out) == "active"
	if !h.SambaRunning {
		h.Errors = append(h.Errors, "le service samba-ad-dc n'est pas actif")
		h.Sysvol = a.getSysvol()
		return h
	}
	if addr := a.boundAddress(); addr != "" {
		h.Errors = append(h.Errors, a.checkListening(ctx, addr)...)
	}
	host, _ := a.hostname()
	short, _, _ := strings.Cut(strings.ToUpper(host), ".")
	if out, err := a.runner.Run(ctx, nil, "samba-tool", "fsmo", "show"); err == nil {
		h.FSMO = parseFSMO(out, short)
	} else {
		h.Errors = append(h.Errors, "samba-tool fsmo show : "+firstLine(out))
	}
	// Over the loopback: Samba listens on the controller's address and the
	// loopback only, and the host name may resolve elsewhere.
	if out, err := a.runner.Run(ctx, nil, "samba-tool", "drs", "showrepl", "--json", "127.0.0.1"); err == nil {
		links, perr := parseShowrepl(out)
		if perr != nil {
			h.Errors = append(h.Errors, "samba-tool drs showrepl : "+perr.Error())
		}
		h.Replication = links
	} else {
		h.Errors = append(h.Errors, "samba-tool drs showrepl : "+firstLine(out))
	}
	h.Sysvol = a.getSysvol()
	return h
}

// reconcileHosts keeps this host's name on the address Samba listens on in
// /etc/hosts: cloud images rewrite the file at boot, and Samba (DRS, KCC)
// reaches itself by name.
func (a *Agent) reconcileHosts(realm string) error {
	addr := a.boundAddress()
	if addr == "" || realm == "?" {
		return nil
	}
	host, err := a.hostname()
	if err != nil {
		return fmt.Errorf("nom d'hôte : %w", err)
	}
	short, _, _ := strings.Cut(strings.ToLower(host), ".")
	fqdn := short + "." + strings.ToLower(realm)
	l := &log{}
	changed, err := a.ensureHosts(l, map[string]string{fqdn: addr}, short)
	if changed {
		a.Log.Info("/etc/hosts corrected", "name", fqdn, "address", addr, "log", l.String())
	}
	if err != nil {
		return fmt.Errorf("%s : %s ne pointe pas vers %s (%w)", a.Paths.Hosts, fqdn, addr, err)
	}
	return nil
}

// checkListening reports what keeps the domain from being served on addr:
// Samba not listening there, or another program holding its DNS port.
func (a *Agent) checkListening(ctx context.Context, addr string) []string {
	var errs []string
	d := net.Dialer{Timeout: 3 * time.Second}
	if conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(addr, a.ldapsPort)); err != nil {
		errs = append(errs, fmt.Sprintf("Samba n'écoute pas sur %s (port %s) : les autres contrôleurs et les postes ne peuvent pas le joindre", addr, a.ldapsPort))
	} else {
		_ = conn.Close()
	}
	if owner := a.dnsPortOwner(ctx, addr); owner != "" {
		errs = append(errs, fmt.Sprintf("le port 53 de %s est pris par %s : le DNS du domaine n'y répond pas ; "+
			"faites écouter ce programme ailleurs, puis redémarrez samba-ad-dc", addr, owner))
	}
	return errs
}

// dnsPortOwner names the program other than Samba listening on addr:53.
func (a *Agent) dnsPortOwner(ctx context.Context, addr string) string {
	out, err := a.runner.Run(ctx, nil, "ss", "-Hlntup", "src", net.JoinHostPort(addr, "53"))
	if err != nil {
		return ""
	}
	for _, field := range strings.Split(out, `(("`)[1:] {
		name, _, _ := strings.Cut(field, `"`)
		// Samba's processes: samba, "dns[master]", "dns(0)"…
		if name != "" && name != "samba" && !strings.HasPrefix(name, "dns") {
			return name
		}
	}
	return ""
}

// boundAddress is the address Samba is limited to ("interfaces = lo ADDR"
// in smb.conf), or "" when it listens everywhere.
func (a *Agent) boundAddress() string {
	data, err := os.ReadFile(a.Paths.SambaConf)
	if err != nil {
		return ""
	}
	section := ""
	for _, line := range strings.Split(string(data), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			section = strings.ToLower(strings.Trim(t, "[] "))
			continue
		}
		k, v, ok := smbKey(t)
		if section != "global" || !ok || k != "interfaces" {
			continue
		}
		for _, f := range strings.Fields(v) {
			f, _, _ = strings.Cut(f, "/")
			if ip, err := netip.ParseAddr(f); err == nil && !ip.IsLoopback() {
				return ip.String()
			}
		}
	}
	return ""
}

func (a *Agent) reportHealth(ctx context.Context) error {
	h := a.Health(ctx)
	if e := a.policyError(); e != "" {
		h.Errors = append(h.Errors, e)
	}
	// Facts too: the companion and Samba versions change with upgrades.
	f := a.facts(ctx)
	h.Facts = &f
	if st, err := pkgupdate.ReadStatus(a.Paths.UpdateStatus); err == nil {
		h.Update = &st
	}
	_, err := a.call(ctx, "/dc/heartbeat", true, h, nil)
	return err
}

// parseFSMO returns the roles whose owner is this host, from
// "SchemaMasterRole owner: CN=NTDS Settings,CN=DC1,CN=Servers,...".
func parseFSMO(out, host string) []string {
	var roles []string
	for _, line := range strings.Split(out, "\n") {
		role, owner, ok := strings.Cut(line, " owner: ")
		if !ok {
			continue
		}
		if strings.Contains(strings.ToUpper(owner), ",CN="+host+",") {
			roles = append(roles, strings.TrimSuffix(strings.TrimSpace(role), "Role"))
		}
	}
	return roles
}

// parseShowrepl reads the inbound links of "samba-tool drs showrepl --json".
func parseShowrepl(out string) ([]dcproto.ReplLink, error) {
	if i := strings.Index(out, "{"); i > 0 {
		out = out[i:] // skip warnings printed before the JSON
	}
	var doc struct {
		RepsFrom []struct {
			NC          string `json:"NC dn"`
			DSA         string `json:"DSA"`
			Message     string `json:"last attempt message"`
			Failures    int    `json:"consecutive failures"`
			LastSuccess string `json:"last success"`
			Deleted     bool   `json:"is deleted"`
		} `json:"repsFrom"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, err //nolint:wrapcheck // reported as a health error.
	}
	links := make([]dcproto.ReplLink, 0, len(doc.RepsFrom))
	for _, r := range doc.RepsFrom {
		if r.Deleted {
			continue
		}
		partner := r.DSA
		if _, srv, ok := strings.Cut(partner, `\`); ok {
			partner = srv
		}
		l := dcproto.ReplLink{Partner: partner, NamingContext: r.NC, Failures: r.Failures, OK: r.Failures == 0}
		// samba-tool prints the host's local time ("CET"): read it in the
		// local zone, where Go knows the abbreviation's offset (time.Parse
		// would take an unknown abbreviation as UTC).
		if t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006 MST", r.LastSuccess, time.Local); err == nil {
			t = t.UTC()
			l.LastSuccess = &t
		}
		switch {
		case !l.OK:
			l.Error = r.Message
		case l.LastSuccess == nil:
			l.Pending = true // "NTTIME(0)": not replicated yet
		}
		links = append(links, l)
	}
	return links, nil
}

func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "WARNING") {
			return line
		}
	}
	return "erreur"
}
