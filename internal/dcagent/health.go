package dcagent

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
)

// Health collects the controller's state.
func (a *Agent) Health(ctx context.Context) dcproto.Health {
	h := dcproto.Health{CheckedAt: time.Now().UTC()}
	if out, err := a.runner.Run(ctx, nil, "samba", "--version"); err == nil {
		h.SambaVersion = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "Version "))
	}
	if a.provisionedRealm(ctx) == "" {
		h.Errors = append(h.Errors, "aucun domaine installé")
		h.Sysvol = a.getSysvol()
		return h
	}
	out, err := a.runner.Run(ctx, nil, "systemctl", "is-active", "samba-ad-dc")
	h.SambaRunning = err == nil && strings.TrimSpace(out) == "active"
	if !h.SambaRunning {
		h.Errors = append(h.Errors, "le service samba-ad-dc n'est pas actif")
		h.Sysvol = a.getSysvol()
		return h
	}
	host, _ := a.hostname()
	short, _, _ := strings.Cut(strings.ToUpper(host), ".")
	if out, err := a.runner.Run(ctx, nil, "samba-tool", "fsmo", "show"); err == nil {
		h.FSMO = parseFSMO(out, short)
	} else {
		h.Errors = append(h.Errors, "samba-tool fsmo show : "+firstLine(out))
	}
	if out, err := a.runner.Run(ctx, nil, "samba-tool", "drs", "showrepl", "--json"); err == nil {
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

func (a *Agent) reportHealth(ctx context.Context) error {
	_, err := a.call(ctx, "/dc/heartbeat", true, a.Health(ctx), nil)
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
		if t, err := time.Parse("Mon Jan _2 15:04:05 2006 MST", r.LastSuccess); err == nil {
			l.LastSuccess = &t
		}
		if !l.OK || l.LastSuccess == nil {
			l.OK = false
			l.Error = r.Message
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
