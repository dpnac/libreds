package linuxagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dpnac/libreds/internal/agent"
)

// Browsers' managed policies (Kerberos sign-in to the single sign-on):
// a file of the agent's own in each installed Chromium-based browser's
// directory, and Firefox's policies.json when no one else wrote it.
var chromiumPolicies = []struct{ install, dir string }{
	{"/opt/google/chrome", "/etc/opt/chrome/policies/managed"},
	{"/usr/lib/chromium", "/etc/chromium/policies/managed"},
	{"/usr/lib64/chromium-browser", "/etc/chromium/policies/managed"},
	{"/opt/microsoft/msedge", "/etc/opt/edge/policies/managed"},
}

const (
	chromiumPolicyFile = "libreds.json"
	firefoxPolicies    = "/etc/firefox/policies/policies.json"
	// managedFirefox marks, in the agent's state, a policies.json the
	// agent wrote.
	managedFirefox = "firefox_policies"
)

var firefoxInstalls = []string{"/usr/lib/firefox-esr", "/usr/lib/firefox", "/usr/lib64/firefox", "/opt/firefox"}

func (a *Linux) exists(p string) bool {
	_, err := os.Stat(a.path(p))
	return err == nil
}

// applyBrowsers lets the installed browsers send the session's Kerberos
// ticket to the names of the policy, and removes what it wrote once the
// list is empty.
func (a *Linux) applyBrowsers(st *agent.State, hosts []string) error {
	var names []string
	for _, h := range hosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" && !slices.Contains(names, h) {
			names = append(names, h)
		}
	}
	slices.Sort(names)
	done := map[string]bool{}
	for _, b := range chromiumPolicies {
		if done[b.dir] {
			continue
		}
		p := filepath.Join(b.dir, chromiumPolicyFile)
		if len(names) == 0 || !a.exists(b.install) {
			if err := os.Remove(a.path(p)); err == nil {
				a.Log.Info("connexion Kerberos au SSO retirée", "fichier", p)
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("retirer %s : %w", p, err)
			}
			continue
		}
		done[b.dir] = true
		data, _ := json.MarshalIndent(map[string]string{"AuthServerAllowlist": strings.Join(names, ",")}, "", "  ") //nolint:errchkjson // plain map.
		if err := a.writePolicy(p, append(data, '\n')); err != nil {
			return err
		}
	}
	return a.applyFirefox(st, names)
}

// applyFirefox writes /etc/firefox/policies/policies.json when Firefox is
// installed and the file is absent or the agent's own.
func (a *Linux) applyFirefox(st *agent.State, names []string) error {
	ours := len(st.Managed[managedFirefox]) > 0
	installed := slices.ContainsFunc(firefoxInstalls, a.exists)
	if len(names) == 0 || !installed {
		if ours {
			if err := os.Remove(a.path(firefoxPolicies)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("retirer %s : %w", firefoxPolicies, err)
			}
			delete(st.Managed, managedFirefox)
			a.Log.Info("connexion Kerberos au SSO retirée", "fichier", firefoxPolicies)
		}
		return nil
	}
	if !ours && a.exists(firefoxPolicies) {
		// Someone else's policies: left alone (see the documentation).
		return nil
	}
	data, _ := json.MarshalIndent(map[string]any{"policies": map[string]any{ //nolint:errchkjson // plain map.
		"Authentication": map[string]any{"SPNEGO": names},
	}}, "", "  ")
	if err := a.writePolicy(firefoxPolicies, append(data, '\n')); err != nil {
		return err
	}
	if st.Managed == nil {
		st.Managed = map[string][]string{}
	}
	st.Managed[managedFirefox] = []string{"1"}
	return nil
}

// writePolicy writes a world-readable policy file when it differs.
func (a *Linux) writePolicy(path string, data []byte) error {
	p := a.path(path)
	if old, err := os.ReadFile(p); err == nil && string(old) == string(data) { //nolint:gosec // fixed system paths.
		return nil
	}
	if err := mkdirPublic(filepath.Dir(p)); err != nil {
		return err
	}
	if err := agent.WriteAtomic(p, data, 0o644); err != nil {
		return err //nolint:wrapcheck // explicit.
	}
	a.Log.Info("connexion Kerberos au SSO autorisée", "fichier", path)
	return nil
}
