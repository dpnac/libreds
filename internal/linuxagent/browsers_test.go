package linuxagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dpnac/libreds/internal/agent"
)

func TestApplyBrowsers(t *testing.T) {
	a := newTestAgent(t, &fakeRunner{})
	for _, d := range []string{"/opt/google/chrome", "/usr/lib/chromium", "/usr/lib/firefox-esr"} {
		if err := os.MkdirAll(a.path(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string {
		b, err := os.ReadFile(a.path(p))
		if err != nil {
			return ""
		}
		return string(b)
	}
	chrome := "/etc/opt/chrome/policies/managed/libreds.json"
	chromium := "/etc/chromium/policies/managed/libreds.json"
	edge := "/etc/opt/edge/policies/managed/libreds.json"
	st := &agent.State{}
	if err := a.applyBrowsers(st, []string{"SSO.example.test"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{chrome, chromium} {
		if !strings.Contains(read(p), `"AuthServerAllowlist": "sso.example.test"`) {
			t.Fatalf("%s = %q", p, read(p))
		}
		if fi, _ := os.Stat(a.path(p)); fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s mode %v", p, fi.Mode())
		}
	}
	if read(edge) != "" {
		t.Fatal("Edge is not installed")
	}
	if !strings.Contains(read(firefoxPolicies), `"SPNEGO": [`) || len(st.Managed[managedFirefox]) == 0 {
		t.Fatalf("firefox = %q, %v", read(firefoxPolicies), st.Managed)
	}

	// Off: the agent's files go.
	if err := a.applyBrowsers(st, nil); err != nil {
		t.Fatal(err)
	}
	if read(chrome) != "" || read(chromium) != "" || read(firefoxPolicies) != "" || st.Managed[managedFirefox] != nil {
		t.Fatalf("left: %q %q %q", read(chrome), read(chromium), read(firefoxPolicies))
	}

	// Firefox policies written by someone else are left alone.
	own := `{"policies": {"DisableTelemetry": true}}`
	if err := os.MkdirAll(filepath.Dir(a.path(firefoxPolicies)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.path(firefoxPolicies), []byte(own), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.applyBrowsers(st, []string{"sso.example.test"}); err != nil {
		t.Fatal(err)
	}
	if read(firefoxPolicies) != own {
		t.Fatalf("firefox overwritten: %q", read(firefoxPolicies))
	}
	if err := a.applyBrowsers(st, nil); err != nil || read(firefoxPolicies) != own {
		t.Fatalf("firefox removed: %v %q", err, read(firefoxPolicies))
	}
}
