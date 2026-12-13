package dcagent

import (
	"os/exec"
	"strings"
	"testing"
)

// TestDropInScript runs the ExecStartPre script as systemd hands it to the
// shell ($$ is a literal $).
func TestDropInScript(t *testing.T) {
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("ip not installed")
	}
	for addr, missing := range map[string]bool{"127.0.0.1": false, "192.0.2.254": true} {
		_, line, _ := strings.Cut(dropIn(addr), "ExecStartPre=/bin/sh -c '")
		script, _, _ := strings.Cut(line, "'\n")
		script = strings.ReplaceAll(strings.ReplaceAll(script, "$$", "$"), "seq 60", "seq 2")
		out, err := exec.Command("/bin/sh", "-c", script).CombinedOutput()
		if err != nil || strings.Contains(string(out), "absente") != missing {
			t.Errorf("%s: %v %q", addr, err, out)
		}
	}
}
