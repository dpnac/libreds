//go:build linux

package dcagent

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"

	tq "github.com/facebookincubator/tacquito"

	"github.com/dpnac/libreds/internal/dcproto"
)

// TestTACACSReal signs in to the companion's TACACS+ server with a
// password checked by the Samba test DC (ntlm_auth). Needs
// LIBREDS_TEST_SAMBA_CONF (its smb.conf, with
// ntlm auth = mschapv2-and-ntlmv2-only), LIBREDS_TEST_SAMBA_DOMAIN,
// ntlm_auth and samba-tool; runs as root.
func TestTACACSReal(t *testing.T) {
	smbConf, domain := os.Getenv("LIBREDS_TEST_SAMBA_CONF"), os.Getenv("LIBREDS_TEST_SAMBA_DOMAIN")
	if smbConf == "" || domain == "" {
		t.Skip("LIBREDS_TEST_SAMBA_CONF or LIBREDS_TEST_SAMBA_DOMAIN not set")
	}
	if _, err := exec.LookPath("ntlm_auth"); err != nil {
		t.Skip("ntlm_auth not installed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const login, password = "t.tacacs", "Tacacs-Fictif-Passw0rd!"
	samba := func(args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "samba-tool", append(args, "--configfile="+smbConf)...).CombinedOutput()
		return string(out), err
	}
	_, _ = samba("user", "delete", login)
	if out, err := samba("user", "add", login, password); err != nil {
		t.Fatalf("samba-tool: %v %s", err, out)
	}
	t.Cleanup(func() { _, _ = samba("user", "delete", login) })

	a, _ := testAgent(t, "dc1", "ENTREPRISE.LAN")
	a.runner = ExecRunner{}
	a.Paths.SambaConf = smbConf
	a.tacacsAddr = "127.0.0.1:0"
	netbios := strings.ToUpper(strings.Split(domain, ".")[0])
	p := tacacsPolicy()
	p.Rules = []dcproto.TACACSRule{{Name: "Réseau", Members: []string{login}, Privilege: 15}}
	must(t, a.applyTACACS(ctx, p, netbios))
	t.Cleanup(a.stopTACACS)
	addr := a.tacacsListenAddr().String()

	if r := pap(t, addr, tacacsSecret, netbios+`\`+strings.ToUpper(login), password); r.Status != tq.AuthenStatusPass {
		t.Fatalf("PAP: %v %q; events %+v", r.Status, r.ServerMsg, a.tacacsReport().Events)
	}
	if r := pap(t, addr, tacacsSecret, login, "Mauvais-Passw0rd!"); r.Status != tq.AuthenStatusFail {
		t.Fatalf("wrong password: %v", r.Status)
	}
	if e := lastTACACS(a); e.Reason != dcproto.ReasonPassword {
		t.Fatalf("wrong password event: %+v", e)
	}
	if r := pap(t, addr, tacacsSecret, "t.absent", password); r.Status != tq.AuthenStatusFail {
		t.Fatalf("unknown account: %v", r.Status)
	}
	if e := lastTACACS(a); e.Reason != dcproto.ReasonUnknown && e.Reason != dcproto.ReasonPassword {
		t.Fatalf("unknown account event: %+v", e)
	}
	if r := author(t, addr, login, 1, "service=shell", "cmd="); r.Status != tq.AuthorStatusPassAdd || len(r.Args) != 1 || r.Args[0] != "priv-lvl=15" {
		t.Fatalf("shell: %v %v", r.Status, r.Args)
	}
}
