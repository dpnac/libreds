package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/dpnac/libreds/internal/agentproto"
)

// sshSystem has an SSH server and records the certificates installed.
type sshSystem struct {
	restartSystem
	cert      string
	installed []string
}

func (s *sshSystem) SSHHostKey() (agentproto.SSHHost, bool) {
	return agentproto.SSHHost{PublicKey: "ssh-ed25519 AAAA-fictif", Certificate: s.cert}, true
}

func (s *sshSystem) InstallSSHHostCertificate(_ context.Context, st *State, cert string) error {
	if st.Policy.SSH == nil {
		panic("certificate without the SSH policy")
	}
	s.cert = cert
	s.installed = append(s.installed, cert)
	return nil
}

// sshConsole enables the authority (ssh) and certifies the host key when
// it has no certificate.
type sshConsole struct {
	ssh   bool
	hosts []*agentproto.SSHHost
}

func (c *sshConsole) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req agentproto.SyncRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	c.hosts = append(c.hosts, req.SSHHost)
	resp := agentproto.SyncResponse{Interval: 60, Policy: agentproto.Policy{Revision: "r1"}}
	if c.ssh {
		resp.Policy = agentproto.Policy{Revision: "r2", SSH: &agentproto.SSHPolicy{UserCAKeys: []string{"ssh-ed25519 CA"}}}
		if req.SSHHost != nil && req.SSHHost.Certificate == "" {
			resp.SSHHostCertificate = "ssh-ed25519-cert-v01@openssh.com CERT"
		}
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func TestSyncSSHHost(t *testing.T) {
	c := &sshConsole{}
	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	data, _ := json.Marshal(State{URL: srv.URL, Secret: "lds_dev_fictif", Joined: true}) //nolint:gosec // test state.
	if err := os.WriteFile(filepath.Join(dir, "state.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	sys := &sshSystem{}
	a := &Agent{StateDir: dir, Version: "test", Log: slog.New(slog.NewTextHandler(io.Discard, nil)), System: sys}
	if err := a.LoadState(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Off: the host key is not sent.
	if _, err := a.Sync(ctx); err != nil || c.hosts[0] != nil {
		t.Fatalf("off: %v, %v", err, c.hosts)
	}
	// Enabled: the policy arrives, the host key follows at once and its
	// certificate is installed.
	c.ssh, c.hosts = true, nil
	if _, err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(c.hosts) != 2 || c.hosts[0] != nil || c.hosts[1] == nil || len(sys.installed) != 1 {
		t.Fatalf("hosts %v, installed %v", c.hosts, sys.installed)
	}
	// Then the current certificate is sent, nothing new.
	c.hosts = nil
	if _, err := a.Sync(ctx); err != nil || len(c.hosts) != 1 || c.hosts[0].Certificate == "" || len(sys.installed) != 1 {
		t.Fatalf("hosts %v, installed %v", c.hosts, sys.installed)
	}
	// Windows and computers without an SSH server send nothing.
	a.System = &restartSystem{}
	c.hosts = nil
	if _, err := a.Sync(ctx); err != nil || c.hosts[0] != nil {
		t.Fatalf("no SSH server: %v", c.hosts)
	}
}
