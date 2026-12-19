package dcagent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/selftls"
)

// fakeRunner records commands and simulates samba-tool's effects.
type fakeRunner struct {
	t     *testing.T
	paths Paths
	mu    sync.Mutex
	calls []string
	envs  [][]string
	fail  map[string]string // command prefix → error output
	failN map[string]int    // command prefix → failures left
	out   map[string]string // command prefix → output
	realm string
	caPEM []byte
	stdin []string
}

func (f *fakeRunner) Run(_ context.Context, env []string, name string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	f.envs = append(f.envs, env)
	for prefix, n := range f.failN {
		if n > 0 && strings.HasPrefix(line, prefix) {
			f.failN[prefix] = n - 1
			return "connection refused", errors.New("exit status 5")
		}
	}
	for prefix, out := range f.fail {
		if strings.HasPrefix(line, prefix) {
			return out, errors.New("exit status 1")
		}
	}
	for prefix, out := range f.out {
		if strings.HasPrefix(line, prefix) {
			return out, nil
		}
	}
	switch {
	case strings.HasPrefix(line, "samba-tool domain provision"), strings.HasPrefix(line, "samba-tool domain join"):
		priv := f.paths.SambaPriv
		must(f.t, os.MkdirAll(filepath.Join(priv, "tls"), 0o755))
		must(f.t, os.WriteFile(filepath.Join(priv, "sam.ldb"), nil, 0o600))
		must(f.t, os.WriteFile(filepath.Join(priv, "krb5.conf"), []byte("[libdefaults]\n\tdefault_realm = "+f.realm+"\n"), 0o644))
		must(f.t, os.WriteFile(f.paths.SambaConf, []byte("[global]\n\trealm = "+f.realm+"\n"), 0o644))
		must(f.t, os.WriteFile(filepath.Join(priv, "tls", "ca.pem"), f.caPEM, 0o644))
		return "Admin password: Gen3rated-Pass\nprovisioned", nil
	case line == "systemctl is-active samba-ad-dc":
		return "active\n", nil
	case line == "samba --version":
		return "Version 4.22.4-Debian\n", nil
	case line == "samba-tool fsmo show":
		return "SchemaMasterRole owner: CN=NTDS Settings,CN=DC1,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=entreprise,DC=lan\n" +
			"PdcEmulationMasterRole owner: CN=NTDS Settings,CN=DC1,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=entreprise,DC=lan\n", nil
	case line == "samba-tool drs showrepl --json 127.0.0.1":
		return `WARNING: x
{"repsFrom": [
 {"NC dn": "DC=entreprise,DC=lan", "DSA": "Default-First-Site-Name\\DC2", "last attempt message": "was successful", "consecutive failures": 0, "last success": "Sat Dec  6 05:46:40 2025 UTC", "is deleted": false},
 {"NC dn": "CN=Configuration,DC=entreprise,DC=lan", "DSA": "Default-First-Site-Name\\DC2", "last attempt message": "WERR_BADFILE", "consecutive failures": 3, "last success": "NTTIME(0)", "is deleted": false}
]}`, nil
	case strings.HasPrefix(line, "apt-get install -y -q freeradius"):
		must(f.t, os.WriteFile(filepath.Join(f.paths.FreeRADIUS, "radiusd.conf"), nil, 0o640))
		return "Setting up freeradius", nil
	case strings.HasPrefix(line, "samba-tool domain backup offline --targetdir="):
		dir := strings.TrimPrefix(args[3], "--targetdir=")
		must(f.t, os.WriteFile(filepath.Join(dir, "samba-backup-entreprise.lan-2026-01-01T02-30-00.123456.tar.bz2"), backupBytes, 0o600))
		return "Backup succeeded.", nil
	case strings.HasPrefix(line, "rsync "):
		return ">f+++++++++ entreprise.lan/Policies/gpt.ini\n", nil
	}
	return "", nil
}

func (f *fakeRunner) RunInput(ctx context.Context, env []string, stdin, name string, args ...string) (string, error) {
	f.mu.Lock()
	f.stdin = append(f.stdin, stdin)
	f.mu.Unlock()
	return f.Run(ctx, env, name, args...)
}

func (f *fakeRunner) has(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// testAgent returns an agent on a temporary root, with an LDAPS stand-in
// listening on 127.0.0.1.
func testAgent(t *testing.T, hostname, realm string) (*Agent, *fakeRunner) {
	t.Helper()
	root := t.TempDir()
	p := Paths{
		StateDir: filepath.Join(root, "etc/libreds-dc"), SambaConf: filepath.Join(root, "etc/samba/smb.conf"),
		SambaPriv: filepath.Join(root, "var/lib/samba/private"), Sysvol: filepath.Join(root, "var/lib/samba/sysvol"),
		Krb5Conf: filepath.Join(root, "etc/krb5.conf"), ResolvConf: filepath.Join(root, "etc/resolv.conf"),
		Hosts: filepath.Join(root, "etc/hosts"), ChronyConfD: filepath.Join(root, "etc/chrony/conf.d"),
		NTPSignd: filepath.Join(root, "var/lib/samba/ntp_signd"), SystemdDir: filepath.Join(root, "etc/systemd/system"),
		FreeRADIUS: filepath.Join(root, "etc/freeradius/3.0"), RADIUSSocket: filepath.Join(root, "run/libreds-dc/radius.sock"),
	}
	must(t, os.MkdirAll(filepath.Join(root, "etc/samba"), 0o755))
	must(t, os.WriteFile(p.Hosts, []byte("127.0.0.1\tlocalhost\n127.0.1.1\t"+hostname+".entreprise.lan "+hostname+"\n"), 0o644))
	must(t, os.WriteFile(p.ResolvConf, []byte("nameserver 192.0.2.53\n"), 0o644))
	must(t, os.WriteFile(p.SambaConf, []byte("[global]\n\tworkgroup = WORKGROUP\n"), 0o644))
	// Stand-in LDAPS listener: any TLS server whose certificate is the CA.
	ldaps := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(ldaps.Close)
	_, port, _ := net.SplitHostPort(ldaps.Listener.Addr().String())
	f := &fakeRunner{t: t, paths: p, realm: realm, fail: map[string]string{}, failN: map[string]int{}, out: map[string]string{},
		caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ldaps.Certificate().Raw})}
	a := &Agent{
		Paths: p, Version: "test", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		runner: f, hostname: func() (string, error) { return hostname, nil }, ldapsPort: port, radiusPorts: [2]int{1812, 1813},
		addresses: func() []string { return []string{"203.0.113.7", "127.0.0.1", "2001:db8::7"} },
		prefixes: func() []netip.Prefix {
			return []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8"), netip.MustParsePrefix("203.0.113.7/24")}
		},
		sysvolProxy: newSysvolProxy("127.0.0.1:0", "127.0.0.1:1"), sysvolHelper: "/usr/bin/libreds-dc", sysvolPort: "873",
		ctx: t.Context(),
	}
	return a, f
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return string(b)
}

func TestProvision(t *testing.T) {
	a, f := testAgent(t, "dc1", "ENTREPRISE.LAN")
	ctx := context.Background()
	payload, _ := json.Marshal(dcproto.ProvisionPayload{
		Realm: "ENTREPRISE.LAN", Domain: "ENTREPRISE", DNSDomain: "entreprise.lan",
		Hostname: "dc1", Address: "127.0.0.1", AdminPassword: "S3cret-Admin-Pass",
	})
	res := a.runJob(ctx, dcproto.Job{ID: 1, Kind: dcproto.JobProvision, Payload: payload})
	if !res.OK || !strings.Contains(res.CACert, "BEGIN CERTIFICATE") {
		t.Fatalf("result = %+v", res)
	}
	if strings.Contains(res.Output, "S3cret-Admin-Pass") || strings.Contains(res.Output, "--adminpass") ||
		strings.Contains(res.Output, "Gen3rated") || !strings.Contains(res.Output, "Admin password: ********") {
		t.Fatalf("password not redacted:\n%s", res.Output)
	}
	if !f.has("python3 -c import sys") || len(f.stdin) != 1 || f.stdin[0] != "S3cret-Admin-Pass" {
		t.Fatalf("Administrator password not set through stdin: %v", f.stdin)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "S3cret-Admin-Pass") {
			t.Fatalf("password on a command line: %s", c)
		}
	}
	for _, want := range []string{
		"systemctl disable --now smbd nmbd winbind",
		"samba-tool domain provision --realm=ENTREPRISE.LAN --domain=ENTREPRISE --server-role=dc",
		"systemctl unmask samba-ad-dc", "systemctl restart samba-ad-dc", "systemctl restart chrony",
	} {
		if !f.has(want) {
			t.Errorf("missing command %q in %v", want, f.calls)
		}
	}
	if !f.has("samba-tool domain provision") || !strings.Contains(strings.Join(f.calls, "\n"), "--option=dns forwarder = 192.0.2.53") {
		t.Errorf("forwarder not set: %v", f.calls)
	}
	hosts := read(t, a.Paths.Hosts)
	if strings.Contains(hosts, "127.0.1.1") || !strings.Contains(hosts, "127.0.0.1\tdc1.entreprise.lan dc1 # libreds-dc") {
		t.Errorf("hosts =\n%s", hosts)
	}
	if r := read(t, a.Paths.ResolvConf); !strings.Contains(r, "nameserver 127.0.0.1") || !strings.Contains(r, "search entreprise.lan") {
		t.Errorf("resolv.conf =\n%s", r)
	}
	if !strings.Contains(read(t, a.Paths.Krb5Conf), "ENTREPRISE.LAN") {
		t.Error("krb5.conf not installed")
	}
	backups, _ := filepath.Glob(a.Paths.SambaConf + ".libreds-*")
	if len(backups) != 1 {
		t.Errorf("smb.conf backup = %v", backups)
	}

	// Rerun: same realm, resumed without provisioning again.
	f.calls = nil
	if res := a.runJob(ctx, dcproto.Job{ID: 2, Kind: dcproto.JobProvision, Payload: payload}); !res.OK || f.has("samba-tool domain provision") {
		t.Fatalf("rerun = %+v, calls %v", res, f.calls)
	}
	// Another realm: refused.
	other, _ := json.Marshal(dcproto.ProvisionPayload{Realm: "AUTRE.LAN", Hostname: "dc1", Address: "127.0.0.1"})
	if res := a.runJob(ctx, dcproto.Job{ID: 3, Kind: dcproto.JobProvision, Payload: other}); res.OK || !strings.Contains(res.Error, "ENTREPRISE.LAN") {
		t.Fatalf("other realm = %+v", res)
	}

	h := a.Health(ctx)
	if !h.SambaRunning || len(h.FSMO) != 2 || h.FSMO[0] != "SchemaMaster" || h.SambaVersion != "4.22.4-Debian" {
		t.Fatalf("health = %+v", h)
	}
	if len(h.Replication) != 2 || !h.Replication[0].OK || h.Replication[0].Partner != "DC2" || h.Replication[0].LastSuccess == nil ||
		h.Replication[1].OK || h.Replication[1].Error != "WERR_BADFILE" {
		t.Fatalf("replication = %+v", h.Replication)
	}
}

func TestProvisionChecks(t *testing.T) {
	a, f := testAgent(t, "srv-autre", "ENTREPRISE.LAN")
	payload, _ := json.Marshal(dcproto.ProvisionPayload{Realm: "ENTREPRISE.LAN", Hostname: "dc1", Address: "127.0.0.1"})
	res := a.runJob(context.Background(), dcproto.Job{Kind: dcproto.JobProvision, Payload: payload})
	if res.OK || !strings.Contains(res.Error, `"srv-autre"`) || len(f.calls) != 0 {
		t.Fatalf("wrong host = %+v, calls %v", res, f.calls)
	}

	a, f = testAgent(t, "dc1", "ENTREPRISE.LAN")
	f.fail["samba-tool domain provision"] = "ERROR: provision failed: S3cret-Admin-Pass rejected"
	payload, _ = json.Marshal(dcproto.ProvisionPayload{Realm: "ENTREPRISE.LAN", Hostname: "dc1", Address: "127.0.0.1", AdminPassword: "S3cret-Admin-Pass"})
	res = a.runJob(context.Background(), dcproto.Job{Kind: dcproto.JobProvision, Payload: payload})
	if res.OK || strings.Contains(res.Output+res.Error, "S3cret-Admin-Pass") || !strings.Contains(res.Output, "ÉCHEC") {
		t.Fatalf("failure = %+v", res)
	}
	if res := a.runJob(context.Background(), dcproto.Job{Kind: "unknown"}); res.OK {
		t.Fatal("unknown job kind accepted")
	}
}

func TestJoinAndSysvol(t *testing.T) {
	a, f := testAgent(t, "dc2", "ENTREPRISE.LAN")
	ctx := context.Background()
	payload, _ := json.Marshal(dcproto.JoinPayload{
		Realm: "ENTREPRISE.LAN", Domain: "ENTREPRISE", DNSDomain: "entreprise.lan",
		Hostname: "dc2", Address: "127.0.0.1", PrimaryHostname: "dc1", PrimaryAddress: "10.0.0.10",
		User: "libreds-svc", Password: "Svc-Passw0rd-xyz",
	})
	res := a.runJob(ctx, dcproto.Job{Kind: dcproto.JobJoin, Payload: payload})
	if !res.OK {
		t.Fatalf("join = %+v", res)
	}
	var joinEnv []string
	for i, c := range f.calls {
		if strings.HasPrefix(c, "samba-tool domain join entreprise.lan DC --server=dc1.entreprise.lan -U ENTREPRISE\\libreds-svc") {
			joinEnv = f.envs[i]
		}
		if strings.Contains(c, "Svc-Passw0rd-xyz") {
			t.Fatalf("password on the command line: %s", c)
		}
	}
	if len(joinEnv) != 1 || joinEnv[0] != "PASSWD=Svc-Passw0rd-xyz" {
		t.Fatalf("join env = %v (calls %v)", joinEnv, f.calls)
	}
	hosts := read(t, a.Paths.Hosts)
	if !strings.Contains(hosts, "10.0.0.10\tdc1.entreprise.lan dc1") || !strings.Contains(hosts, "127.0.0.1\tdc2.entreprise.lan dc2") {
		t.Errorf("hosts =\n%s", hosts)
	}
	if r := read(t, a.Paths.ResolvConf); !strings.Contains(r, "nameserver 127.0.0.1\nnameserver 10.0.0.10") {
		t.Errorf("resolv.conf =\n%s", r)
	}

	// Replica side of SYSVOL.
	a.state = State{URL: "https://libreds.entreprise.lan"}
	tp, _ := json.Marshal(dcproto.SysvolTargetPayload{PrimaryAddress: "10.0.0.10", Secret: "rsync-secret", IntervalSeconds: 300})
	// The primary opens its share a little later: the first copy waits.
	f.failN["rsync -rlt"] = 2
	res = a.runJob(ctx, dcproto.Job{Kind: dcproto.JobSysvolTarget, Payload: tp})
	if !res.OK || strings.Count(strings.Join(f.calls, "\n"), "rsync -rlt") != 3 || !strings.Contains(res.Output, "essai 2/6") {
		t.Fatalf("sysvol target = %+v", res)
	}
	if !f.has("rsync -rlt --delete-after") || !f.has("samba-tool ntacl sysvolreset") {
		t.Fatalf("calls = %v", f.calls)
	}
	if fi, err := os.Stat(a.rsyncPasswordFile()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("password file: %v %v", fi, err)
	}
	if st := a.getSysvol(); st == nil || !st.OK || st.LastSync == nil || st.Role != "target" {
		t.Fatalf("sysvol status = %+v", st)
	}
	var saved State
	must(t, json.Unmarshal([]byte(read(t, a.statePath())), &saved))
	if saved.Sysvol == nil || saved.Sysvol.PrimaryAddress != "10.0.0.10" {
		t.Fatalf("state = %+v", saved)
	}

	// Primary side.
	sp, _ := json.Marshal(dcproto.SysvolSourcePayload{Replicas: []string{"10.0.0.11"}, Secret: "rsync-secret"})
	if res := a.runJob(ctx, dcproto.Job{Kind: dcproto.JobSysvolSource, Payload: sp}); !res.OK || strings.Contains(res.Output, "rsync-secret") {
		t.Fatalf("sysvol source = %+v", res)
	}
	conf := read(t, filepath.Join(a.Paths.StateDir, "rsyncd.conf"))
	if !strings.Contains(conf, "hosts allow = 10.0.0.11") || !strings.Contains(conf, "read only = yes") {
		t.Fatalf("rsyncd.conf =\n%s", conf)
	}
	if read(t, filepath.Join(a.Paths.StateDir, "rsyncd.secrets")) != "libreds-sysvol:rsync-secret\n" {
		t.Fatal("rsyncd.secrets")
	}
	if a.sysvolProxy.addr() != nil {
		t.Fatal("SYSVOL TLS listener without TLS")
	}

	// Through TLS (audit item 11): the module on the loopback, the
	// companion serving it; the replica's rsync through sysvol-connect.
	sp, _ = json.Marshal(dcproto.SysvolSourcePayload{Replicas: []string{"10.0.0.11"}, Secret: "rsync-secret", TLS: true})
	if res := a.runJob(ctx, dcproto.Job{Kind: dcproto.JobSysvolSource, Payload: sp}); !res.OK {
		t.Fatalf("sysvol source TLS = %+v", res)
	}
	conf = read(t, filepath.Join(a.Paths.StateDir, "rsyncd.conf"))
	if !strings.Contains(conf, "address = 127.0.0.1\nport = 8873\n") || !strings.Contains(conf, "hosts allow = 127.0.0.1\n") {
		t.Fatalf("rsyncd.conf TLS =\n%s", conf)
	}
	if a.sysvolProxy.addr() == nil || a.state.SysvolSource == nil || !a.state.SysvolSource.TLS {
		t.Fatalf("SYSVOL TLS not served: %+v", a.state.SysvolSource)
	}
	tp, _ = json.Marshal(dcproto.SysvolTargetPayload{PrimaryAddress: "10.0.0.10", Secret: "rsync-secret", IntervalSeconds: 300, TLS: true})
	f.calls, f.envs = nil, nil
	if res := a.runJob(ctx, dcproto.Job{Kind: dcproto.JobSysvolTarget, Payload: tp}); !res.OK {
		t.Fatalf("sysvol target TLS = %+v", res)
	}
	found := false
	for i, c := range f.calls {
		if strings.HasPrefix(c, "rsync -rlt") {
			found = slices.Equal(f.envs[i], []string{"RSYNC_CONNECT_PROG='/usr/bin/libreds-dc' sysvol-connect %H"})
		}
	}
	if !found {
		t.Fatalf("rsync through TLS: calls %v envs %v", f.calls, f.envs)
	}
	// Back to clear rsync (an older replica joined): the port is freed.
	sp, _ = json.Marshal(dcproto.SysvolSourcePayload{Replicas: []string{"10.0.0.11"}, Secret: "rsync-secret"})
	if res := a.runJob(ctx, dcproto.Job{Kind: dcproto.JobSysvolSource, Payload: sp}); !res.OK || a.sysvolProxy.addr() != nil {
		t.Fatalf("sysvol source without TLS = %+v", res)
	}

	bad, _ := json.Marshal(dcproto.SysvolSourcePayload{Replicas: []string{"10.0.0.11 ; rm"}, Secret: "x"})
	if res := a.runJob(ctx, dcproto.Job{Kind: dcproto.JobSysvolSource, Payload: bad}); res.OK {
		t.Fatal("bad replica address accepted")
	}
}

// TestEnrollAndPoll runs the companion against a stand-in server.
func TestEnrollAndPoll(t *testing.T) {
	a, _ := testAgent(t, "dc1", "ENTREPRISE.LAN")
	var mu sync.Mutex
	var results []dcproto.JobResult
	var heartbeats int
	served := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		auth := r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/api/v1/dc/enroll":
			var req dcproto.EnrollRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Token != "tok" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":{"code":"invalid_token","message":"x"}}`))
				return
			}
			_ = json.NewEncoder(w).Encode(dcproto.EnrollResponse{ControllerID: "id1", Role: "primary", Secret: "s3"})
		case "/api/v1/dc/poll":
			if auth != "Bearer s3" {
				w.WriteHeader(401)
				return
			}
			if served {
				w.WriteHeader(204)
				return
			}
			served = true
			_ = json.NewEncoder(w).Encode(dcproto.Job{ID: 7, Kind: "unknown", Payload: json.RawMessage(`{}`)})
		case "/api/v1/dc/jobs/7/result":
			var res dcproto.JobResult
			_ = json.NewDecoder(r.Body).Decode(&res)
			results = append(results, res)
			w.WriteHeader(204)
		case "/api/v1/dc/heartbeat":
			heartbeats++
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	if _, err := a.Enroll(ctx, srv.URL, "bad", "", ""); err == nil || !strings.Contains(err.Error(), "jeton") {
		t.Fatalf("bad token = %v", err)
	}
	resp, err := a.Enroll(ctx, srv.URL, "tok", "", "")
	if err != nil || resp.Secret != "s3" {
		t.Fatalf("enroll = %+v, %v", resp, err)
	}
	if fi, err := os.Stat(a.statePath()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", fi, err)
	}
	b := New(a.Paths, "test", a.Log)
	b.runner, b.hostname = a.runner, a.hostname
	must(t, b.LoadState())
	if b.state.Secret != "s3" {
		t.Fatalf("loaded state = %+v", b.state)
	}
	must(t, b.pollOnce(ctx))
	must(t, b.pollOnce(ctx))
	mu.Lock()
	defer mu.Unlock()
	if len(results) != 1 || results[0].OK || !strings.Contains(results[0].Error, "inconnu") || heartbeats != 1 {
		t.Fatalf("results = %+v, heartbeats = %d", results, heartbeats)
	}
}

// TestEnrollPinnedCA trusts the console's internal CA by its fingerprint.
func TestEnrollPinnedCA(t *testing.T) {
	a, _ := testAgent(t, "dc1", "ENTREPRISE.LAN")
	files, err := selftls.Ensure(filepath.Join(t.TempDir(), "tls"), []string{"127.0.0.1"}, time.Now())
	must(t, err)
	pair, err := tls.LoadX509KeyPair(files.CertFile, files.KeyFile)
	must(t, err)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(dcproto.EnrollResponse{ControllerID: "id1", Role: "primary", Secret: "s3"})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	ctx := context.Background()

	// Without the CA the console is not trusted.
	if _, err := a.Enroll(ctx, srv.URL, "tok", "", ""); err == nil {
		t.Fatal("untrusted console accepted")
	}
	wrong := strings.Repeat("ab", 32)
	if _, err := a.Enroll(ctx, srv.URL, "tok", "", wrong); err == nil || !strings.Contains(err.Error(), "empreinte") {
		t.Fatalf("wrong fingerprint = %v", err)
	}
	if _, err := a.Enroll(ctx, strings.Replace(srv.URL, "https", "http", 1), "tok", "", files.Fingerprint); err == nil {
		t.Fatal("fingerprint over http accepted")
	}
	resp, err := a.Enroll(ctx, srv.URL, "tok", "", "SHA256:"+strings.ToUpper(files.Fingerprint))
	if err != nil || resp.Secret != "s3" {
		t.Fatalf("pinned enroll = %+v, %v", resp, err)
	}
	if want := filepath.Join(a.Paths.StateDir, ConsoleCAFile); a.state.CAFile != want || read(t, want) != read(t, files.CACert) {
		t.Fatalf("CA file = %q", a.state.CAFile)
	}
	// Reloaded state still trusts the console.
	b := New(a.Paths, "test", a.Log)
	b.runner, b.hostname = a.runner, a.hostname
	must(t, b.LoadState())
	if _, err := b.call(ctx, "/dc/heartbeat", true, struct{}{}, nil); err != nil {
		t.Fatalf("call after reload: %v", err)
	}
}

// TestEnrollLocal enrolls with the file left by the console on the same
// machine, then deletes it.
func TestEnrollLocal(t *testing.T) {
	a, _ := testAgent(t, "dc1", "ENTREPRISE.LAN")
	files, err := selftls.Ensure(filepath.Join(t.TempDir(), "tls"), []string{"127.0.0.1"}, time.Now())
	must(t, err)
	pair, err := tls.LoadX509KeyPair(files.CertFile, files.KeyFile)
	must(t, err)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req dcproto.EnrollRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Token != "local-tok" {
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"error":{"code":"invalid_token","message":"x"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(dcproto.EnrollResponse{ControllerID: "id1", Role: "primary", Secret: "s3"})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), dcproto.LocalEnrollmentFile)

	if err := a.EnrollLocal(ctx, path); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("no file = %v", err)
	}
	write := func(tok string) {
		data, _ := json.Marshal(dcproto.LocalEnrollment{URL: srv.URL, Token: tok, CAFile: files.CACert})
		must(t, os.WriteFile(path, data, 0o640))
	}
	// A refused token removes the file: no endless retries.
	write("bad")
	if err := a.EnrollLocal(ctx, path); err == nil {
		t.Fatal("bad token accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("refused enrollment file kept")
	}
	write("local-tok")
	must(t, a.EnrollLocal(ctx, path))
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("enrollment file kept")
	}
	b := New(a.Paths, "test", a.Log)
	b.runner, b.hostname = a.runner, a.hostname
	must(t, b.LoadState())
	if b.state.Secret != "s3" || b.state.CAFile != filepath.Join(a.Paths.StateDir, ConsoleCAFile) {
		t.Fatalf("state = %+v", b.state)
	}
}
