package dcagent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
)

// RADIUS / 802.1X: when the console turns RADIUS on, the companion
// installs FreeRADIUS, writes a virtual server (sites-available/libreds)
// and its modules (mods-available/libreds) in place of Debian's default
// ones, keeps the server's TLS key, and answers FreeRADIUS through a Unix
// socket (radius-helper, see radiusauth.go): passwords are checked by
// ntlm_auth run by the companion, access by the console's rules.

const (
	radiusHeader  = "# Managed by libreds-dc (LibreDS): local changes are overwritten.\n"
	radiusService = "freeradius"
	// radiusInstallRetry spaces the attempts to install FreeRADIUS.
	radiusInstallRetry = 10 * time.Minute
	// radiusSelfSigned is the validity of the fallback certificate.
	radiusSelfSigned = 2 * 365 * 24 * time.Hour
	// radiusRenew: a certificate this close to its end is replaced.
	radiusRenew = 30 * 24 * time.Hour
	// radiusMaxEvents are kept until the console takes them.
	radiusMaxEvents = 1000
)

// defaultRADIUSLinks are Debian's enabled modules and sites the
// companion's configuration replaces (the default eap module needs the
// default sites; the default site listens on the same ports).
var defaultRADIUSLinks = []string{"mods-enabled/eap", "sites-enabled/default", "sites-enabled/inner-tunnel"}

// radiusRuntime is the RADIUS state of a running companion.
type radiusRuntime struct {
	mu sync.Mutex
	// policy is the configuration applied, used to authorize users;
	// netbios is the domain ntlm_auth checks passwords against.
	policy  *dcproto.RADIUS
	netbios string
	events  []dcproto.RADIUSEvent
	err     string
	// installTried is the last attempt to install FreeRADIUS.
	installTried time.Time
	loaded       bool
}

// radiusSaved is what radius.json keeps across restarts, for the
// authorizations while the console is unreachable.
type radiusSaved struct {
	NetBIOS string          `json:"netbios"`
	Policy  *dcproto.RADIUS `json:"policy"`
}

func (a *Agent) radiusSavedPath() string { return filepath.Join(a.Paths.StateDir, "radius.json") }

// loadRADIUS reads the configuration applied before a restart.
func (a *Agent) loadRADIUS() {
	r := &a.radius
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.loaded {
		return
	}
	r.loaded = true
	data, err := os.ReadFile(a.radiusSavedPath())
	if err != nil {
		return
	}
	var s radiusSaved
	if json.Unmarshal(data, &s) == nil && s.Policy != nil {
		r.policy, r.netbios = s.Policy, s.NetBIOS
	}
}

func (a *Agent) setRADIUSPolicy(p *dcproto.RADIUS, netbios string) error {
	r := &a.radius
	r.mu.Lock()
	r.policy, r.netbios = p, netbios
	r.mu.Unlock()
	if p == nil {
		if err := os.Remove(a.radiusSavedPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("RADIUS : %w", err)
		}
		return nil
	}
	// The shared secrets are in it, as in FreeRADIUS' files: root only.
	data, err := json.Marshal(radiusSaved{NetBIOS: netbios, Policy: p})
	if err != nil {
		return fmt.Errorf("RADIUS : %w", err)
	}
	return writeFile(a.radiusSavedPath(), data, 0o600)
}

// currentRADIUS returns the applied configuration.
func (a *Agent) currentRADIUS() (*dcproto.RADIUS, string) {
	a.loadRADIUS()
	a.radius.mu.Lock()
	defer a.radius.mu.Unlock()
	return a.radius.policy, a.radius.netbios
}

func (a *Agent) setRADIUSError(err error) {
	a.radius.mu.Lock()
	defer a.radius.mu.Unlock()
	a.radius.err = ""
	if err != nil {
		a.radius.err = err.Error()
	}
}

// recordRADIUS keeps an authentication for the console.
func (a *Agent) recordRADIUS(e dcproto.RADIUSEvent) {
	if e.At.IsZero() {
		e.At = a.clock()
	}
	a.radius.mu.Lock()
	defer a.radius.mu.Unlock()
	a.radius.events = append(a.radius.events, e)
	if n := len(a.radius.events); n > radiusMaxEvents {
		a.radius.events = slices.Delete(a.radius.events, 0, n-radiusMaxEvents)
	}
}

// ackRADIUSEvents forgets the first n events (sent to the console).
func (a *Agent) ackRADIUSEvents(n int) {
	a.radius.mu.Lock()
	defer a.radius.mu.Unlock()
	n = min(n, len(a.radius.events))
	a.radius.events = slices.Delete(a.radius.events, 0, n)
}

func (a *Agent) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

// ------------------------------------------------------------- report

// radiusInstalled reports whether FreeRADIUS' configuration is there.
func (a *Agent) radiusInstalled() bool {
	_, err := os.Stat(filepath.Join(a.Paths.FreeRADIUS, "radiusd.conf"))
	return err == nil
}

// radiusReport is the state sent with the policy request.
func (a *Agent) radiusReport(ctx context.Context) *dcproto.RADIUSReport {
	a.loadRADIUS()
	rep := &dcproto.RADIUSReport{Installed: a.radiusInstalled()}
	if rep.Installed {
		if _, err := a.runner.Run(ctx, nil, "systemctl", "is-active", "--quiet", radiusService); err == nil {
			rep.Running = true
		}
		if out, err := a.runner.Run(ctx, nil, "dpkg-query", "-W", "-f=${Version}", radiusService); err == nil {
			rep.Version = strings.TrimSpace(out)
		}
	}
	if key, err := a.radiusKey(); err == nil {
		if der, err := x509.MarshalPKIXPublicKey(&key.PublicKey); err == nil {
			rep.PublicKey = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		}
	} else {
		a.Log.Warn("RADIUS key unavailable", "err", err)
	}
	if leaf, ca, err := a.radiusInstalledCert(); err == nil {
		sum := sha256.Sum256(leaf.Raw)
		rep.CertSHA256 = hex.EncodeToString(sum[:])
		na := leaf.NotAfter
		rep.CertNotAfter = &na
		if ca != nil && !bytes.Equal(ca.Raw, leaf.Raw) {
			sum := sha256.Sum256(ca.Raw)
			rep.CertCA = hex.EncodeToString(sum[:])
		}
	}
	a.radius.mu.Lock()
	defer a.radius.mu.Unlock()
	if a.radius.policy != nil {
		rep.Revision = a.radius.policy.Revision
	}
	rep.Error = a.radius.err
	rep.Events = slices.Clone(a.radius.events)
	return rep
}

// --------------------------------------------------------------- apply

// applyRADIUS configures FreeRADIUS from the console's policy, or puts
// Debian's configuration back when RADIUS is off.
func (a *Agent) applyRADIUS(ctx context.Context, p *dcproto.RADIUS, netbios string) error {
	if p == nil {
		err := a.disableRADIUS(ctx)
		a.setRADIUSError(err)
		return err
	}
	err := a.enableRADIUS(ctx, p, netbios)
	if err != nil {
		err = fmt.Errorf("RADIUS : %w", err)
	}
	a.setRADIUSError(err)
	return err
}

func (a *Agent) enableRADIUS(ctx context.Context, p *dcproto.RADIUS, netbios string) error {
	if !validNetBIOS(netbios) {
		return fmt.Errorf("nom NetBIOS non pris en charge : %q", netbios)
	}
	if !a.radiusInstalled() {
		if err := a.installFreeRADIUS(ctx); err != nil {
			return err
		}
	}
	if err := a.ensureNTLMAuth(ctx); err != nil {
		return err
	}
	host, err := a.hostname()
	if err != nil {
		return fmt.Errorf("nom d'hôte : %w", err)
	}
	cfg := radiusConfig{Policy: p, Dir: a.Paths.FreeRADIUS, Helper: a.radiusHelperPath(), Socket: a.Paths.RADIUSSocket,
		AuthPort: a.radiusPorts[0], AcctPort: a.radiusPorts[1]}
	mods, site, err := RenderRADIUS(cfg)
	if err != nil {
		return err
	}
	certFiles, err := a.radiusCertFiles(p, dcproto.RADIUSServerNames(host, p.Domain))
	if err != nil {
		return err
	}
	ch := &radiusChange{gid: freeradGID()}
	if err := a.radiusDirs(ch.gid); err != nil {
		return err
	}
	dir := a.Paths.FreeRADIUS
	files := []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{filepath.Join(dir, "libreds", "server.key"), certFiles.key, 0o640},
		{filepath.Join(dir, "libreds", "server.pem"), certFiles.cert, 0o644},
		{filepath.Join(dir, "libreds", "ca.pem"), certFiles.ca, 0o644},
		{filepath.Join(dir, "mods-available", "libreds"), []byte(mods), 0o640},
		{filepath.Join(dir, "sites-available", "libreds"), []byte(site), 0o640},
	}
	if p.ClientCA != "" {
		ca, err := parseCerts([]byte(p.ClientCA))
		if err != nil || len(ca) != 1 || !ca[0].IsCA {
			return errors.New("autorité des cartes à puce illisible")
		}
		files = append(files, struct {
			path string
			data []byte
			mode os.FileMode
		}{filepath.Join(dir, "libreds", "clients.pem"), []byte(p.ClientCA), 0o644})
	}
	for _, f := range files {
		if err := ch.write(f.path, f.data, f.mode); err != nil {
			ch.rollback()
			return err
		}
	}
	for _, l := range []struct{ link, target string }{
		{"mods-enabled/libreds", "../mods-available/libreds"},
		{"sites-enabled/libreds", "../sites-available/libreds"},
	} {
		if err := ch.link(filepath.Join(dir, l.link), l.target); err != nil {
			ch.rollback()
			return err
		}
	}
	removed := map[string]string{}
	for _, l := range defaultRADIUSLinks {
		target, err := ch.unlink(filepath.Join(dir, l))
		if err != nil {
			ch.rollback()
			return err
		}
		if target != "" {
			removed[l] = target
		}
	}
	if ch.changed {
		if out, err := a.runner.Run(ctx, nil, "freeradius", "-XC", "-d", dir); err != nil {
			ch.rollback()
			return fmt.Errorf("configuration refusée par FreeRADIUS : %s", radiusCheckError(out, err))
		}
	}
	if len(removed) > 0 {
		if a.state.RADIUSRemoved == nil {
			a.state.RADIUSRemoved = map[string]string{}
		}
		for k, v := range removed {
			a.state.RADIUSRemoved[k] = v
		}
		if err := a.saveState(); err != nil {
			return err
		}
	}
	_, running := a.runner.Run(ctx, nil, "systemctl", "is-active", "--quiet", radiusService)
	if ch.changed || running != nil {
		if err := a.restartRADIUS(ctx); err != nil {
			return err
		}
		a.Log.Info("FreeRADIUS configured", "revision", p.Revision, "clients", len(p.Clients), "rules", len(p.Rules))
	}
	return a.setRADIUSPolicy(p, netbios)
}

// restartRADIUS enables and restarts FreeRADIUS (clients and sites are
// only read at start).
func (a *Agent) restartRADIUS(ctx context.Context) error {
	if a.radiusRestart != nil {
		return a.radiusRestart(ctx)
	}
	if out, err := a.runner.Run(ctx, nil, "systemctl", "enable", radiusService); err != nil {
		return fmt.Errorf("systemctl enable %s : %s", radiusService, firstLine(out+" "+err.Error()))
	}
	if out, err := a.runner.Run(ctx, nil, "systemctl", "restart", radiusService); err != nil {
		return fmt.Errorf("FreeRADIUS ne redémarre pas : %s (journalctl -u %s)", firstLine(out+" "+err.Error()), radiusService)
	}
	return nil
}

// installFreeRADIUS installs the package, at most every radiusInstallRetry.
func (a *Agent) installFreeRADIUS(ctx context.Context) error {
	a.radius.mu.Lock()
	wait := a.radius.installTried.Add(radiusInstallRetry).Sub(a.clock())
	if wait <= 0 {
		a.radius.installTried = a.clock()
	}
	a.radius.mu.Unlock()
	if wait > 0 {
		return fmt.Errorf("FreeRADIUS n'est pas installé (nouvel essai dans %s, ou : apt install %s)", wait.Round(time.Minute), radiusService)
	}
	a.Log.Info("installing FreeRADIUS")
	out, err := a.runner.Run(ctx, []string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get", "install", "-y", "-q", radiusService)
	if err != nil || !a.radiusInstalled() {
		return fmt.Errorf("installation de FreeRADIUS impossible : %s", lastLine(out))
	}
	return nil
}

// disableRADIUS removes the companion's configuration, puts Debian's
// back and stops FreeRADIUS; nothing is done if the companion never
// configured it.
func (a *Agent) disableRADIUS(ctx context.Context) error {
	dir := a.Paths.FreeRADIUS
	site := filepath.Join(dir, "sites-available", "libreds")
	if _, err := os.Stat(site); err != nil {
		return a.setRADIUSPolicy(nil, "")
	}
	for _, l := range []string{"mods-enabled/libreds", "sites-enabled/libreds", "mods-available/libreds", "sites-available/libreds"} {
		if err := os.Remove(filepath.Join(dir, l)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("RADIUS : %w", err)
		}
	}
	for _, l := range defaultRADIUSLinks {
		target := a.state.RADIUSRemoved[l]
		if target == "" {
			target = "../" + strings.Replace(filepath.Dir(l), "-enabled", "-available", 1) + "/" + filepath.Base(l)
		}
		p := filepath.Join(dir, l)
		if _, err := os.Lstat(p); err == nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(p), target)); err != nil {
			continue
		}
		if err := os.Symlink(target, p); err != nil {
			return fmt.Errorf("RADIUS : %w", err)
		}
	}
	a.state.RADIUSRemoved = nil
	if err := a.saveState(); err != nil {
		return err
	}
	if a.radiusStop != nil {
		if err := a.radiusStop(ctx); err != nil {
			return err
		}
	} else if out, err := a.runner.Run(ctx, nil, "systemctl", "disable", "--now", radiusService); err != nil {
		return fmt.Errorf("RADIUS : arrêt de FreeRADIUS : %s", firstLine(out+" "+err.Error()))
	}
	a.Log.Info("RADIUS turned off: FreeRADIUS stopped, Debian's configuration restored")
	return a.setRADIUSPolicy(nil, "")
}

// radiusCheckError keeps the useful lines of freeradius -XC.
func radiusCheckError(out string, err error) string {
	var keep []string
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		if strings.Contains(l, "rror") || strings.Contains(l, "Failed") || strings.Contains(l, "failed") {
			keep = append(keep, l)
		}
	}
	if len(keep) == 0 {
		return lastLine(out + "\n" + err.Error())
	}
	if len(keep) > 3 {
		keep = keep[:3]
	}
	return strings.Join(keep, " ; ")
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// ensureNTLMAuth lets Samba accept MS-CHAPv2 (ntlm auth =
// mschapv2-and-ntlmv2-only), the PEAP and PAP checks of the companion.
func (a *Agent) ensureNTLMAuth(ctx context.Context) error {
	conf, err := a.readSmbGlobal()
	if err != nil {
		return err
	}
	switch strings.ToLower(conf.params["ntlmauth"]) {
	case "mschapv2-and-ntlmv2-only", "ntlmv1-permitted", "yes", "true":
		return nil
	}
	var kept []string
	section := ""
	for i, line := range conf.lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			section = strings.ToLower(strings.Trim(t, "[] "))
		}
		if k, _, ok := smbKey(t); ok && section == "global" && k == "ntlmauth" && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, ";") {
			if i < conf.global {
				conf.global--
			}
			continue
		}
		kept = append(kept, line)
	}
	conf.lines = kept
	l := &log{}
	if err := a.addSmbGlobal(l, conf, "ntlm auth = mschapv2-and-ntlmv2-only"); err != nil {
		return err
	}
	a.Log.Info("Samba accepts MS-CHAPv2 for RADIUS (ntlm auth = mschapv2-and-ntlmv2-only)", "file", a.Paths.SambaConf, "log", strings.TrimSpace(l.String()))
	if out, err := a.runner.Run(ctx, nil, "smbcontrol", "--configfile="+a.Paths.SambaConf, "all", "reload-config"); err != nil {
		return fmt.Errorf("rechargement de Samba : %s", firstLine(out+" "+err.Error()))
	}
	return nil
}

// radiusHelperPath is the companion's binary, run by FreeRADIUS.
func (a *Agent) radiusHelperPath() string {
	if a.radiusHelper != "" {
		return a.radiusHelper
	}
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "/usr/bin/libreds-dc"
}

// radiusDirs makes what FreeRADIUS reads as user freerad reachable: the
// companion runs with UMask=0077 (directories it creates are private), and
// the freerad group only exists once freeradius is installed, after the
// socket was created.
func (a *Agent) radiusDirs(gid int) error {
	certs := filepath.Join(a.Paths.FreeRADIUS, "libreds")
	sockDir := filepath.Dir(a.Paths.RADIUSSocket)
	for _, d := range []string{certs, sockDir} {
		if err := mkdirPublic(d); err != nil {
			return fmt.Errorf("RADIUS : %w", err)
		}
	}
	certsMode := os.FileMode(0o755)
	if gid >= 0 {
		certsMode = 0o750
	}
	if err := ownNoFollow(certs, certsMode, gid); err != nil {
		return fmt.Errorf("RADIUS : %w", err)
	}
	// The helper (freerad) must reach the socket.
	if err := ownNoFollow(sockDir, 0o755, -1); err != nil {
		return fmt.Errorf("RADIUS : %w", err)
	}
	if gid >= 0 {
		if err := os.Lchown(a.Paths.RADIUSSocket, 0, gid); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("RADIUS : %w", err)
		}
	}
	return nil
}

// freeradGID is the group FreeRADIUS runs as (-1: none, in tests).
func freeradGID() int {
	g, err := user.LookupGroup("freerad")
	if err != nil {
		return -1
	}
	id, err := strconv.Atoi(g.Gid)
	if err != nil {
		return -1
	}
	return id
}

// radiusChange writes files and links, remembering what was there to put
// it back if FreeRADIUS refuses the result.
type radiusChange struct {
	gid     int
	changed bool
	undo    []func()
}

func (c *radiusChange) write(path string, data []byte, mode os.FileMode) error {
	old, err := readNoFollow(path)
	if err == nil && bytes.Equal(old, data) {
		return c.own(path, mode)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("RADIUS : %w", err)
	}
	existed := err == nil
	if err := writeNoFollow(path, data, mode, c.gid); err != nil {
		return fmt.Errorf("RADIUS : %w", err)
	}
	c.changed = true
	c.undo = append(c.undo, func() {
		if existed {
			_ = writeNoFollow(path, old, mode, c.gid)
		} else {
			_ = os.Remove(path)
		}
	})
	return nil
}

// own gives path to root:freerad with mode (FreeRADIUS reads it as freerad).
func (c *radiusChange) own(path string, mode os.FileMode) error {
	if err := ownNoFollow(path, mode, c.gid); err != nil {
		return fmt.Errorf("RADIUS : %w", err)
	}
	return nil
}

func (c *radiusChange) link(path, target string) error {
	if cur, err := os.Readlink(path); err == nil && cur == target {
		return nil
	}
	_ = os.Remove(path)
	if err := os.Symlink(target, path); err != nil {
		return fmt.Errorf("RADIUS : %w", err)
	}
	c.changed = true
	c.undo = append(c.undo, func() { _ = os.Remove(path) })
	return nil
}

// unlink removes a link of Debian's configuration and returns its target.
func (c *radiusChange) unlink(path string) (string, error) {
	target, err := os.Readlink(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		// A file rather than a link: an administrator's; set aside.
		data, rerr := readNoFollow(path)
		if rerr != nil {
			return "", fmt.Errorf("RADIUS : %w", rerr)
		}
		if err := os.Rename(path, path+".libreds-orig"); err != nil {
			return "", fmt.Errorf("RADIUS : %w", err)
		}
		c.changed = true
		c.undo = append(c.undo, func() { _ = writeNoFollow(path, data, 0o640, -1) })
		return "", nil
	}
	if err := os.Remove(path); err != nil {
		return "", fmt.Errorf("RADIUS : %w", err)
	}
	c.changed = true
	c.undo = append(c.undo, func() { _ = os.Symlink(target, path) })
	return target, nil
}

func (c *radiusChange) rollback() {
	for i := len(c.undo) - 1; i >= 0; i-- {
		c.undo[i]()
	}
	c.undo = nil
}

// ------------------------------------------------------- certificate

// radiusKey returns the server's TLS key (radius.key in the state
// directory), created on first use.
func (a *Agent) radiusKey() (*ecdsa.PrivateKey, error) {
	path := filepath.Join(a.Paths.StateDir, "radius.key")
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // path from Paths.
		b, _ := pem.Decode(data)
		if b == nil {
			return nil, fmt.Errorf("%s : pas de clé PEM", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s : %w", path, err)
		}
		ek, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s : clé non ECDSA", path)
		}
		return ek, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("RADIUS : %w", err)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("RADIUS : %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, fmt.Errorf("RADIUS : %w", err)
	}
	if err := writeFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// radiusInstalledCert reads the certificate FreeRADIUS presents and the
// CA file next to it.
func (a *Agent) radiusInstalledCert() (*x509.Certificate, *x509.Certificate, error) {
	dir := filepath.Join(a.Paths.FreeRADIUS, "libreds")
	certs, err := readCerts(filepath.Join(dir, "server.pem"))
	if err != nil {
		return nil, nil, err
	}
	var ca *x509.Certificate
	if cas, err := readCerts(filepath.Join(dir, "ca.pem")); err == nil {
		ca = cas[0]
	}
	return certs[0], ca, nil
}

func readCerts(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path from Paths.
	if err != nil {
		return nil, err //nolint:wrapcheck // callers only test it.
	}
	return parseCerts(data)
}

func parseCerts(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificat : %w", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("aucun certificat PEM")
	}
	return out, nil
}

type radiusCert struct{ key, cert, ca []byte }

// radiusCertFiles returns the key, certificate and CA FreeRADIUS must
// use: the one the console signed, else the one installed while still
// good, else a new self-signed one.
func (a *Agent) radiusCertFiles(p *dcproto.RADIUS, names []string) (radiusCert, error) {
	key, err := a.radiusKey()
	if err != nil {
		return radiusCert{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return radiusCert{}, fmt.Errorf("RADIUS : %w", err)
	}
	out := radiusCert{key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}
	now := a.clock()
	if p.Certificate != "" {
		certs, err := parseCerts([]byte(p.Certificate))
		if err != nil {
			return radiusCert{}, err
		}
		if err := checkRADIUSCert(certs, key, names[0], p.CA, now); err != nil {
			return radiusCert{}, fmt.Errorf("certificat reçu de la console : %w", err)
		}
		out.cert, out.ca = []byte(p.Certificate), []byte(p.CA)
		return out, nil
	}
	dir := filepath.Join(a.Paths.FreeRADIUS, "libreds")
	cur, cerr := os.ReadFile(filepath.Join(dir, "server.pem")) //nolint:gosec // path from Paths.
	ca, _ := os.ReadFile(filepath.Join(dir, "ca.pem"))         //nolint:gosec // idem.
	if cerr == nil {
		if certs, err := parseCerts(cur); err == nil {
			trust := p.CA
			selfSigned := len(certs) == 1 && bytes.Equal(certs[0].RawIssuer, certs[0].RawSubject)
			if selfSigned {
				trust = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[0].Raw}))
			}
			if trust != "" && checkRADIUSCert(certs, key, names[0], trust, now) == nil && certs[0].NotAfter.Sub(now) > radiusRenew &&
				slices.Equal(certs[0].DNSNames, names) {
				out.cert, out.ca = cur, ca
				if !selfSigned && p.CA != "" {
					out.ca = []byte(p.CA)
				}
				return out, nil
			}
		}
	}
	cert, err := selfSignedRADIUS(key, names, now)
	if err != nil {
		return radiusCert{}, err
	}
	out.cert, out.ca = cert, cert
	a.Log.Info("RADIUS: self-signed server certificate", "names", names)
	return out, nil
}

// checkRADIUSCert checks a certificate chain is for key, valid now for
// name and issued by caPEM.
func checkRADIUSCert(certs []*x509.Certificate, key *ecdsa.PrivateKey, name, caPEM string, now time.Time) error {
	leaf := certs[0]
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return errors.New("ne correspond pas à la clé du serveur")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(caPEM)) {
		return errors.New("autorité absente")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return fmt.Errorf("non valide : %w", err)
	}
	return nil
}

func selfSignedRADIUS(key *ecdsa.PrivateKey, names []string, now time.Time) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("RADIUS : %w", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0], Organization: []string{"LibreDS"}},
		DNSNames:     names,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(radiusSelfSigned),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("RADIUS : %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// --------------------------------------------------------- rendering

// radiusConfig is what RenderRADIUS needs.
type radiusConfig struct {
	Policy             *dcproto.RADIUS
	Dir                string // FreeRADIUS' configuration directory
	Helper             string // libreds-dc
	Socket             string
	AuthPort, AcctPort int
}

// validRADIUSID accepts the client IDs (UUIDs) the console sends, used
// as client names and shortnames.
func validRADIUSID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if r != '-' {
				return false
			}
		} else if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}

// validRADIUSSecret: printable ASCII but the quote and the backslash
// (as the console checks), and no FreeRADIUS expansion.
func validRADIUSSecret(s string) bool {
	if len(s) < 8 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e || r == '"' || r == '\\' {
			return false
		}
	}
	// FreeRADIUS expands ${...} and $ENV{...} in its configuration: such a
	// secret would be replaced by another value (the console refuses $ in
	// new secrets).
	return !strings.Contains(s, "${") && !strings.Contains(s, "$ENV{")
}

// radiusAddress returns a client's IPv4 address or network.
func radiusAddress(s string) (string, bool) {
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return a.String(), true
	}
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() && p.Bits() > 0 {
		return p.Masked().String(), true
	}
	return "", false
}

// safePath accepts the paths written unquoted in FreeRADIUS' files.
func safePath(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("/._-+", r)
	})
}

// RenderRADIUS returns mods-available/libreds and sites-available/libreds.
func RenderRADIUS(c radiusConfig) (string, string, error) {
	for _, p := range []string{c.Dir, c.Helper, c.Socket} {
		if !safePath(p) {
			return "", "", fmt.Errorf("chemin non pris en charge : %q", p)
		}
	}
	helper := func(args string) string { return c.Helper + " radius-helper " + c.Socket + " " + args }
	var m strings.Builder
	m.WriteString(radiusHeader)
	m.WriteString("# Modules of the LibreDS virtual servers (sites-available/libreds).\n")
	// EAP-TLS: the certificates of the smart card authority (cards,
	// tokens); the companion then checks the card is active (authz tls).
	eapTLS := ""
	if c.Policy.ClientCA != "" {
		eapTLS = fmt.Sprintf(`	tls-config libreds_tls_client {
		private_key_file = %[1]s/libreds/server.key
		certificate_file = %[1]s/libreds/server.pem
		ca_file = %[1]s/libreds/clients.pem
		cipher_list = "DEFAULT"
		cipher_server_preference = yes
		ecdh_curve = ""
		tls_min_version = "1.2"
		tls_max_version = "1.2"
		cache {
			enable = no
		}
	}
	tls {
		tls = libreds_tls_client
	}
`, c.Dir)
	}
	fmt.Fprintf(&m, `eap {
	default_eap_type = peap
	timer_expire = 60
	ignore_unknown_eap_types = no
	max_sessions = ${max_requests}
	tls-config libreds_tls {
		private_key_file = %[1]s/libreds/server.key
		certificate_file = %[1]s/libreds/server.pem
		ca_file = %[1]s/libreds/ca.pem
		cipher_list = "DEFAULT"
		cipher_server_preference = yes
		ecdh_curve = ""
		tls_min_version = "1.2"
		tls_max_version = "1.2"
		cache {
			enable = no
		}
	}
%[2]s	peap {
		tls = libreds_tls
		default_eap_type = mschapv2
		copy_request_to_tunnel = yes
		use_tunneled_reply = no
		virtual_server = "libreds-inner"
		require_client_cert = no
	}
}
# Inside the PEAP tunnel only: MSCHAPv2 offered outside a tunnel would skip
# the policies (post-auth of libreds-inner) and expose the exchange.
eap libreds_inner_eap {
	default_eap_type = mschapv2
	timer_expire = 60
	ignore_unknown_eap_types = no
	max_sessions = ${max_requests}
	mschapv2 {
	}
}
`, c.Dir, eapTLS)
	for _, x := range []struct{ name, method string }{{"libreds_mschap", "peap"}, {"libreds_mschap_outer", "mschap"}} {
		fmt.Fprintf(&m, `mschap %s {
	use_mppe = yes
	require_encryption = yes
	require_strong = yes
	with_ntdomain_hack = yes
	ntlm_auth = "%s"
	ntlm_auth_timeout = 10
	passchange {
	}
	allow_retry = yes
}
`, x.name, helper("mschap "+x.method+" %{client:shortname} %{%{mschap:User-Name}:-None} %{%{mschap:Challenge}:-00} %{%{mschap:NT-Response}:-00}"))
	}
	fmt.Fprintf(&m, `exec libreds_pap {
	wait = yes
	program = "%s"
	input_pairs = request
	shell_escape = yes
	timeout = 10
}
`, helper("pap pap %{client:shortname}"))
	for _, method := range []string{"pap", "mschap", "peap", "tls"} {
		fmt.Fprintf(&m, `exec libreds_authz_%s {
	wait = yes
	program = "%s"
	input_pairs = request
	output_pairs = reply
	shell_escape = yes
	timeout = 10
}
`, method, helper("authz "+method+" %{client:shortname}"))
	}

	var s strings.Builder
	s.WriteString(radiusHeader)
	s.WriteString("# RADIUS server of the LibreDS console: PEAP-MSCHAPv2, MS-CHAP and PAP against the domain.\n")
	// No split_username_nai: it turns the backslash of DOMAIN\user into
	// an escape; the companion strips domains and realms itself.
	fmt.Fprintf(&s, `server libreds {
	listen {
		type = auth
		ipaddr = *
		port = %d
	}
	listen {
		type = acct
		ipaddr = *
		port = %d
	}
`, c.AuthPort, c.AcctPort)
	for _, cl := range c.Policy.Clients {
		addr, ok := radiusAddress(cl.Address)
		if !validRADIUSID(cl.ID) || !ok || !validRADIUSSecret(cl.Secret) {
			return "", "", fmt.Errorf("client RADIUS non pris en charge : %q", cl.Name)
		}
		// BlastRADIUS: equipment never sends Proxy-State on its own, and
		// "auto" requires Message-Authenticator once a client has sent it.
		requireMA := "auto"
		if cl.RequireMessageAuthenticator {
			requireMA = "yes"
		}
		fmt.Fprintf(&s, `	client %[1]s {
		ipaddr = %[2]s
		secret = "%[3]s"
		shortname = %[1]s
		require_message_authenticator = %[4]s
		limit_proxy_state = yes
	}
`, cl.ID, addr, cl.Secret, requireMA)
	}
	s.WriteString(`	authorize {
		filter_username
		libreds_mschap_outer
		eap {
			ok = return
		}
		if (&User-Password) {
			update control {
				&Auth-Type := libreds_pap
			}
		}
	}
	authenticate {
		eap
		Auth-Type MS-CHAP {
			libreds_mschap_outer
		}
		Auth-Type libreds_pap {
			libreds_pap
		}
	}
	preacct {
		acct_unique
	}
	accounting {
		ok
	}
	post-auth {
		# EAP-TLS: the certificate FreeRADIUS checked against the smart card
		# authority (an internal attribute: no packet can carry it) must be
		# the current one of an active card.
		if (&TLS-Client-Cert-Serial) {
			libreds_authz_tls
		}
		elsif (!&EAP-Message) {
			if (&User-Password) {
				libreds_authz_pap
			}
			else {
				libreds_authz_mschap
			}
		}
		update {
			&reply: += &session-state:
		}
		Post-Auth-Type REJECT {
			attr_filter.access_reject
			eap
			remove_reply_message_if_eap
		}
	}
}

server libreds-inner {
	authorize {
		filter_username
		libreds_mschap
		libreds_inner_eap {
			ok = return
		}
	}
	authenticate {
		Auth-Type MS-CHAP {
			libreds_mschap
		}
		libreds_inner_eap
	}
	post-auth {
		libreds_authz_peap
		update outer.session-state {
			User-Name := &User-Name
		}
		update {
			&outer.session-state: += &reply:
		}
		Post-Auth-Type REJECT {
			attr_filter.access_reject
			update outer.session-state {
				&Module-Failure-Message := &request:Module-Failure-Message
			}
		}
	}
}
`)
	return m.String(), s.String(), nil
}
