package dcagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
)

// SYSVOL through TLS (audit item 11). rsync's daemon protocol is clear
// text: someone on the path could change the GPO scripts a replica copies,
// then run on every computer as SYSTEM. The primary's companion serves the
// rsync module (on the loopback) through TLS; both ends prove they know
// the SYSVOL secret with an HMAC of the TLS session's exported keying
// material (RFC 5705), so that no one in the middle can relay the session.
// The server certificate is throwaway: the proof is what authenticates.

const (
	sysvolLabel       = "libreds-sysvol"
	sysvolProofLen    = sha256.Size
	sysvolMaxConns    = 4
	sysvolHandshakeTO = 30 * time.Second
)

// sysvolProof is what one side (client or server) sends.
func sysvolProof(secret string, ekm []byte, side string) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(sysvolLabel + " " + side + "\x00"))
	m.Write(ekm)
	return m.Sum(nil)
}

func exported(c *tls.Conn) ([]byte, error) {
	st := c.ConnectionState()
	ekm, err := st.ExportKeyingMaterial(sysvolLabel, nil, 32)
	if err != nil {
		return nil, fmt.Errorf("TLS keying material: %w", err)
	}
	return ekm, nil
}

// throwawayCert is the server's certificate for one run of the companion.
func throwawayCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: sysvolLabel},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// sysvolProxy serves the rsync module through TLS on the primary.
type sysvolProxy struct {
	mu       sync.Mutex
	ln       net.Listener
	cert     *tls.Certificate
	replicas []netip.Addr
	secret   string
	// listen and upstream: SysvolPort on every address, the rsync module
	// on the loopback (tests change them).
	listen   string
	upstream string
	sem      chan struct{}
}

func newSysvolProxy(listen, upstream string) *sysvolProxy {
	return &sysvolProxy{listen: listen, upstream: upstream, sem: make(chan struct{}, sysvolMaxConns)}
}

// configure sets who may connect and the secret, and opens or closes the
// listener; enabled false (no TLS) closes it.
func (p *sysvolProxy) configure(ctx context.Context, log func(string, ...any), enabled bool, replicas []string, secret string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.replicas = p.replicas[:0]
	for _, r := range replicas {
		if a, err := netip.ParseAddr(r); err == nil {
			p.replicas = append(p.replicas, a.Unmap())
		}
	}
	p.secret = secret
	if !enabled {
		if p.ln != nil {
			_ = p.ln.Close()
			p.ln = nil
		}
		return nil
	}
	if p.ln != nil {
		return nil
	}
	if p.cert == nil {
		c, err := throwawayCert()
		if err != nil {
			return err
		}
		p.cert = &c
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", p.listen)
	if err != nil {
		return fmt.Errorf("SYSVOL TLS on %s: %w", p.listen, err)
	}
	p.ln = ln
	go p.serve(ctx, ln, log)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	return nil
}

func (p *sysvolProxy) addr() net.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ln == nil {
		return nil
	}
	return p.ln.Addr()
}

func (p *sysvolProxy) allowed(remote net.Addr) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ap, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return "", false
	}
	for _, r := range p.replicas {
		if r == ap.Addr().Unmap() {
			return p.secret, p.secret != ""
		}
	}
	return "", false
}

func (p *sysvolProxy) serve(ctx context.Context, ln net.Listener, log func(string, ...any)) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*p.cert}}
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log("SYSVOL TLS: accept", "err", err)
			time.Sleep(time.Second)
			continue
		}
		secret, ok := p.allowed(c.RemoteAddr())
		if !ok {
			log("SYSVOL TLS: connection refused (not a replica)", "from", c.RemoteAddr().String())
			_ = c.Close()
			continue
		}
		select {
		case p.sem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		go func() {
			defer func() { <-p.sem }()
			if err := p.relay(ctx, tls.Server(c, cfg), secret); err != nil {
				log("SYSVOL TLS: session refused", "from", c.RemoteAddr().String(), "err", err)
			}
		}()
	}
}

func (p *sysvolProxy) relay(ctx context.Context, c *tls.Conn, secret string) error {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(sysvolHandshakeTO))
	hctx, cancel := context.WithTimeout(ctx, sysvolHandshakeTO)
	defer cancel()
	if err := c.HandshakeContext(hctx); err != nil {
		return fmt.Errorf("TLS: %w", err)
	}
	ekm, err := exported(c)
	if err != nil {
		return err
	}
	got := make([]byte, sysvolProofLen)
	if _, err := io.ReadFull(c, got); err != nil {
		return fmt.Errorf("read proof: %w", err)
	}
	if !hmac.Equal(got, sysvolProof(secret, ekm, "client")) {
		return errors.New("wrong SYSVOL secret")
	}
	if _, err := c.Write(sysvolProof(secret, ekm, "server")); err != nil {
		return fmt.Errorf("send proof: %w", err)
	}
	_ = c.SetDeadline(time.Time{})
	var d net.Dialer
	up, err := d.DialContext(ctx, "tcp", p.upstream)
	if err != nil {
		return fmt.Errorf("rsync module: %w", err)
	}
	defer up.Close()
	pipe(c, up)
	return nil
}

// pipe copies both ways until both directions end.
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
}

// SysvolConnect is rsync's connection program on a replica
// (RSYNC_CONNECT_PROG, "libreds-dc sysvol-connect %H"): it opens the TLS
// session to host, proves the secret of passwordFile, checks the
// primary's proof, then relays rsync's standard input and output.
func SysvolConnect(ctx context.Context, host, port, passwordFile string, in io.Reader, out io.Writer) error {
	data, err := os.ReadFile(passwordFile) //nolint:gosec // fixed path under the companion's state directory.
	if err != nil {
		return fmt.Errorf("SYSVOL secret: %w", err)
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return errors.New("SYSVOL secret empty")
	}
	d := net.Dialer{Timeout: sysvolHandshakeTO}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return fmt.Errorf("SYSVOL: %w", err)
	}
	// The certificate is not checked: the proofs below authenticate both
	// ends and bind them to this TLS session.
	c := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}) //nolint:gosec // G402: see above.
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(sysvolHandshakeTO))
	if err := c.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("SYSVOL TLS: %w", err)
	}
	ekm, err := exported(c)
	if err != nil {
		return err
	}
	if _, err := c.Write(sysvolProof(secret, ekm, "client")); err != nil {
		return fmt.Errorf("SYSVOL: send proof: %w", err)
	}
	got := make([]byte, sysvolProofLen)
	if _, err := io.ReadFull(c, got); err != nil {
		return fmt.Errorf("SYSVOL: the primary refused the secret or is not LibreDS: %w", err)
	}
	if !hmac.Equal(got, sysvolProof(secret, ekm, "server")) {
		return errors.New("SYSVOL: the primary did not prove the secret")
	}
	_ = c.SetDeadline(time.Time{})
	go func() {
		_, _ = io.Copy(c, in)
		_ = c.CloseWrite()
	}()
	// The session ends when the primary closes it (rsync is done).
	if _, err := io.Copy(out, c); err != nil {
		return fmt.Errorf("SYSVOL: %w", err)
	}
	return nil
}

// SysvolConnectMain runs "libreds-dc sysvol-connect HOST" for rsync: its
// standard input and output are rsync's connection, errors go to stderr.
func SysvolConnectMain(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) != 1 || args[0] == "" {
		fmt.Fprintln(errOut, "usage: libreds-dc sysvol-connect HOST")
		return 2
	}
	pw := filepath.Join(DefaultPaths().StateDir, "rsync.password")
	if err := SysvolConnect(ctx, args[0], strconv.Itoa(dcproto.SysvolPort), pw, in, out); err != nil {
		fmt.Fprintln(errOut, "libreds-dc:", err)
		return 1
	}
	return 0
}
