// Package pubcert stores the public endpoints' certificates where the
// console loads them: one <hostname>.crt (chain) and <hostname>.key per
// name, plus <hostname>.sso for a name restricted to the single sign-on,
// in a directory owned by the console's user. The primary writes
// them itself; the companions write them on the other hosts.
package pubcert

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dpnac/libreds/internal/dcproto"
)

var hostRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// A marker file <hostname>.sso restricts the name to the single sign-on.
const (
	ssoService = "sso"
	ssoSuffix  = ".sso"
)

// SSOHosts returns the names of dir restricted to the single sign-on.
func SSOHosts(dir string) map[string]bool {
	out := map[string]bool{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if h, ok := strings.CutSuffix(e.Name(), ssoSuffix); ok && !e.IsDir() && ValidHostname(h) {
			out[h] = true
		}
	}
	return out
}

// ValidHostname reports whether h is a lowercase DNS name usable as a file
// name here.
func ValidHostname(h string) bool { return len(h) <= 253 && hostRE.MatchString(h) }

// Write makes dir hold exactly certs. Files are written only when their
// content changes. uid/gid, when >= 0, own the directory and the files.
// It reports whether anything changed.
func Write(dir string, certs []dcproto.ConsoleCert, uid, gid int) (bool, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return false, fmt.Errorf("create %s: %w", dir, err)
	}
	if uid >= 0 {
		if err := os.Chown(dir, uid, gid); err != nil {
			return false, fmt.Errorf("chown %s: %w", dir, err)
		}
	}
	keep := map[string]bool{}
	changed := false
	for _, c := range certs {
		if !ValidHostname(c.Hostname) {
			return changed, fmt.Errorf("invalid host name %q", c.Hostname)
		}
		if _, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM)); err != nil {
			return changed, fmt.Errorf("%s: invalid certificate or key: %w", c.Hostname, err)
		}
		for _, f := range []struct {
			name string
			data string
			mode os.FileMode
		}{{c.Hostname + ".crt", c.CertPEM, 0o644}, {c.Hostname + ".key", c.KeyPEM, 0o600}} {
			keep[f.name] = true
			ch, err := writeFile(filepath.Join(dir, f.name), []byte(f.data), f.mode, uid, gid)
			if err != nil {
				return changed, err
			}
			changed = changed || ch
		}
		if c.Service == ssoService {
			keep[c.Hostname+ssoSuffix] = true
			ch, err := writeFile(filepath.Join(dir, c.Hostname+ssoSuffix), []byte(ssoService+"\n"), 0o644, uid, gid)
			if err != nil {
				return changed, err
			}
			changed = changed || ch
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return changed, fmt.Errorf("read %s: %w", dir, err)
	}
	for _, e := range entries {
		n := e.Name()
		if keep[n] || e.IsDir() || (!strings.HasSuffix(n, ".crt") && !strings.HasSuffix(n, ".key") && !strings.HasSuffix(n, ssoSuffix)) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			return changed, fmt.Errorf("remove %s: %w", n, err)
		}
		changed = true
	}
	return changed, nil
}

func writeFile(path string, data []byte, mode os.FileMode, uid, gid int) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return false, fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return false, fmt.Errorf("chmod %s: %w", tmp, err)
	}
	if uid >= 0 {
		if err := os.Chown(tmp, uid, gid); err != nil {
			return false, fmt.Errorf("chown %s: %w", tmp, err)
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return false, fmt.Errorf("install %s: %w", path, err)
	}
	return true, nil
}

// Signature summarizes the directory's files (names, sizes, times): it
// changes when Load would return something else.
func Signature(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var b strings.Builder
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || e.IsDir() {
			continue
		}
		fmt.Fprintf(&b, "%s:%d:%d;", e.Name(), info.Size(), info.ModTime().UnixNano())
	}
	return b.String()
}

// Load reads the certificates of dir, keyed by host name. A missing
// directory is empty; unreadable pairs are reported but do not stop the
// others from loading.
func Load(dir string) (map[string]*tls.Certificate, error) {
	out := map[string]*tls.Certificate{}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, fmt.Errorf("read %s: %w", dir, err)
	}
	var errs []error
	for _, e := range entries {
		host, ok := strings.CutSuffix(e.Name(), ".crt")
		if !ok || e.IsDir() || !ValidHostname(host) {
			continue
		}
		pair, err := tls.LoadX509KeyPair(filepath.Join(dir, e.Name()), filepath.Join(dir, host+".key"))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", host, err))
			continue
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", host, err))
			continue
		}
		pair.Leaf = leaf
		out[host] = &pair
	}
	return out, errors.Join(errs...)
}

// Names returns the sorted keys of m.
func Names(m map[string]*tls.Certificate) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Selector serves the certificates of a directory by SNI.
type Selector struct {
	dir   string
	mu    sync.Mutex
	sig   string
	certs atomic.Pointer[map[string]*tls.Certificate]
}

// NewSelector returns a Selector over dir; call Reload to load it.
func NewSelector(dir string) *Selector { return &Selector{dir: dir} }

// Reload reloads the directory if its files changed. It returns the host
// names now served when they changed, nil otherwise.
func (s *Selector) Reload() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sig := Signature(s.dir)
	if sig == s.sig && s.certs.Load() != nil {
		return nil, nil
	}
	m, err := Load(s.dir)
	s.sig = sig
	s.certs.Store(&m)
	return Names(m), err
}

// Pick returns the public certificate for the client hello, or nil when
// the console's own certificate must be used: no SNI or another name, an
// expired certificate, or a client pinning the internal CA.
func (s *Selector) Pick(hello *tls.ClientHelloInfo) *tls.Certificate {
	if slices.Contains(hello.SupportedProtos, dcproto.PinnedALPN) {
		return nil
	}
	m := s.certs.Load()
	if m == nil {
		return nil
	}
	c := (*m)[strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")]
	if c == nil || time.Now().After(c.Leaf.NotAfter) {
		return nil
	}
	return c
}
