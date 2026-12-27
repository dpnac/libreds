package api

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/dpnac/libreds/internal/sso"
)

// ssoHostTTL is how long the list of names restricted to the single
// sign-on is kept before it is loaded again.
const ssoHostTTL = 15 * time.Second

// ssoHostCache holds the names whose endpoint service is "sso".
type ssoHostCache struct {
	load func(context.Context) (map[string]bool, error)

	mu    sync.Mutex
	hosts map[string]bool
	until time.Time
}

// has tells whether host is restricted to the single sign-on. A load
// failure keeps the names already known.
func (c *ssoHostCache) has(ctx context.Context, s *Server, host string) bool {
	if c == nil || c.load == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Now().After(c.until) {
		hosts, err := c.load(ctx)
		if err != nil {
			// Keep the names known so far, with those that did load.
			s.log.Warn("load sso endpoints", "err", err)
			for h := range c.hosts {
				if hosts == nil {
					hosts = map[string]bool{}
				}
				hosts[h] = true
			}
		}
		c.hosts = hosts
		c.until = time.Now().Add(ssoHostTTL)
	}
	return c.hosts[host]
}

// reset makes the next request load the names again.
func (c *ssoHostCache) reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.until = time.Time{}
	c.mu.Unlock()
}

// requestHost is the request's host name: lowercase, without port or
// trailing dot.
func requestHost(r *http.Request) string {
	h := r.Host
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// ssoRoutes matches the admin API routes a service account may call on a
// name restricted to the single sign-on (access full, bearer token).
func (s *Server) ssoRoutes() *http.ServeMux {
	m := http.NewServeMux()
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for _, rt := range s.routes() {
		if rt.access == full {
			m.Handle(rt.method+" "+apiPrefix+rt.path, ok)
		}
	}
	return m
}

// ssoAllowed tells whether a request may be served on a name restricted
// to the single sign-on: the OpenID Connect and SAML endpoints, the sign-in pages
// and Mon espace with their API, and the API for service accounts. The
// administration console and its API answer 404 there.
func ssoAllowed(r *http.Request, admin *http.ServeMux) bool {
	p := r.URL.Path
	switch {
	case sso.PublicPath(p):
		return true
	case p == apiPrefix+"/health":
		return true
	case underPath(p, apiPrefix+"/sign-in"), underPath(p, apiPrefix+"/account"):
		return true
	case underPath(p, apiPrefix+"/branding") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		return true
	case p == apiPrefix+"/ssh/ca", underPath(p, apiPrefix+"/ssh/device"):
		return true
	case strings.HasPrefix(p, "/api/"):
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			return false
		}
		_, pattern := admin.Handler(r)
		return pattern != ""
	case underPath(p, "/saml"):
		return true
	case underPath(p, "/connexion"), underPath(p, "/compte"),
		strings.HasPrefix(p, "/_app/"), p == "/favicon.svg":
		return true
	}
	return false
}

// underPath tells whether p is base or below it.
func underPath(p, base string) bool {
	return p == base || strings.HasPrefix(p, base+"/")
}
