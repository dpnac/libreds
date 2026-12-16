package sso

import (
	"context"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

// PublicPath reports whether the console forwards this path to Hydra's
// public API (authorization, token, keys, user info, logout, discovery).
func PublicPath(p string) bool {
	switch p {
	case "/.well-known/openid-configuration", "/.well-known/jwks.json", "/userinfo":
		return true
	}
	return strings.HasPrefix(p, "/oauth2/")
}

// Proxy forwards the public OpenID Connect endpoints to Hydra, which is
// thus served by the console itself: one address and one certificate.
func (r *Runner) Proxy() http.Handler {
	target := &url.URL{Scheme: "http", Host: "hydra"}
	sock := r.PublicSocket()
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
			// The console terminates TLS.
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
			MaxIdleConns: 32,
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			unavailable(w)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !r.Ready() {
			unavailable(w)
			return
		}
		rp.ServeHTTP(w, req)
	})
}

func unavailable(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", "10")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte(`{"error":"temporarily_unavailable","error_description":"single sign-on is not available"}` + "\n"))
}
