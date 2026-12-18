package api

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/dpnac/libreds/internal/replica"
	"github.com/dpnac/libreds/internal/sso"
)

// The smart card sign-in is a navigation to the certificate listener
// (another port of the same name, which asks the browser for a client
// certificate): GET /sign-in/certificate?origin=<console>&next=<page>.
// The session cookie is host-only, so the console's own port sees it;
// the answer goes back to the page, with cert_error=<code> on a refusal.

// CertificateHandler is the handler of the certificate listener: the
// smart card sign-in only.
func (s *Server) CertificateHandler() http.Handler {
	h := s.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != apiPrefix+"/sign-in/certificate" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) userSignInCertificate(w http.ResponseWriter, r *http.Request) error {
	back, err := certificateReturn(r)
	if err != nil {
		return err
	}
	ip := clientIP(r.Context())
	fail := func(code string) error {
		q := back.Query()
		q.Set("cert_error", code)
		back.RawQuery = q.Encode()
		http.Redirect(w, r, back.String(), http.StatusSeeOther) //nolint:gosec // same host name, checked by certificateReturn.
		return nil
	}
	addrKey := "sso-cert:" + rateKey(ip)
	if !s.authRate.allow(rateKey(ip)) || s.checkAddrFail.blocked(addrKey) {
		return fail("rate_limited")
	}
	if s.sso == nil {
		return fail("sso_disabled")
	}
	cert, err := s.clientCertificate(r)
	if err != nil {
		return fail("certificate_missing")
	}
	token, _, err := s.sso.SignInCertificate(r.Context(), cert, ip, r.UserAgent())
	if err != nil {
		var apiErr *Error
		switch {
		case errors.Is(err, sso.ErrCertificateFailed):
			s.checkAddrFail.allow(addrKey)
			return fail("certificate_failed")
		case errors.Is(err, sso.ErrCertificateDisabled):
			return fail("certificate_disabled")
		case errors.Is(err, sso.ErrCertificatePassword):
			return fail("certificate_password")
		case errors.As(ssoError(err), &apiErr):
			return fail(apiErr.Code)
		}
		s.log.Error("certificate sign-in", "request_id", requestID(r.Context()), "err", err)
		return fail("internal")
	}
	s.replaceUserSession(r)
	s.setUserCookie(w, token)
	http.Redirect(w, r, back.String(), http.StatusSeeOther) //nolint:gosec // same host name, checked by certificateReturn.
	return nil
}

// clientCertificate is the certificate the browser presented: to this
// console (TLS handshake), or to a replica's, which relays it.
func (s *Server) clientCertificate(r *http.Request) (*x509.Certificate, error) {
	if v := r.Header.Get(replica.ClientCertificateHeader); v != "" {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			return nil, errors.New("no remote address")
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !s.isRelay(r.Context(), addr) {
			return nil, errors.New("client certificate header from a non-replica")
		}
		der, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, errors.New("client certificate header: bad encoding")
		}
		return x509.ParseCertificate(der) //nolint:wrapcheck // turned into a code.
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, errors.New("no client certificate")
	}
	return r.TLS.PeerCertificates[0], nil
}

// certificateReturn is the page the sign-in goes back to: a page of the
// sign-in or of Mon espace, on the console of the same name.
func certificateReturn(r *http.Request) (*url.URL, error) {
	bad := errorf(http.StatusBadRequest, "invalid_return", "origin and next must name a sign-in page of this console")
	q := r.URL.Query()
	o, err := url.Parse(q.Get("origin"))
	if err != nil || o.Scheme != "https" || o.Host == "" || o.User != nil ||
		(o.Path != "" && o.Path != "/") || o.RawQuery != "" || o.Fragment != "" {
		return nil, bad
	}
	if strings.TrimSuffix(strings.ToLower(o.Hostname()), ".") != requestHost(r) {
		return nil, bad
	}
	next := q.Get("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n\t") {
		return nil, bad
	}
	n, err := url.Parse(next)
	if err != nil || n.Scheme != "" || n.Host != "" || n.Fragment != "" ||
		(!underPath(n.Path, "/connexion") && !underPath(n.Path, "/compte")) || strings.Contains(n.Path, "..") {
		return nil, bad
	}
	return &url.URL{Scheme: "https", Host: o.Host, Path: n.Path, RawQuery: n.RawQuery}, nil
}
