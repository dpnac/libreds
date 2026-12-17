package api

import (
	"net/http"
	"slices"
	"strings"

	"github.com/dpnac/libreds/internal/sso"
)

// hydraSessionCookie is the prefix of the cookie of Hydra's login session.
const hydraSessionCookie = "ory_hydra_session"

// silentAuth lets a silent sign-in (prompt=none) succeed for a user who
// is signed in to LibreDS (Mon espace, Kerberos…) but has no login
// session in Hydra yet: Hydra would answer login_required without asking
// LibreDS. The "none" prompt is dropped and the request marked
// (sso.SilentParam), so that Hydra sends it to the sign-in page, which
// accepts it at once; a refusal goes back to the application as an error,
// never as a page.
func (s *Server) silentAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/oauth2/auth" && s.sso != nil {
			q := r.URL.Query()
			prompts := strings.Fields(q.Get("prompt"))
			if slices.Contains(prompts, "none") && !hasHydraSession(r) {
				if sess, err := s.authenticateUser(r); err == nil && sess.Stage == sso.StageFull {
					prompts = slices.DeleteFunc(prompts, func(p string) bool { return p == "none" })
					if len(prompts) == 0 {
						q.Del("prompt")
					} else {
						q.Set("prompt", strings.Join(prompts, " "))
					}
					q.Set(sso.SilentParam, "1")
					r2 := r.Clone(r.Context())
					r2.URL.RawQuery = q.Encode()
					r2.RequestURI = r2.URL.RequestURI()
					r = r2
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func hasHydraSession(r *http.Request) bool {
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, hydraSessionCookie) && c.Value != "" {
			return true
		}
	}
	return false
}
