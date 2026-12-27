package api

import (
	"errors"
	"html/template"
	"net/http"

	"github.com/dpnac/libreds/internal/sso"
)

// SAML identity provider: the pages the applications send the browser
// to (outside the API: SAML messages are HTML forms and redirects), and
// the API the sign-in page calls.

// samlPages registers the SAML pages on mux.
func (s *Server) samlPages(mux *http.ServeMux) {
	page := func(limited bool, h http.HandlerFunc) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Security-Policy", sso.SAMLPageCSP)
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Referrer-Policy", "no-referrer")
			if s.relay.Load() != nil {
				// A replica: the single sign-on is the primary's.
				http.NotFound(w, r)
				return
			}
			if limited && !s.authRate.allow(rateKey(clientIP(r.Context()))) {
				w.Header().Set("Retry-After", "60")
				samlErrorPage(w, http.StatusTooManyRequests, "Trop de tentatives : réessayez dans une minute.")
				return
			}
			h(w, r)
		})
	}
	mux.Handle("GET "+sso.SAMLMetadataPath, page(false, s.sso.ServeSAMLMetadata))
	mux.Handle("GET "+sso.SAMLSSOPath, page(true, s.samlSSO))
	mux.Handle("POST "+sso.SAMLSSOPath, page(true, s.samlSSO))
	mux.Handle("GET "+sso.SAMLLaunchPath+"{id}", page(true, s.samlLaunch))
	mux.Handle("GET "+sso.SAMLContinuePath+"{id}", page(false, s.samlContinue))
	mux.Handle("GET "+sso.SAMLSLOPath, page(true, s.sso.ServeSAMLSLO))
	mux.Handle("POST "+sso.SAMLSLOPath, page(true, s.sso.ServeSAMLSLO))
	mux.Handle("GET "+sso.SAMLLogoutPath, page(false, func(w http.ResponseWriter, r *http.Request) {
		s.sso.StartSAMLLogout(w, r, r.URL.Query().Get("t"))
	}))
}

// samlSSO receives an authentication request of an application.
func (s *Server) samlSSO(w http.ResponseWriter, r *http.Request) {
	id, err := s.sso.SAMLArrive(r)
	if err != nil {
		s.samlFailure(w, r, err)
		return
	}
	http.Redirect(w, r, sso.SAMLContinuePath+id, http.StatusSeeOther)
}

// samlLaunch starts a sign-in to an application from Mon espace.
func (s *Server) samlLaunch(w http.ResponseWriter, r *http.Request) {
	id, err := s.sso.SAMLLaunch(r.Context(), r.PathValue("id"))
	if err != nil {
		s.samlFailure(w, r, err)
		return
	}
	http.Redirect(w, r, sso.SAMLContinuePath+id, http.StatusSeeOther)
}

// samlContinue posts the response to the application, or sends the
// browser to the sign-in page.
func (s *Server) samlContinue(w http.ResponseWriter, r *http.Request) {
	sess, err := s.authenticateUser(r)
	if err != nil {
		sess = nil
	}
	form, to, err := s.sso.SAMLContinue(r.Context(), r, r.PathValue("id"), sess)
	if err != nil {
		s.samlFailure(w, r, err)
		return
	}
	if form == nil {
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	if err := sso.WriteSAMLForm(w, form); err != nil {
		s.log.Warn("saml: write response page", "err", err)
	}
}

func (s *Server) samlFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, sso.ErrSAMLRequest):
		s.log.Info("saml: request refused", "err", err, "ip", clientIP(r.Context()))
		samlErrorPage(w, http.StatusBadRequest, "La demande de connexion de l’application n’est pas valide. Vérifiez sa configuration SAML.")
	case errors.Is(err, sso.ErrNotFound):
		samlErrorPage(w, http.StatusNotFound, "Cette application n’est pas déclarée ou est désactivée.")
	case errors.Is(err, sso.ErrChallenge):
		samlErrorPage(w, http.StatusGone, "La demande de connexion a expiré : recommencez depuis l’application.")
	case errors.Is(err, sso.ErrNotEnabled):
		samlErrorPage(w, http.StatusNotFound, "L’authentification unique n’est pas activée.")
	default:
		s.log.Error("saml", "err", err)
		samlErrorPage(w, http.StatusInternalServerError, "Une erreur est survenue. Réessayez dans un instant.")
	}
}

var samlErrorTemplate = template.Must(template.New("saml-error").Parse(`<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">` +
	`<meta name="viewport" content="width=device-width, initial-scale=1"><title>Connexion — LibreDS</title>` +
	`<style>body{font-family:system-ui,sans-serif;display:flex;min-height:90vh;align-items:center;justify-content:center;color:#1f2937}` +
	`main{max-width:480px;text-align:center}</style></head><body><main><h1 style="font-size:20px">Connexion impossible</h1>` +
	`<p>{{.}}</p><p><a href="/compte">Mon espace</a></p></main></body></html>`))

func samlErrorPage(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = samlErrorTemplate.Execute(w, msg)
}

// ------------------------------------------------------------ API

func (s *Server) ssoSAMLInfo(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	info, err := s.sso.SAMLInfo(r.Context())
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, info)
	return nil
}

// samlRequestInfo names the application of a pending SAML request (the
// sign-in page shows it).
func (s *Server) samlRequestInfo(w http.ResponseWriter, r *http.Request) error {
	if err := s.requireSSO(); err != nil {
		return err
	}
	app, err := s.sso.SAMLRequestInfo(r.Context(), r.URL.Query().Get("request"))
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"app": app})
	return nil
}

// samlAccept answers a pending SAML request for the signed-in user; the
// browser then fetches the response at redirect_to.
func (s *Server) samlAccept(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Request string `json:"request"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	sess := userSessionFrom(r.Context())
	err := s.sso.AcceptSAML(r.Context(), r, req.Request, sess)
	if errors.Is(err, sso.ErrStepUp) {
		s.sendRotatedCookie(w, sess)
		e := errorf(http.StatusConflict, "step_up_required", "a conditional access rule asks for a second factor")
		e.Details = map[string]any{"stage": sess.Stage}
		return e
	}
	if errors.Is(err, sso.ErrSAMLNameID) {
		return errorf(http.StatusConflict, "saml_name_id_missing", "the account has no value for the identifier the application asks for")
	}
	if err != nil {
		return ssoError(err)
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirect_to": sso.SAMLContinuePath + req.Request})
	return nil
}
