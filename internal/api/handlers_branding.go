package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/dpnac/libreds/internal/branding"
)

// brandingBodyBytes: the background (2 MiB) and the logo in base64, and
// the texts.
const brandingBodyBytes = (branding.MaxBackgroundBytes+branding.MaxLogoBytes)*4/3 + 64<<10

func (s *Server) getBranding(w http.ResponseWriter, r *http.Request) error {
	b, err := s.branding.Get(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // wrapped by the service.
	}
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, http.StatusOK, b)
	return nil
}

// brandingImage serves the logo or the background. An SVG logo is shown
// through <img> only; opened directly, the sandbox keeps it inert.
func (s *Server) brandingImage(kind string) func(http.ResponseWriter, *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		img, err := s.branding.Image(r.Context(), kind)
		if errors.Is(err, branding.ErrNoImage) {
			return errNotFound
		}
		if err != nil {
			return err //nolint:wrapcheck // wrapped by the service.
		}
		etag := `"` + img.ETag + `"`
		h := w.Header()
		h.Set("ETag", etag)
		h.Set("Cache-Control", "public, max-age=86400")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return nil
		}
		h.Set("Content-Type", img.Type)
		h.Set("Content-Length", strconv.Itoa(len(img.Data)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(img.Data)
		}
		return nil
	}
}

func (s *Server) updateBranding(w http.ResponseWriter, r *http.Request) error {
	var in branding.Input
	if err := decodeJSONMax(r, &in, brandingBodyBytes); err != nil {
		return err
	}
	b, err := s.branding.Update(r.Context(), in)
	var fe branding.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	if err != nil {
		return err //nolint:wrapcheck // wrapped by the service.
	}
	writeJSON(w, http.StatusOK, b)
	return nil
}
