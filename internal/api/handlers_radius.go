package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/radius"
)

// RADIUS / 802.1X: settings, clients (access points, switches, VPN) with
// their shared secrets, rules giving access by group, authentications.

func radiusError(err error) error {
	var fe radius.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	switch {
	case errors.Is(err, radius.ErrNotFound):
		return errNotFound
	case errors.Is(err, radius.ErrConflict):
		return errorf(http.StatusConflict, "radius_client_exists", "a client with this name or address already exists")
	case errors.Is(err, radius.ErrInUse):
		return errorf(http.StatusConflict, "radius_client_in_use", "a rule names this client")
	}
	return dirError(err)
}

// radiusOverview is the RADIUS page's header: settings, the state on each
// controller, what the computers must trust.
type radiusOverview struct {
	radius.Settings
	Controllers []radius.ControllerState `json:"controllers"`
	// ServerName is the name in the controllers' certificates the
	// computers check (radius.<AD domain>).
	ServerName string `json:"server_name"`
	// CASHA256 is the internal CA the certificates chain to (empty: none,
	// the controllers present self-signed certificates).
	CASHA256 string `json:"ca_sha256,omitempty"`
	// SmartCards: the smart card authority is on (EAP-TLS needs it).
	SmartCards bool `json:"smartcards"`
}

func (s *Server) radiusOverview(r *http.Request) (radiusOverview, error) {
	st, err := s.radius.Settings(r.Context())
	if err != nil {
		return radiusOverview{}, err //nolint:wrapcheck // already wrapped.
	}
	cs, err := s.radius.Controllers(r.Context())
	if err != nil {
		return radiusOverview{}, err //nolint:wrapcheck // already wrapped.
	}
	o, err := org.Get(r.Context(), s.pool)
	if err != nil {
		return radiusOverview{}, err //nolint:wrapcheck // already wrapped.
	}
	out := radiusOverview{Settings: st, Controllers: cs}
	if o.ADDomain != "" {
		out.ServerName = radius.ServerNames("", o.ADDomain)[0]
	}
	if s.radius.CA != nil {
		if _, sha, err := s.radius.CA(); err == nil {
			out.CASHA256 = sha
		}
	}
	if s.smartcard != nil {
		ca, err := s.smartcard.LoginCA(r.Context())
		if err != nil {
			return radiusOverview{}, err //nolint:wrapcheck // already wrapped.
		}
		out.SmartCards = ca != nil
	}
	return out, nil
}

func (s *Server) radiusSettings(w http.ResponseWriter, r *http.Request) error {
	out, err := s.radiusOverview(r)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) updateRadiusSettings(w http.ResponseWriter, r *http.Request) error {
	var in radius.SettingsInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if in.Enabled == nil && in.EAPTLS == nil {
		return fieldErrors{"enabled": "required"}.err()
	}
	if _, err := s.radius.UpdateSettings(r.Context(), in); err != nil {
		return radiusError(err)
	}
	return s.radiusSettings(w, r)
}

// radiusCA serves the internal CA, for the devices that do not get it
// from the agent (phones, tablets).
func (s *Server) radiusCA(w http.ResponseWriter, _ *http.Request) error {
	if s.radius.CA == nil {
		return errNotFound
	}
	pemText, _, err := s.radius.CA()
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="libreds-ca.crt"`)
	_, _ = w.Write([]byte(pemText))
	return nil
}

func (s *Server) listRadiusClients(w http.ResponseWriter, r *http.Request) error {
	cs, err := s.radius.Clients(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": cs})
	return nil
}

func (s *Server) createRadiusClient(w http.ResponseWriter, r *http.Request) error {
	var in radius.ClientInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	c, secret, err := s.radius.CreateClient(r.Context(), in)
	if err != nil {
		return radiusError(err)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"client": c, "secret": secret})
	return nil
}

func (s *Server) updateRadiusClient(w http.ResponseWriter, r *http.Request) error {
	var in radius.ClientInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	c, err := s.radius.UpdateClient(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return radiusError(err)
	}
	writeJSON(w, http.StatusOK, c)
	return nil
}

func (s *Server) rotateRadiusSecret(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Secret string `json:"secret"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &in); err != nil {
			return err
		}
	}
	c, secret, err := s.radius.RotateSecret(r.Context(), r.PathValue("id"), in.Secret)
	if err != nil {
		return radiusError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"client": c, "secret": secret})
	return nil
}

func (s *Server) deleteRadiusClient(w http.ResponseWriter, r *http.Request) error {
	if err := s.radius.DeleteClient(r.Context(), r.PathValue("id")); err != nil {
		return radiusError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) listRadiusRules(w http.ResponseWriter, r *http.Request) error {
	rs, err := s.radius.Rules(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rs})
	return nil
}

func (s *Server) createRadiusRule(w http.ResponseWriter, r *http.Request) error {
	var in radius.RuleInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rule, err := s.radius.CreateRule(r.Context(), in)
	if err != nil {
		return radiusError(err)
	}
	writeJSON(w, http.StatusCreated, rule)
	return nil
}

func (s *Server) updateRadiusRule(w http.ResponseWriter, r *http.Request) error {
	var in radius.RuleInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rule, err := s.radius.UpdateRule(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return radiusError(err)
	}
	writeJSON(w, http.StatusOK, rule)
	return nil
}

func (s *Server) deleteRadiusRule(w http.ResponseWriter, r *http.Request) error {
	if err := s.radius.DeleteRule(r.Context(), r.PathValue("id")); err != nil {
		return radiusError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) orderRadiusRules(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		IDs []string `json:"ids"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rs, err := s.radius.OrderRules(r.Context(), in.IDs)
	if err != nil {
		return radiusError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rs})
	return nil
}

func (s *Server) listRadiusEvents(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	f := radius.EventFilter{User: q.Get("q"), Result: q.Get("result"), ClientID: q.Get("client")}
	if f.Result != "" && f.Result != "accept" && f.Result != "reject" {
		return fieldErrors{"result": "invalid"}.err()
	}
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return fieldErrors{"before": "invalid"}.err()
		}
		f.Before = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			return fieldErrors{"limit": "invalid"}.err()
		}
		f.Limit = n
	}
	es, err := s.radius.Events(r.Context(), f)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": es})
	return nil
}
