package api

import (
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/radius"
)

// TACACS+: administration of network devices, served by the controllers'
// companions. Settings, devices with their shared secrets, rules giving a
// privilege level and commands by group, sign-ins and commands.

func tacacsError(err error) error {
	switch {
	case errors.Is(err, radius.ErrDeviceConflict):
		return errorf(http.StatusConflict, "tacacs_device_exists", "a device with this name or address already exists")
	case errors.Is(err, radius.ErrDeviceInUse):
		return errorf(http.StatusConflict, "tacacs_device_in_use", "a rule names this device")
	}
	return radiusError(err)
}

// tacacsOverview is the TACACS+ tab's header: settings and the state on
// each controller.
type tacacsOverview struct {
	radius.Settings
	Controllers []radius.TACACSControllerState `json:"controllers"`
	Port        int                            `json:"port"`
}

func (s *Server) tacacsSettings(w http.ResponseWriter, r *http.Request) error {
	st, err := s.radius.TACACSSettings(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	cs, err := s.radius.TACACSControllers(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, tacacsOverview{Settings: st, Controllers: cs, Port: dcproto.TACACSPort})
	return nil
}

func (s *Server) updateTacacsSettings(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if in.Enabled == nil {
		return fieldErrors{"enabled": "required"}.err()
	}
	if _, err := s.radius.SetTACACSEnabled(r.Context(), *in.Enabled); err != nil {
		return tacacsError(err)
	}
	return s.tacacsSettings(w, r)
}

func (s *Server) listTacacsDevices(w http.ResponseWriter, r *http.Request) error {
	ds, err := s.radius.Devices(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": ds})
	return nil
}

func (s *Server) createTacacsDevice(w http.ResponseWriter, r *http.Request) error {
	var in radius.DeviceInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	d, secret, err := s.radius.CreateDevice(r.Context(), in)
	if err != nil {
		return tacacsError(err)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"device": d, "secret": secret})
	return nil
}

func (s *Server) updateTacacsDevice(w http.ResponseWriter, r *http.Request) error {
	var in radius.DeviceInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	d, err := s.radius.UpdateDevice(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return tacacsError(err)
	}
	writeJSON(w, http.StatusOK, d)
	return nil
}

func (s *Server) rotateTacacsSecret(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Secret string `json:"secret"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &in); err != nil {
			return err
		}
	}
	d, secret, err := s.radius.RotateDeviceSecret(r.Context(), r.PathValue("id"), in.Secret)
	if err != nil {
		return tacacsError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": d, "secret": secret})
	return nil
}

func (s *Server) deleteTacacsDevice(w http.ResponseWriter, r *http.Request) error {
	if err := s.radius.DeleteDevice(r.Context(), r.PathValue("id")); err != nil {
		return tacacsError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) listTacacsRules(w http.ResponseWriter, r *http.Request) error {
	rs, err := s.radius.TACACSRules(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rs})
	return nil
}

func (s *Server) createTacacsRule(w http.ResponseWriter, r *http.Request) error {
	var in radius.TACACSRuleInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rule, err := s.radius.CreateTACACSRule(r.Context(), in)
	if err != nil {
		return tacacsError(err)
	}
	writeJSON(w, http.StatusCreated, rule)
	return nil
}

func (s *Server) updateTacacsRule(w http.ResponseWriter, r *http.Request) error {
	var in radius.TACACSRuleInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rule, err := s.radius.UpdateTACACSRule(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return tacacsError(err)
	}
	writeJSON(w, http.StatusOK, rule)
	return nil
}

func (s *Server) deleteTacacsRule(w http.ResponseWriter, r *http.Request) error {
	if err := s.radius.DeleteTACACSRule(r.Context(), r.PathValue("id")); err != nil {
		return tacacsError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) orderTacacsRules(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		IDs []string `json:"ids"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rs, err := s.radius.OrderTACACSRules(r.Context(), in.IDs)
	if err != nil {
		return tacacsError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rs})
	return nil
}

func (s *Server) listTacacsEvents(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	f := radius.TACACSEventFilter{Query: q.Get("q"), Kind: q.Get("kind"), Result: q.Get("result"), DeviceID: q.Get("device")}
	if f.Kind != "" && !slices.Contains([]string{dcproto.TACACSLogin, dcproto.TACACSCommand, dcproto.TACACSAccounting}, f.Kind) {
		return fieldErrors{"kind": "invalid"}.err()
	}
	if f.Result != "" && !slices.Contains([]string{dcproto.RADIUSAccept, dcproto.RADIUSReject, dcproto.TACACSStart, dcproto.TACACSStop, dcproto.TACACSUpdate}, f.Result) {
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
	es, err := s.radius.TACACSEvents(r.Context(), f)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": es})
	return nil
}
