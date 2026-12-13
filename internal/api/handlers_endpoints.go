package api

import (
	"errors"
	"net/http"

	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/endpoints"
)

// endpointsError maps endpoint errors to API errors.
func endpointsError(err error) error {
	field := func(name, code string) error {
		f := fieldErrors{}
		f.add(name, code)
		return f.err()
	}
	switch {
	case errors.Is(err, endpoints.ErrNotFound):
		return errNotFound
	case errors.Is(err, endpoints.ErrExists):
		return errorf(http.StatusConflict, "endpoint_exists", "this endpoint already exists")
	case errors.Is(err, endpoints.ErrNotConfigured):
		return errorf(http.StatusConflict, "acme_not_configured", "configure the ACME account and the DNS provider first")
	case errors.Is(err, endpoints.ErrInvalidHostname):
		return field("hostname", "invalid")
	case errors.Is(err, endpoints.ErrInternalName):
		return field("hostname", "internal")
	case errors.Is(err, endpoints.ErrInvalidService):
		return field("service", "invalid")
	case errors.Is(err, endpoints.ErrInvalidEmail):
		return field("email", "invalid")
	case errors.Is(err, endpoints.ErrInvalidURL):
		return field("dns_api_url", "invalid")
	case errors.Is(err, endpoints.ErrInvalidServerID):
		return field("dns_server_id", "invalid")
	}
	return err
}

// endpointController is a controller and whether its console has the
// current public certificates.
type endpointController struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	Role     string `json:"role"`
	Status   string `json:"status"`
	UpToDate bool   `json:"up_to_date"`
}

type endpointsResponse struct {
	Endpoints   []endpoints.Endpoint `json:"endpoints"`
	Settings    endpoints.Settings   `json:"settings"`
	Controllers []endpointController `json:"controllers"`
}

func (s *Server) listEndpoints(w http.ResponseWriter, r *http.Request) error {
	eps, err := s.ep.List(r.Context())
	if err != nil {
		return err
	}
	st, err := s.ep.GetSettings(r.Context())
	if err != nil {
		return err
	}
	cs, err := s.dc.List(r.Context())
	if err != nil {
		return err
	}
	out := endpointsResponse{Endpoints: eps, Settings: st, Controllers: []endpointController{}}
	for _, c := range cs {
		out.Controllers = append(out.Controllers, endpointController{
			ID: c.ID, Hostname: c.Hostname, Role: c.Role, Status: c.Status,
			UpToDate: c.Status == dc.StatusActive && c.TLSGeneration >= st.Generation,
		})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) updateEndpointSettings(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Email       string  `json:"email"`
		Staging     bool    `json:"staging"`
		DNSAPIURL   string  `json:"dns_api_url"`
		DNSServerID string  `json:"dns_server_id"`
		DNSAPIKey   *string `json:"dns_api_key"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	st, err := s.ep.UpdateSettings(r.Context(), endpoints.SettingsUpdate{
		Email: req.Email, Staging: req.Staging, DNSAPIURL: req.DNSAPIURL, DNSServerID: req.DNSServerID, DNSAPIKey: req.DNSAPIKey,
	})
	if err != nil {
		return endpointsError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

// checkEndpointDNS checks the DNS provider settings, optionally for a
// host name (the zone that will hold its challenge record).
func (s *Server) checkEndpointDNS(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Hostname string `json:"hostname"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Hostname != "" {
		h, err := endpoints.CheckHostname(req.Hostname, "")
		if err != nil {
			return endpointsError(err)
		}
		req.Hostname = h
	}
	zone, err := s.ep.CheckDNS(r.Context(), req.Hostname)
	switch {
	case errors.Is(err, endpoints.ErrNotConfigured):
		return endpointsError(err)
	case errors.Is(err, endpoints.ErrNoZone):
		return errorf(http.StatusUnprocessableEntity, "no_zone", "no zone of the DNS provider holds %s", req.Hostname)
	case err != nil:
		e := errorf(http.StatusBadGateway, "dns_provider_error", "the DNS provider API failed")
		e.Details = map[string]string{"error": err.Error()}
		return e
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "zone": zone})
	return nil
}

func (s *Server) createEndpoint(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Hostname string `json:"hostname"`
		Service  string `json:"service"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	e, err := s.ep.Create(r.Context(), req.Hostname, req.Service)
	if err != nil {
		return endpointsError(err)
	}
	s.queue.Notify()
	writeJSON(w, http.StatusCreated, e)
	return nil
}

func (s *Server) renewEndpoint(w http.ResponseWriter, r *http.Request) error {
	e, err := s.ep.Renew(r.Context(), r.PathValue("id"))
	if err != nil {
		return endpointsError(err)
	}
	s.queue.Notify()
	writeJSON(w, http.StatusAccepted, e)
	return nil
}

func (s *Server) deleteEndpoint(w http.ResponseWriter, r *http.Request) error {
	if err := s.ep.Delete(r.Context(), r.PathValue("id")); err != nil {
		return endpointsError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
