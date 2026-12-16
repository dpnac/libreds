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
		return errorf(http.StatusConflict, "acme_not_configured", "configure the ACME account and a DNS provider first")
	case errors.Is(err, endpoints.ErrInvalidHostname):
		return field("hostname", "invalid")
	case errors.Is(err, endpoints.ErrInternalName):
		return field("hostname", "internal")
	case errors.Is(err, endpoints.ErrInvalidService):
		return field("service", "invalid")
	case errors.Is(err, endpoints.ErrInvalidIssuer):
		return field("issuer", "invalid")
	case errors.Is(err, endpoints.ErrNoInternalCA):
		return errorf(http.StatusConflict, "no_internal_ca", "the console has no internal certificate authority (automatic TLS is off)")
	case errors.Is(err, endpoints.ErrInvalidEmail):
		return field("email", "invalid")
	case errors.Is(err, endpoints.ErrProviderNotFound):
		return errNotFound
	}
	var fe endpoints.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	return err
}

// providerError maps the error of a call to DNS provider APIs: the
// provider's own answer is shown (it never holds the credentials).
func providerError(err error, hostname string) error {
	switch {
	case errors.Is(err, endpoints.ErrNotConfigured), errors.Is(err, endpoints.ErrProviderNotFound):
		return endpointsError(err)
	case errors.Is(err, endpoints.ErrNoZone):
		e := errorf(http.StatusUnprocessableEntity, "no_zone", "no zone of the DNS providers holds %s", hostname)
		e.Details = map[string]string{"error": err.Error()}
		return e
	}
	e := errorf(http.StatusBadGateway, "dns_provider_error", "the DNS provider API failed")
	e.Details = map[string]string{"error": err.Error()}
	return e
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
	Endpoints   []endpoints.Endpoint    `json:"endpoints"`
	Settings    endpoints.Settings      `json:"settings"`
	Providers   []endpoints.DNSProvider `json:"providers"`
	Kinds       []endpoints.Kind        `json:"kinds"`
	Controllers []endpointController    `json:"controllers"`
	// InternalCA tells whether internal CA certificates can be issued.
	InternalCA bool `json:"internal_ca"`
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
	ps, err := s.ep.ListProviders(r.Context())
	if err != nil {
		return err
	}
	cs, err := s.dc.List(r.Context())
	if err != nil {
		return err
	}
	out := endpointsResponse{
		Endpoints: eps, Settings: st, Providers: ps, Kinds: endpoints.Kinds(), Controllers: []endpointController{},
		InternalCA: s.ep.InternalCAAvailable(),
	}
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
		Email   string `json:"email"`
		Staging bool   `json:"staging"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	st, err := s.ep.UpdateSettings(r.Context(), req.Email, req.Staging)
	if err != nil {
		return endpointsError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

// checkEndpointRoute tells which DNS provider and zone will hold a host
// name's challenge record.
func (s *Server) checkEndpointRoute(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Hostname string `json:"hostname"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	h, err := endpoints.CheckHostname(req.Hostname, "")
	if err != nil {
		return endpointsError(err)
	}
	route, err := s.ep.Route(r.Context(), h)
	if err != nil {
		return providerError(err, h)
	}
	writeJSON(w, http.StatusOK, route)
	return nil
}

type providerRequest struct {
	Name    string            `json:"name"`
	Kind    string            `json:"kind"`
	Config  map[string]string `json:"config"`
	Secrets map[string]string `json:"secrets"`
	Zones   []string          `json:"zones"`
}

func (p providerRequest) input() endpoints.ProviderInput {
	return endpoints.ProviderInput{Name: p.Name, Kind: p.Kind, Config: p.Config, Secrets: p.Secrets, Zones: p.Zones}
}

func (s *Server) createDNSProvider(w http.ResponseWriter, r *http.Request) error {
	var req providerRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	p, err := s.ep.CreateProvider(r.Context(), req.input())
	if err != nil {
		return endpointsError(err)
	}
	writeJSON(w, http.StatusCreated, p)
	return nil
}

func (s *Server) updateDNSProvider(w http.ResponseWriter, r *http.Request) error {
	var req providerRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	p, err := s.ep.UpdateProvider(r.Context(), r.PathValue("id"), req.input())
	if err != nil {
		return endpointsError(err)
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

func (s *Server) deleteDNSProvider(w http.ResponseWriter, r *http.Request) error {
	if err := s.ep.DeleteProvider(r.Context(), r.PathValue("id")); err != nil {
		return endpointsError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// checkDNSProvider calls a provider's API and returns its zones.
func (s *Server) checkDNSProvider(w http.ResponseWriter, r *http.Request) error {
	zones, err := s.ep.CheckProvider(r.Context(), r.PathValue("id"))
	if err != nil {
		return providerError(err, "")
	}
	if zones == nil {
		zones = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"zones": zones})
	return nil
}

func (s *Server) createEndpoint(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Hostname string `json:"hostname"`
		Service  string `json:"service"`
		Issuer   string `json:"issuer"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	e, err := s.ep.Create(r.Context(), req.Hostname, req.Service, req.Issuer)
	if err != nil {
		return endpointsError(err)
	}
	s.ssoHosts.reset()
	s.queue.Notify()
	writeJSON(w, http.StatusCreated, e)
	return nil
}

// updateEndpoint changes the service an endpoint's name is for.
func (s *Server) updateEndpoint(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Service string `json:"service"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	e, err := s.ep.SetService(r.Context(), r.PathValue("id"), req.Service)
	if err != nil {
		return endpointsError(err)
	}
	s.ssoHosts.reset()
	s.queue.Notify()
	writeJSON(w, http.StatusOK, e)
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
	s.ssoHosts.reset()
	w.WriteHeader(http.StatusNoContent)
	return nil
}
