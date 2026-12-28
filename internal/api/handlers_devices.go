package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/devices"
	"github.com/dpnac/libreds/internal/endpoints"
)

func deviceError(err error) error {
	var fe devices.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	switch {
	case errors.Is(err, devices.ErrNotFound):
		return errNotFound
	case errors.Is(err, devices.ErrInvalidToken):
		return errorf(http.StatusUnauthorized, "invalid_token", "the token is invalid, expired or used up")
	case errors.Is(err, devices.ErrDeviceExists):
		return errorf(http.StatusConflict, "device_exists", "a device with this name is already enrolled")
	case errors.Is(err, devices.ErrComputerExists):
		return errorf(http.StatusConflict, "computer_exists", "a computer account with this name already exists in the directory")
	case errors.Is(err, devices.ErrLAPSDisabled):
		return errorf(http.StatusConflict, "laps_disabled", "the local administrator password of this kind of computer is not managed")
	case errors.Is(err, devices.ErrLAPSUnsupported):
		return errorf(http.StatusConflict, "laps_unsupported", "the agent of this computer is too old to change the local administrator password")
	case errors.Is(err, devices.ErrLAPSNotSet):
		return errorf(http.StatusNotFound, "laps_not_set", "no local administrator password was reported yet")
	case errors.Is(err, devices.ErrUpdateNotFailed):
		return errorf(http.StatusConflict, "update_not_failed", "the update of this computer did not fail")
	case errors.Is(err, devices.ErrNameTaken):
		return errorf(http.StatusConflict, "name_taken", "this name is already used")
	}
	return dirError(err)
}

// ------------------------------------------------------------ devices

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) error {
	ds, err := s.devices.List(r.Context())
	if err != nil {
		return deviceError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": ds})
	return nil
}

func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request) error {
	if err := s.devices.Delete(r.Context(), r.PathValue("id")); err != nil {
		return deviceError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) revealLAPS(w http.ResponseWriter, r *http.Request) error {
	sec, err := s.devices.RevealLAPS(r.Context(), r.PathValue("id"))
	if err != nil {
		return deviceError(err)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, sec)
	return nil
}

func (s *Server) rotateLAPS(w http.ResponseWriter, r *http.Request) error {
	st, err := s.devices.RotateLAPS(r.Context(), r.PathValue("id"))
	if err != nil {
		return deviceError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) listControllersLAPS(w http.ResponseWriter, r *http.Request) error {
	cs, err := s.devices.ControllersLAPS(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, map[string]any{"controllers": cs})
	return nil
}

func (s *Server) revealControllerLAPS(w http.ResponseWriter, r *http.Request) error {
	sec, err := s.devices.RevealControllerLAPS(r.Context(), r.PathValue("id"))
	if err != nil {
		return deviceError(err)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, sec)
	return nil
}

func (s *Server) rotateControllerLAPS(w http.ResponseWriter, r *http.Request) error {
	st, err := s.devices.RotateControllerLAPS(r.Context(), r.PathValue("id"))
	if err != nil {
		return deviceError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) listDeviceTokens(w http.ResponseWriter, r *http.Request) error {
	ts, err := s.devices.Tokens(r.Context())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": ts})
	return nil
}

func (s *Server) createDeviceToken(w http.ResponseWriter, r *http.Request) error {
	var in devices.NewToken
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	t, value, err := s.devices.CreateToken(r.Context(), in)
	if err != nil {
		return deviceError(err)
	}
	// The value is returned once and never stored nor logged.
	base := s.baseURL(r)
	body := map[string]any{"token": t, "value": value, "url": base}
	if pin := s.pinFor(r.Context(), base); pin != "" {
		body["ca_sha256"] = pin
	}
	if addr := s.consoleDNS(r.Context(), base); addr != "" {
		body["dns"] = addr
	}
	if sum, _, err := s.agentMSI.sum(); err == nil {
		body["windows"] = map[string]string{
			"msi_url": base + apiPrefix + "/agent/windows.msi", "msi_sha256": sum,
		}
	}
	writeJSON(w, http.StatusCreated, body)
	return nil
}

// pinFor is the internal CA fingerprint for the join commands of the
// console reached at base (--ca-sha256), or "" when they must not pin it.
// The clients pinning the CA get the console's own certificate: a name it
// does not cover, served with a publicly trusted certificate (Let's Encrypt
// endpoint), is reached through the system's authorities instead.
func (s *Server) pinFor(ctx context.Context, base string) string {
	if s.caSHA256 == "" {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || s.covers == nil || s.ep == nil {
		return s.caSHA256
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if s.covers(host) {
		return s.caSHA256
	}
	eps, err := s.ep.List(ctx)
	if err != nil {
		s.log.Warn("endpoints not read for the join command", "err", err)
		return s.caSHA256
	}
	now := time.Now()
	for _, e := range eps {
		if e.Hostname == host && e.Issuer == endpoints.IssuerACME && !e.Staging && e.NotAfter != nil && e.NotAfter.After(now) {
			return ""
		}
	}
	return s.caSHA256
}

// baseURL is the console's URL for the commands given to computers:
// http.public_url, or else the address the administrator reached the
// console at (absolute URLs only: PowerShell and the agent need them).
func (s *Server) baseURL(r *http.Request) string {
	if s.cfg.HTTP.PublicURL != "" {
		return strings.TrimSuffix(s.cfg.HTTP.PublicURL, "/")
	}
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + r.Host
}

// consoleDNS returns the primary controller's address when the console's
// public name is in the AD domain: only the controllers resolve it, and a
// computer uses them as DNS servers only once joined, so the join commands
// pass it to the agent (--dns).
func (s *Server) consoleDNS(ctx context.Context, base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	d, err := s.devices.Domain(ctx)
	if err != nil || d.Name == "" || len(d.Controllers) == 0 {
		return ""
	}
	host, dom := strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), strings.ToLower(d.Name)
	if host != dom && !strings.HasSuffix(host, "."+dom) {
		return ""
	}
	return d.Controllers[0].Address
}

func (s *Server) deleteDeviceToken(w http.ResponseWriter, r *http.Request) error {
	if err := s.devices.DeleteToken(r.Context(), r.PathValue("id")); err != nil {
		return deviceError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) deviceSettings(w http.ResponseWriter, r *http.Request) error {
	st, err := s.devices.Settings(r.Context())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) updateDeviceSettings(w http.ResponseWriter, r *http.Request) error {
	var in devices.SettingsInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	st, err := s.devices.UpdateSettings(r.Context(), in)
	if err != nil {
		return deviceError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

// ------------------------------------------------------------ rules

func ruleKind(r *http.Request) devices.RuleKind {
	if strings.HasPrefix(r.URL.Path, apiPrefix+"/policies/sudo") {
		return devices.Sudo
	}
	return devices.HBAC
}

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) error {
	rs, err := s.devices.Rules(r.Context(), ruleKind(r))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rs})
	return nil
}

func (s *Server) createRule(w http.ResponseWriter, r *http.Request) error {
	var in devices.RuleInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rule, err := s.devices.CreateRule(r.Context(), ruleKind(r), in)
	if err != nil {
		return deviceError(err)
	}
	writeJSON(w, http.StatusCreated, rule)
	return nil
}

func (s *Server) updateRule(w http.ResponseWriter, r *http.Request) error {
	var in devices.RuleInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	rule, err := s.devices.UpdateRule(r.Context(), ruleKind(r), r.PathValue("id"), in)
	if err != nil {
		return deviceError(err)
	}
	writeJSON(w, http.StatusOK, rule)
	return nil
}

func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request) error {
	if err := s.devices.DeleteRule(r.Context(), ruleKind(r), r.PathValue("id")); err != nil {
		return deviceError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ------------------------------------------------------------ agent

type deviceKey struct{}

func deviceFrom(ctx context.Context) devices.Device {
	d, _ := ctx.Value(deviceKey{}).(devices.Device)
	return d
}

// authenticateDevice checks the bearer secret of libreds-agent. Failed
// attempts are rate limited per address.
func (s *Server) authenticateDevice(r *http.Request) (context.Context, error) {
	ip := clientIP(r.Context())
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return nil, errUnauthorized
	}
	d, err := s.devices.Authenticate(r.Context(), token)
	if errors.Is(err, devices.ErrInvalidToken) {
		s.badToken(r, tokenDevice, token)
		if !s.authRate.allow(rateKey(ip)) {
			return nil, errRateLimited
		}
		return nil, errUnauthorized
	}
	if err != nil {
		return nil, err
	}
	ctx := context.WithValue(r.Context(), deviceKey{}, d)
	a := audit.ActorFrom(ctx)
	a.Name = "agent " + d.Name
	return audit.WithActor(ctx, a), nil
}

func (s *Server) agentEnroll(w http.ResponseWriter, r *http.Request) error {
	var req agentproto.EnrollRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	resp, err := s.devices.Enroll(r.Context(), req, clientIP(r.Context()))
	if errors.Is(err, devices.ErrInvalidToken) {
		s.badToken(r, tokenEnrollment, req.Token)
	}
	if err != nil {
		return deviceError(err)
	}
	s.log.Info("device enrolled", "device", resp.ComputerName, "id", resp.DeviceID)
	writeJSON(w, http.StatusOK, resp)
	return nil
}

func (s *Server) agentSync(w http.ResponseWriter, r *http.Request) error {
	var req agentproto.SyncRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	res, err := s.devices.Sync(r.Context(), deviceFrom(r.Context()), req, clientIP(r.Context()))
	if err != nil {
		return deviceError(err)
	}
	writeJSON(w, http.StatusOK, agentproto.SyncResponse{Policy: res.Policy, Interval: agentproto.SyncInterval,
		LAPS: res.LAPS, LAPSAck: res.LAPSAck, SSHHostCertificate: res.SSHHostCertificate,
		Update: res.Update, UpdateAck: res.UpdateAck})
	return nil
}

// ------------------------------------------------------------ agent updates

func (s *Server) getAgentUpdates(w http.ResponseWriter, r *http.Request) error {
	o, err := s.devices.AgentUpdateOverview(r.Context())
	if err != nil {
		return deviceError(err)
	}
	// The Windows installer, for the agents updated by hand (before 0.23.0).
	out := struct {
		devices.AgentUpdateOverview
		Windows map[string]string `json:"windows,omitempty"`
	}{AgentUpdateOverview: o}
	if sum, _, err := s.agentMSI.sum(); err == nil {
		out.Windows = map[string]string{"msi_url": s.baseURL(r) + apiPrefix + "/agent/windows.msi", "msi_sha256": sum}
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

type agentUpdatesRequest struct {
	devices.AgentUpdateSettings
	CurrentCode string `json:"current_code"`
}

// putAgentUpdates changes which agents update themselves: the console then
// has the computers run its installer, so the change is confirmed with a
// code.
func (s *Server) putAgentUpdates(w http.ResponseWriter, r *http.Request) error {
	var req agentUpdatesRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if err := s.requireInteractive(r); err != nil {
		return err
	}
	if err := s.confirmCode(w, r, req.CurrentCode); err != nil {
		return err
	}
	if _, err := s.devices.SetAgentUpdateSettings(r.Context(), req.AgentUpdateSettings); err != nil {
		return deviceError(err)
	}
	return s.getAgentUpdates(w, r)
}

type deviceUpdateRequest struct {
	Pilot *bool `json:"pilot"`
	Retry bool  `json:"retry"`
}

// putDeviceUpdate puts a computer in the pilot wave, or asks a failed
// update again.
func (s *Server) putDeviceUpdate(w http.ResponseWriter, r *http.Request) error {
	var req deviceUpdateRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	id := r.PathValue("id")
	if req.Pilot == nil && !req.Retry {
		return fieldErrors{"pilot": "required"}.err()
	}
	if req.Pilot != nil {
		if err := s.devices.SetUpdatePilot(r.Context(), id, *req.Pilot); err != nil {
			return deviceError(err)
		}
	}
	if req.Retry {
		if err := s.devices.RetryUpdate(r.Context(), id); err != nil {
			return deviceError(err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
