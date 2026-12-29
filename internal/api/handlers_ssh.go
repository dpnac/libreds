package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/sshca"
)

// SSH certificate authority: settings (administrators), the public CA keys,
// certificates for directory users from Mon espace or libreds-cli.

func sshError(err error) error {
	var fe sshca.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	switch {
	case errors.Is(err, sshca.ErrDisabled):
		return errorf(http.StatusConflict, "ssh_disabled", "the SSH certificate authority is disabled")
	case errors.Is(err, sshca.ErrPostQuantumKey):
		return fieldErrors{"public_key": "post_quantum"}.err()
	case errors.Is(err, sshca.ErrBadKey):
		return fieldErrors{"public_key": "invalid"}.err()
	case errors.Is(err, sshca.ErrBadLogin):
		return errorf(http.StatusForbidden, "ssh_login_refused", "this account cannot get an SSH certificate")
	case errors.Is(err, sshca.ErrPending):
		return errorf(http.StatusBadRequest, "authorization_pending", "the request is not approved yet")
	case errors.Is(err, sshca.ErrDenied):
		return errorf(http.StatusBadRequest, "access_denied", "the request was refused")
	case errors.Is(err, sshca.ErrExpired):
		return errorf(http.StatusBadRequest, "expired_token", "the code is unknown, expired or already used")
	case errors.Is(err, sshca.ErrBusy):
		return errorf(http.StatusServiceUnavailable, "busy", "too many pending requests, retry later")
	}
	return err
}

func (s *Server) sshSettings(w http.ResponseWriter, r *http.Request) error {
	st, err := s.ssh.Settings(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) updateSSHSettings(w http.ResponseWriter, r *http.Request) error {
	var in sshca.SettingsInput
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	st, err := s.ssh.UpdateSettings(r.Context(), in)
	if err != nil {
		return sshError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

// sshCA is what clients need to trust: the user CA (servers) and the
// host CA with its known_hosts line.
type sshCA struct {
	UserCA            string   `json:"user_ca"`
	HostCA            string   `json:"host_ca"`
	KnownHosts        string   `json:"known_hosts"`
	Domain            string   `json:"domain"`
	UserValidityHours int      `json:"user_validity_hours"`
	Principals        []string `json:"principals,omitempty"`
}

func (s *Server) sshCAInfo(r *http.Request) (sshCA, error) {
	st, err := s.ssh.Settings(r.Context())
	if err != nil {
		return sshCA{}, err //nolint:wrapcheck // already wrapped.
	}
	if !st.Enabled || st.UserCA == "" || st.HostCA == "" {
		return sshCA{}, sshError(sshca.ErrDisabled)
	}
	o, err := org.Get(r.Context(), s.pool)
	if err != nil {
		return sshCA{}, err //nolint:wrapcheck // already wrapped.
	}
	out := sshCA{UserCA: st.UserCA, HostCA: st.HostCA, Domain: o.ADDomain, UserValidityHours: st.UserValidityHours}
	if o.ADDomain != "" {
		out.KnownHosts = "@cert-authority *." + o.ADDomain + " " + st.HostCA
	}
	return out, nil
}

func (s *Server) publicSSHCA(w http.ResponseWriter, r *http.Request) error {
	ca, err := s.sshCAInfo(r)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, ca)
	return nil
}

func (s *Server) sshDeviceStart(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		PublicKey  string `json:"public_key"`
		ClientName string `json:"client_name"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	st, err := s.ssh.StartDevice(r.Context(), in.PublicKey, in.ClientName, clientIP(r.Context()))
	if err != nil {
		return sshError(err)
	}
	writeJSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) sshDeviceToken(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		DeviceCode string `json:"device_code"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	c, err := s.ssh.PollDevice(r.Context(), in.DeviceCode)
	if err != nil {
		return sshError(err)
	}
	writeJSON(w, http.StatusOK, c)
	return nil
}

// userSSHRequest describes the signed-in user for a certificate.
func (s *Server) userSSHRequest(r *http.Request) (sshca.UserRequest, error) {
	u, sess, err := s.sessionUser(r)
	if err != nil {
		return sshca.UserRequest{}, err
	}
	o, err := org.Get(r.Context(), s.pool)
	if err != nil {
		return sshca.UserRequest{}, err //nolint:wrapcheck // already wrapped.
	}
	return sshca.UserRequest{UserID: sess.UserID, Login: u.Login, Domain: o.ADDomain}, nil
}

func (s *Server) accountSSH(w http.ResponseWriter, r *http.Request) error {
	st, err := s.ssh.Settings(r.Context())
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if !st.Enabled {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return nil
	}
	ca, err := s.sshCAInfo(r)
	if err != nil {
		return err
	}
	req, err := s.userSSHRequest(r)
	if err != nil {
		return err
	}
	ca.Principals = sshca.Principals(req.Login, req.Domain)
	out := map[string]any{"enabled": true, "ca": ca}
	if sum, st, err := s.cliWindows.sum(); err == nil {
		out["cli_windows"] = map[string]any{"sha256": sum, "size": st.Size(), "version": s.version}
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) accountSSHCertificate(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		PublicKey string `json:"public_key"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	req, err := s.userSSHRequest(r)
	if err != nil {
		return err
	}
	req.PublicKey, req.Source = in.PublicKey, "account"
	c, err := s.ssh.SignUser(withUserActor(r.Context(), userSessionFrom(r.Context())), req)
	if err != nil {
		return sshError(err)
	}
	writeJSON(w, http.StatusCreated, c)
	return nil
}

// deviceCodeError: on the approval page an unknown code is a 404.
func deviceCodeError(err error) error {
	if errors.Is(err, sshca.ErrExpired) {
		return errorf(http.StatusNotFound, "ssh_code_unknown", "the code is unknown, expired or already used")
	}
	return sshError(err)
}

func (s *Server) accountSSHDevice(w http.ResponseWriter, r *http.Request) error {
	d, err := s.ssh.Device(r.Context(), r.PathValue("code"))
	if err != nil {
		return deviceCodeError(err)
	}
	writeJSON(w, http.StatusOK, d)
	return nil
}

func (s *Server) accountSSHDeviceApprove(w http.ResponseWriter, r *http.Request) error {
	req, err := s.userSSHRequest(r)
	if err != nil {
		return err
	}
	c, err := s.ssh.ApproveDevice(withUserActor(r.Context(), userSessionFrom(r.Context())), r.PathValue("code"), req)
	if err != nil {
		return deviceCodeError(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"principals": c.Principals, "valid_before": c.ValidBefore.UTC().Format(time.RFC3339), "fingerprint": c.Fingerprint})
	return nil
}

func (s *Server) accountSSHDeviceDeny(w http.ResponseWriter, r *http.Request) error {
	req, err := s.userSSHRequest(r)
	if err != nil {
		return err
	}
	if err := s.ssh.DenyDevice(withUserActor(r.Context(), userSessionFrom(r.Context())), r.PathValue("code"), req.UserID, req.Login); err != nil {
		return deviceCodeError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
