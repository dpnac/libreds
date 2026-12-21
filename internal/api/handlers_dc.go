package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/dc"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/radius"
	"github.com/dpnac/libreds/internal/smartcard"
	"github.com/dpnac/libreds/internal/updates"
)

// dcError maps controller errors to API errors.
func dcError(err error) error {
	switch {
	case errors.Is(err, dc.ErrNotFound):
		return errNotFound
	case errors.Is(err, dc.ErrInvalidToken):
		return errorf(http.StatusForbidden, "invalid_token", "invalid or expired enrollment token")
	case errors.Is(err, dc.ErrHostnameMismatch):
		return errorf(http.StatusConflict, "hostname_mismatch", "this host is not the controller the token was issued for")
	case errors.Is(err, dc.ErrState):
		return errorf(http.StatusConflict, "invalid_state", "not allowed in the controller's current state")
	case errors.Is(err, dc.ErrPrimaryNotReady):
		return errorf(http.StatusConflict, "primary_not_ready", "install the primary controller first")
	case errors.Is(err, dc.ErrNotReady):
		return errorf(http.StatusConflict, "directory_not_ready", "the directory is not installed yet")
	case errors.Is(err, dc.ErrNoAdminPassword):
		return errorf(http.StatusGone, "already_shown", "the Administrator password was already shown")
	case errors.Is(err, dc.ErrAlreadyInstalled):
		return errorf(http.StatusConflict, "already_installed", "a domain is already installed")
	case errors.Is(err, dc.ErrUnauthorized):
		return errUnauthorized
	}
	return err
}

type controllersResponse struct {
	Controllers []dc.Controller `json:"controllers"`
	// AdminPasswordAvailable: the Administrator password can still be
	// shown (once).
	AdminPasswordAvailable bool `json:"admin_password_available"`
	// ConsoleCASHA256 is the fingerprint a replica's setup wizard shows
	// for this console (automatic TLS).
	ConsoleCASHA256 string `json:"console_ca_sha256,omitempty"`
}

func (s *Server) listControllers(w http.ResponseWriter, r *http.Request) error {
	cs, err := s.dc.List(r.Context())
	if err != nil {
		return err
	}
	avail, err := s.dc.AdminPasswordAvailable(r.Context())
	if err != nil {
		return err
	}
	for i := range cs {
		cs[i].VersionState = versionState(s.version, cs[i].Facts)
	}
	writeJSON(w, http.StatusOK, controllersResponse{Controllers: cs, AdminPasswordAvailable: avail, ConsoleCASHA256: s.caSHA256})
	return nil
}

// versionState situates the packages a controller reports against the
// console version: the worst of them (outdated, then ahead), empty when
// none can be compared.
func versionState(console string, f dcproto.Facts) string {
	rank := map[string]int{"": 0, "current": 1, "ahead": 2, "outdated": 3}
	state := ""
	for _, v := range []string{f.Companion, f.Console} {
		if st := updates.Compare(console, v); rank[st] > rank[state] {
			state = st
		}
	}
	return state
}

func (s *Server) controllerEnrollment(w http.ResponseWriter, r *http.Request) error {
	tok, exp, err := s.dc.CreateEnrollToken(r.Context(), r.PathValue("id"))
	if err != nil {
		return dcError(err)
	}
	body := map[string]any{"token": tok, "expires_at": exp, "url": s.cfg.HTTP.PublicURL}
	if pin := s.pinFor(r.Context(), s.cfg.HTTP.PublicURL); pin != "" {
		body["ca_sha256"] = pin
	}
	writeJSON(w, http.StatusOK, body)
	return nil
}

func (s *Server) addController(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Hostname string `json:"hostname"`
		Address  string `json:"address"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	c, err := s.dc.AddReplica(r.Context(), req.Hostname, req.Address)
	var fe org.FieldErrors
	if errors.As(err, &fe) {
		return fieldErrors(fe).err()
	}
	if err != nil {
		return dcError(err)
	}
	writeJSON(w, http.StatusCreated, c)
	return nil
}

func (s *Server) removeController(w http.ResponseWriter, r *http.Request) error {
	if err := s.dc.Remove(r.Context(), r.PathValue("id")); err != nil {
		return dcError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) installController(w http.ResponseWriter, r *http.Request) error {
	if err := s.dc.Install(r.Context(), r.PathValue("id")); err != nil {
		return dcError(err)
	}
	c, err := s.dc.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		return dcError(err)
	}
	writeJSON(w, http.StatusAccepted, c)
	return nil
}

func (s *Server) revealAdminPassword(w http.ResponseWriter, r *http.Request) error {
	pw, err := s.dc.TakeAdminPassword(r.Context())
	if err != nil {
		return dcError(err)
	}
	writeJSON(w, http.StatusOK, map[string]string{"user": "Administrator", "password": pw})
	return nil
}

// Companion endpoints.

type controllerKey struct{}

// rotateAdminPassword gives the domain Administrator a new password,
// shown once (not kept).
func (s *Server) rotateAdminPassword(w http.ResponseWriter, r *http.Request) error {
	pw, err := s.dc.RotateAdminPassword(r.Context())
	if err != nil {
		return dirError(err)
	}
	writeJSON(w, http.StatusOK, map[string]string{"user": dc.AdminAccount, "password": pw})
	return nil
}

func controllerFrom(ctx context.Context) dc.Controller {
	c, _ := ctx.Value(controllerKey{}).(dc.Controller)
	return c
}

// authenticateController resolves the companion's bearer secret.
func (s *Server) authenticateController(r *http.Request) (context.Context, error) {
	h := r.Header.Get("Authorization")
	secret, ok := strings.CutPrefix(h, "Bearer ")
	if !ok || secret == "" {
		return nil, errUnauthorized
	}
	c, err := s.dc.Authenticate(r.Context(), secret)
	if errors.Is(err, dc.ErrUnauthorized) {
		s.badToken(r, tokenController, secret)
	}
	if err != nil {
		return nil, dcError(err)
	}
	ctx := context.WithValue(r.Context(), controllerKey{}, c)
	return dc.CompanionContext(ctx, c.Hostname), nil
}

func (s *Server) dcEnroll(w http.ResponseWriter, r *http.Request) error {
	var req dcproto.EnrollRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	resp, err := s.dc.Enroll(r.Context(), req)
	if errors.Is(err, dc.ErrInvalidToken) {
		s.badToken(r, tokenControllerEnroll, req.Token)
	}
	if err != nil {
		return dcError(err)
	}
	if err := s.dc.AutoInstall(dc.CompanionContext(r.Context(), req.Hostname)); err != nil {
		s.log.Warn("automatic controller installation", "err", err)
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

func (s *Server) dcPoll(w http.ResponseWriter, r *http.Request) error {
	job, err := s.dc.Poll(r.Context(), controllerFrom(r.Context()))
	if err != nil {
		return err
	}
	if job == nil {
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	writeJSON(w, http.StatusOK, job)
	return nil
}

func (s *Server) dcJobResult(w http.ResponseWriter, r *http.Request) error {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return errNotFound
	}
	var res dcproto.JobResult
	if err := decodeJSON(r, &res); err != nil {
		return err
	}
	if err := s.dc.Result(r.Context(), controllerFrom(r.Context()), id, res); err != nil {
		return dcError(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) dcHeartbeat(w http.ResponseWriter, r *http.Request) error {
	var h dcproto.Health
	if err := decodeJSON(r, &h); err != nil {
		return err
	}
	if h.CheckedAt.After(time.Now().Add(5 * time.Minute)) {
		h.CheckedAt = time.Now()
	}
	c := controllerFrom(r.Context())
	if err := s.dc.Heartbeat(r.Context(), c, h); err != nil {
		return err
	}
	if err := s.dc.NoteAddress(r.Context(), c, companionIP(r)); err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// dcPolicy returns what the companion applies on its controller: the sudo
// rules for all servers, with the NetBIOS name winbind prefixes to groups,
// the LAPS exchange for root's password, RADIUS, TACACS+ and PKINIT.
func (s *Server) dcPolicy(w http.ResponseWriter, r *http.Request) error {
	o, err := org.Get(r.Context(), s.pool)
	if err != nil {
		return fmt.Errorf("load organization: %w", err)
	}
	// Companions before 0.5.2 send no body.
	var req dcproto.PolicyRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			return err
		}
	}
	p := dcproto.Policy{NetBIOS: o.NetBIOSName, Sudo: []dcproto.SudoGrant{}}
	if s.devices != nil {
		c := controllerFrom(r.Context())
		if p.LAPS, p.LAPSAck, err = s.devices.SyncControllerLAPS(r.Context(), c.ID, c.Hostname, req.Features, req.LAPS); err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
		grants, err := s.devices.ControllerSudo(r.Context())
		if err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
		for _, g := range grants {
			p.Sudo = append(p.Sudo, dcproto.SudoGrant{Group: g.Group, NoPassword: g.NoPassword})
		}
	}
	if s.radius != nil {
		c := controllerFrom(r.Context())
		rc := radius.Controller{ID: c.ID, Hostname: c.Hostname}
		if p.RADIUS, err = s.radius.Sync(r.Context(), rc, o.ADDomain, req.Features, req.RADIUS); err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
		if p.TACACS, err = s.radius.SyncTACACS(r.Context(), rc, o.ADDomain, req.Features, req.TACACS); err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
	}
	if s.smartcard != nil {
		c := controllerFrom(r.Context())
		sc := smartcard.Controller{ID: c.ID, Hostname: c.Hostname}
		if p.SmartCard, err = s.smartcard.Sync(r.Context(), sc, o.ADDomain, req.Features, req.SmartCard); err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
	}
	if s.backup != nil {
		c := controllerFrom(r.Context())
		if p.Backup, err = s.backup.SyncController(r.Context(), c.ID, c.Hostname, req.Features); err != nil {
			return err //nolint:wrapcheck // already wrapped.
		}
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

// companionIP is the address a companion reaches the console from: the
// client address (behind a trusted proxy, the forwarded one), or the TCP
// peer when that is the loopback (a companion going through its own
// replica console, which relays from the replica's address).
func companionIP(r *http.Request) string {
	ip := clientIP(r.Context())
	if a, err := netip.ParseAddr(ip); err == nil && !a.IsLoopback() {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
