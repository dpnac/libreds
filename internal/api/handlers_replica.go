package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/auth"
	"github.com/dpnac/libreds/internal/dcproto"
	"github.com/dpnac/libreds/internal/org"
	"github.com/dpnac/libreds/internal/rbac"
	"github.com/dpnac/libreds/internal/replica"
)

// PrimaryCAFile is where a replica keeps the primary console's pinned
// certificate, under the data directory.
const PrimaryCAFile = "primary-ca.crt"

// --- On the primary: a replica's console joins. ---

type joinRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Code     string `json:"code"`
	Hostname string `json:"hostname"`
	Address  string `json:"address"`
}

type joinResponse struct {
	ControllerID string `json:"controller_id"`
	Hostname     string `json:"hostname"`
	Token        string `json:"token"`
	Organization string `json:"organization"`
}

// joinController registers the replica a LibreDS console joins from. The
// caller proves it acts for an administrator allowed to manage the
// controllers: password and second factor, in one request. The session
// opened for that is closed before answering.
func (s *Server) joinController(w http.ResponseWriter, r *http.Request) error {
	var req joinRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	fe := fieldErrors{}
	for k, v := range map[string]string{"username": req.Username, "password": req.Password, "code": req.Code, "hostname": req.Hostname, "address": req.Address} {
		if strings.TrimSpace(v) == "" {
			fe[k] = "required"
		}
	}
	if len(fe) > 0 {
		return fe.err()
	}
	ctx := r.Context()
	_, sess, err := s.auth.Login(ctx, req.Username, req.Password)
	if errors.Is(err, auth.ErrInvalidCredentials) {
		return errorf(http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
	}
	if err != nil {
		return err
	}
	acc, err := auth.GetAccount(ctx, s.pool, sess.AccountID)
	if err != nil {
		return err
	}
	defer func() {
		if err := s.auth.Logout(context.WithoutCancel(ctx), sess, acc); err != nil {
			s.log.Warn("join: session not closed", "err", err)
		}
	}()
	if sess.Stage != auth.StageMFA {
		// No second factor yet, or a password to change first: finish
		// signing in on the primary's console.
		return errorf(http.StatusForbidden, "account_not_ready", "sign in to the primary's console first to finish setting up this account")
	}
	if _, _, err := s.auth.VerifyMFA(ctx, sess, req.Code); err != nil {
		if errors.Is(err, auth.ErrInvalidCode) {
			return errorf(http.StatusUnauthorized, "invalid_code", "invalid verification code")
		}
		if errors.Is(err, auth.ErrTooManyCodes) {
			return errTooManyCodes
		}
		return err
	}
	perms, err := rbac.AccountPermissions(ctx, s.pool, acc.ID)
	if err != nil {
		return err
	}
	if !perms.Has(rbac.SettingsWrite) {
		return forbidden(string(rbac.SettingsWrite))
	}
	actor := audit.ActorFrom(ctx)
	actor.ID, actor.Name = acc.ID, acc.Username
	ctx = audit.WithActor(ctx, actor)
	c, tok, err := s.dc.Join(ctx, req.Hostname, req.Address)
	var ofe org.FieldErrors
	if errors.As(err, &ofe) {
		return fieldErrors(ofe).err()
	}
	if err != nil {
		return dcError(err)
	}
	s.relays.Store(nil) // reload: this replica now relays here
	o, err := org.Get(ctx, s.pool)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	writeJSON(w, http.StatusCreated, joinResponse{ControllerID: c.ID, Hostname: c.Hostname, Token: tok, Organization: o.Name})
	return nil
}

// relaySet caches the addresses of the replicas relaying the API here.
type relaySet struct {
	addrs  map[netip.Addr]bool
	loaded time.Time
}

// isRelay reports whether a is a replica whose console relays the API
// here (its X-Forwarded-For is then trusted).
func (s *Server) isRelay(ctx context.Context, a netip.Addr) bool {
	rs := s.relays.Load()
	if rs == nil || time.Since(rs.loaded) > time.Minute {
		list, err := s.dc.RelayAddresses(ctx)
		if err != nil {
			s.log.Warn("replica relays", "err", err)
			return rs != nil && rs.addrs[a.Unmap()]
		}
		rs = &relaySet{addrs: map[netip.Addr]bool{}, loaded: time.Now()}
		for _, l := range list {
			if p, err := netip.ParseAddr(l); err == nil {
				rs.addrs[p.Unmap()] = true
			}
		}
		s.relays.Store(rs)
	}
	return rs.addrs[a.Unmap()]
}

// --- On the replica: its setup wizard joins the primary. ---

type probeRequest struct {
	Token   string `json:"token"`
	Primary string `json:"primary"`
}

func (s *Server) probeError(err error) error {
	if errors.Is(err, replica.ErrInvalidAddress) {
		return fieldErrors{"primary": "invalid"}.err()
	}
	s.log.Warn("replica setup: primary unreachable", "err", err)
	return errorf(http.StatusBadGateway, "primary_unreachable", "the primary's console cannot be reached")
}

// probePrimary shows the certificate the primary presents, for the
// administrator to compare with the fingerprint its console displays.
func (s *Server) probePrimary(w http.ResponseWriter, r *http.Request) error {
	var req probeRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if err := s.auth.CheckSetupToken(r.Context(), s.cfg.DataDir, req.Token); err != nil {
		return s.setupTokenError(r, err)
	}
	p, err := replica.ProbePrimary(r.Context(), req.Primary)
	if err != nil {
		return s.probeError(err)
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

type replicaSetupRequest struct {
	Token    string `json:"token"`
	Primary  string `json:"primary"`
	CASHA256 string `json:"ca_sha256"`
	joinRequest
}

// setupReplica makes this instance the console of a replica controller:
// it joins the primary with an administrator's credentials, leaves the
// one-time enrollment for the local companion, then relays the API to
// the primary.
func (s *Server) setupReplica(w http.ResponseWriter, r *http.Request) error {
	var req replicaSetupRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	if err := s.auth.CheckSetupToken(ctx, s.cfg.DataDir, req.Token); err != nil {
		return s.setupTokenError(r, err)
	}
	p, err := replica.Pin(ctx, req.Primary, req.CASHA256)
	if errors.Is(err, replica.ErrFingerprint) {
		return errorf(http.StatusConflict, "fingerprint_mismatch", "the primary presents another certificate than the one confirmed")
	}
	if err != nil {
		return s.probeError(err)
	}
	joined, err := s.callJoin(ctx, p, req.joinRequest)
	if err != nil {
		return err
	}

	caPath := filepath.Join(s.cfg.DataDir, PrimaryCAFile)
	if err := os.WriteFile(caPath, []byte(p.CAPEM()), 0o644); err != nil { //nolint:gosec // a public certificate.
		return fmt.Errorf("write %s: %w", caPath, err)
	}
	le, err := json.Marshal(dcproto.LocalEnrollment{URL: p.URL, Token: joined.Token, CAFile: caPath})
	if err != nil {
		return fmt.Errorf("marshal local enrollment: %w", err)
	}
	lePath := filepath.Join(s.cfg.DataDir, dcproto.LocalEnrollmentFile)
	// One-time token for the local companion (root), which deletes it.
	if err := os.WriteFile(lePath, le, 0o640); err != nil { //nolint:gosec // see above.
		return fmt.Errorf("write %s: %w", lePath, err)
	}
	if err := replica.Save(ctx, s.pool, p.URL, p.CAPEM()); err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if err := auth.RemoveSetupToken(s.cfg.DataDir); err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if err := audit.Record(ctx, s.pool, audit.Entry{
		Action: "setup.replica", TargetType: "domain_controller", TargetID: joined.ControllerID, TargetName: joined.Hostname,
		Details: map[string]string{"primary": p.URL, "ca_sha256": p.CASHA256, "username": auth.NormalizeUsername(req.Username)},
	}); err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	if err := s.setReplica(&replica.Mode{PrimaryURL: p.URL, CAPEM: p.CAPEM(), JoinedAt: time.Now()}); err != nil {
		return err
	}
	s.log.Info("replica console: joined the primary", "primary", p.URL, "hostname", joined.Hostname)
	writeJSON(w, http.StatusCreated, map[string]string{
		"primary_url": p.URL, "organization": joined.Organization, "controller_id": joined.ControllerID,
	})
	return nil
}

// callJoin sends the join request to the primary over the pinned
// connection. Its API errors are passed on as they are.
func (s *Server) callJoin(ctx context.Context, p replica.Probe, req joinRequest) (joinResponse, error) {
	c, err := replica.Client(p.CAPEM(), 30*time.Second)
	if err != nil {
		return joinResponse{}, err //nolint:wrapcheck // already wrapped.
	}
	body, err := json.Marshal(req) //nolint:gosec // the credentials are meant for the primary, over the pinned TLS connection.
	if err != nil {
		return joinResponse{}, fmt.Errorf("marshal join request: %w", err)
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, p.URL+apiPrefix+"/controllers/join", bytes.NewReader(body))
	if err != nil {
		return joinResponse{}, fmt.Errorf("join request: %w", err)
	}
	hr.Header.Set("Content-Type", "application/json")
	res, err := c.Do(hr)
	if err != nil {
		return joinResponse{}, s.probeError(err)
	}
	defer res.Body.Close() //nolint:errcheck // read-only.
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBodyBytes))
	if err != nil {
		return joinResponse{}, s.probeError(err)
	}
	if res.StatusCode != http.StatusCreated {
		var e struct {
			Error *Error `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error != nil && e.Error.Code != "" && res.StatusCode < 500 {
			e.Error.Status = res.StatusCode
			return joinResponse{}, e.Error
		}
		s.log.Warn("replica setup: the primary refused the join", "status", res.StatusCode)
		return joinResponse{}, errorf(http.StatusBadGateway, "primary_error", "the primary could not register this controller (HTTP %d)", res.StatusCode)
	}
	var out joinResponse
	if err := json.Unmarshal(data, &out); err != nil || out.Token == "" {
		return joinResponse{}, errorf(http.StatusBadGateway, "primary_error", "unexpected answer from the primary")
	}
	return out, nil
}

// setReplica switches this console to relaying the API to the primary.
func (s *Server) setReplica(m *replica.Mode) error {
	h, err := replica.Relay(m, func(r *http.Request) string { return clientIP(r.Context()) },
		func(w http.ResponseWriter, r *http.Request, err error) {
			s.log.Warn("relay to the primary failed", "path", r.URL.Path, "err", err)
			writeError(w, r, s.log, errorf(http.StatusBadGateway, "primary_unreachable", "the primary's console cannot be reached"))
		})
	if err != nil {
		return err //nolint:wrapcheck // already wrapped.
	}
	s.relay.Store(&h)
	return nil
}

// relayed reports whether a request goes to the primary: every API
// call but this instance's own health and API description.
func relayed(path string) bool {
	return strings.HasPrefix(path, "/api/") && path != apiPrefix+"/health" && path != "/api/openapi.yaml"
}
