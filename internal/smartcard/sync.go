package smartcard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/dpnac/libreds/internal/agentproto"
	"github.com/dpnac/libreds/internal/dcproto"
)

// AgentPolicy is what the computers need for smart card logon (the
// authority and its CRL); nil when smart cards are off.
func (s *Service) AgentPolicy(ctx context.Context) (*agentproto.SmartCardPolicy, error) {
	st, ca, err := readSettings(ctx, s.pool)
	if err != nil || !st.Enabled || ca == nil {
		return nil, err
	}
	crl, err := s.CRL(ctx)
	if err != nil {
		return nil, err
	}
	return &agentproto.SmartCardPolicy{CA: st.CA, CRL: crl}, nil
}

// Controller is the controller asking for its policy.
type Controller struct {
	ID       string
	Hostname string
}

// ControllerFQDN is the name of a controller in the KDC certificate.
func ControllerFQDN(hostname, domain string) string {
	h := strings.ToLower(strings.TrimSuffix(hostname, "."))
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	if h != "" && !strings.Contains(h, ".") && d != "" {
		h += "." + d
	}
	return h
}

// Sync records what a companion reported and returns what its KDC needs
// for PKINIT, with a new KDC certificate when the one it uses must change.
// Nil when the companion does not handle smart cards or they are off.
func (s *Service) Sync(ctx context.Context, c Controller, domain string, features []string, rep *dcproto.SmartCardReport) (*dcproto.SmartCard, error) {
	if !slices.Contains(features, dcproto.FeatureSmartCard) {
		return nil, nil //nolint:nilnil // nothing to apply.
	}
	if rep != nil {
		if _, err := s.pool.Exec(ctx, `UPDATE smartcard_kdc SET revision = $2, error = $3, reported_at = now() WHERE controller_id = $1`,
			c.ID, clean(rep.Revision, 64), clean(rep.Error, 500)); err != nil {
			return nil, fmt.Errorf("record smart card report: %w", err)
		}
	}
	st, ca, err := readSettings(ctx, s.pool)
	if err != nil || !st.Enabled || ca == nil {
		return nil, err
	}
	crl, err := s.CRL(ctx)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(ca.Raw)
	h.Write(crl)
	p := &dcproto.SmartCard{Revision: hex.EncodeToString(h.Sum(nil))[:16], CA: st.CA, CRL: crl}
	if rep == nil || rep.CSR == "" {
		return p, nil
	}
	csr, err := ParseRequest([]byte(rep.CSR))
	if err != nil {
		slog.Warn("smart cards: bad KDC certificate request", "controller", c.Hostname, "err", err)
		return p, nil
	}
	fqdn := ControllerFQDN(c.Hostname, domain)
	if !KDCNeedsCertificate(rep.Certificate, ca, csr.PublicKey, fqdn, s.now()) {
		return p, nil
	}
	cert, _, err := s.KDCCertificate(ctx, c.ID, fqdn, domain, []byte(rep.CSR))
	if err != nil {
		// The rest of the policy (sudo, LAPS, RADIUS) still applies.
		slog.Warn("smart cards: KDC certificate not issued", "controller", c.Hostname, "err", err)
		return p, nil
	}
	p.Certificate = cert
	return p, nil
}
