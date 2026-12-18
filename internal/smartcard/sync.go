package smartcard

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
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

// published returns what the controllers apply: the settings, the
// authority and the CRL; nil settings when smart cards are off.
func (s *Service) published(ctx context.Context) (*Settings, *x509.Certificate, []byte, error) {
	st, ca, err := readSettings(ctx, s.pool)
	if err != nil || !st.Enabled || ca == nil {
		return nil, nil, nil, err
	}
	crl, err := s.CRL(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	return &st, ca, crl, nil
}

func revisionOf(ca *x509.Certificate, crl []byte) string {
	h := sha256.New()
	h.Write(ca.Raw)
	h.Write(crl)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// revision is what an up-to-date companion reports ("" when off).
func (s *Service) revision(ctx context.Context) (string, error) {
	_, ca, crl, err := s.published(ctx)
	if err != nil || ca == nil {
		return "", err
	}
	return revisionOf(ca, crl), nil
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
	st, ca, crl, err := s.published(ctx)
	if err != nil || st == nil {
		return nil, err
	}
	p := &dcproto.SmartCard{Revision: revisionOf(ca, crl), CA: st.CA, CRL: crl}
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
