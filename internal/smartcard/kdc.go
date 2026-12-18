package smartcard

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
)

// KDCCertificate signs the KDC certificate of a controller (PKINIT) for
// the key of its request; fqdn is the controller's name as LibreDS knows
// it, never one taken from the request. It returns the certificate and the
// authority (PEM).
func (s *Service) KDCCertificate(ctx context.Context, controllerID, fqdn, domain string, csrData []byte) (string, string, error) {
	csr, err := ParseRequest(csrData)
	if err != nil {
		return "", "", err
	}
	fqdn = strings.ToLower(strings.TrimSuffix(fqdn, "."))
	if fqdn == "" || !strings.HasSuffix(fqdn, "."+strings.ToLower(domain)) {
		return "", "", fmt.Errorf("%w: controller name %q", ErrBadRequest, fqdn)
	}
	var certPEM, caPEM string
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		ca, key, _, err := s.authority(ctx, tx, false)
		if err != nil {
			return err
		}
		tmpl, err := kdcTemplate(fqdn, domain, csr.PublicKey, s.now(), ca.NotAfter)
		if err != nil {
			return err
		}
		der, err := sign(tmpl, ca, csr.PublicKey, key)
		if err != nil {
			return err
		}
		var old string
		var oldAfter time.Time
		err = tx.QueryRow(ctx, `SELECT cert_serial, not_after FROM smartcard_kdc WHERE controller_id = $1`, controllerID).Scan(&old, &oldAfter)
		if err != nil && err != pgx.ErrNoRows { //nolint:errorlint // pgx returns the sentinel itself.
			return fmt.Errorf("read KDC certificate: %w", err)
		}
		if old != "" {
			if err := revokeSerial(ctx, tx, old, "", ReasonSuperseded, oldAfter); err != nil {
				return err
			}
		}
		serial := serialHex(tmpl.SerialNumber)
		if _, err := tx.Exec(ctx, `
INSERT INTO smartcard_kdc (controller_id, hostname, cert_serial, certificate, not_after) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (controller_id) DO UPDATE SET hostname = EXCLUDED.hostname, cert_serial = EXCLUDED.cert_serial,
    certificate = EXCLUDED.certificate, not_after = EXCLUDED.not_after, updated_at = now()`,
			controllerID, fqdn, serial, der, tmpl.NotAfter); err != nil {
			return fmt.Errorf("store KDC certificate: %w", err)
		}
		certPEM, caPEM = string(pemCert(der)), string(pemCert(ca.Raw))
		return audit.Record(ctx, tx, audit.Entry{Action: "smartcard.kdc_cert", TargetType: "controller", TargetID: controllerID, TargetName: fqdn,
			After: map[string]any{"serial": serial, "not_after": tmpl.NotAfter}})
	})
	if err != nil {
		return "", "", err //nolint:wrapcheck // wrapped inside.
	}
	return certPEM, caPEM, nil
}

// KDCNeedsCertificate reports whether a controller's KDC certificate
// (PEM) must be replaced: none, another key, another authority, another
// name, or less than KDCRenew left.
func KDCNeedsCertificate(certPEM string, ca *x509.Certificate, pub any, fqdn string, now time.Time) bool {
	c, err := parsePEMCert(certPEM)
	if err != nil || ca == nil {
		return true
	}
	if fqdn != "" && c.VerifyHostname(fqdn) != nil {
		return true
	}
	if c.CheckSignatureFrom(ca) != nil || now.Add(KDCRenew).After(c.NotAfter) {
		return true
	}
	a, err1 := x509.MarshalPKIXPublicKey(c.PublicKey)
	b, err2 := x509.MarshalPKIXPublicKey(pub)
	return err1 != nil || err2 != nil || string(a) != string(b)
}

// KDCStatus is the PKINIT state of a controller.
type KDCStatus struct {
	ControllerID string     `json:"controller_id"`
	Hostname     string     `json:"hostname"`
	NotAfter     time.Time  `json:"not_after"`
	Revision     string     `json:"revision"`
	Error        string     `json:"error,omitempty"`
	ReportedAt   *time.Time `json:"reported_at,omitempty"`
	UpdatedAt    time.Time  `json:"updated_at"`
	// Current: the KDC applied the current authority and CRL.
	Current bool `json:"current"`
}

// Controllers lists the controllers' KDC certificates and what their
// companions last reported.
func (s *Service) Controllers(ctx context.Context) ([]KDCStatus, error) {
	rows, err := s.pool.Query(ctx, `SELECT controller_id, hostname, not_after, revision, error, reported_at, updated_at FROM smartcard_kdc ORDER BY hostname`)
	if err != nil {
		return nil, fmt.Errorf("list KDC certificates: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (KDCStatus, error) {
		var k KDCStatus
		err := r.Scan(&k.ControllerID, &k.Hostname, &k.NotAfter, &k.Revision, &k.Error, &k.ReportedAt, &k.UpdatedAt)
		return k, err //nolint:wrapcheck // wrapped below.
	})
	if err != nil {
		return nil, fmt.Errorf("list KDC certificates: %w", err)
	}
	rev, err := s.revision(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Current = rev != "" && out[i].Revision == rev && out[i].Error == ""
	}
	return out, nil
}
