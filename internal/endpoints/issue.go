package endpoints

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/acme"

	"github.com/dpnac/libreds/internal/audit"
)

// Let's Encrypt directories.
const (
	LetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// issueTimeout bounds one issuance.
const issueTimeout = 10 * time.Minute

// Issue obtains a new certificate for an endpoint and stores it. The
// outcome is recorded on the endpoint and in the audit log.
func (s *Service) Issue(ctx context.Context, id string) error {
	ctx = audit.WithActor(ctx, audit.System)
	e, err := s.get(ctx, s.pool, id)
	if errors.Is(err, ErrNotFound) {
		return nil // deleted meanwhile
	}
	if err != nil {
		return err
	}
	st, err := s.GetSettings(ctx)
	if err != nil {
		return err
	}
	if _, err := s.pool.Exec(ctx, `UPDATE endpoints SET status = 'issuing', updated_at = now() WHERE id = $1`, id); err != nil {
		return fmt.Errorf("mark endpoint issuing: %w", err)
	}
	ictx, cancel := context.WithTimeout(ctx, issueTimeout)
	defer cancel()
	var (
		certPEM, keyPEM []byte
		notAfter        time.Time
		ierr            error
	)
	staging := false
	switch e.Issuer {
	case IssuerInternal:
		if s.InternalCA == nil {
			ierr = ErrNoInternalCA
			break
		}
		var c, k string
		c, k, notAfter, ierr = s.InternalCA(e.Hostname)
		certPEM, keyPEM = []byte(c), []byte(k)
	case IssuerSelf:
		certPEM, keyPEM, notAfter, ierr = selfSigned(e.Hostname, time.Now())
	default:
		staging = st.Staging
		certPEM, keyPEM, notAfter, ierr = s.obtain(ictx, st, e.Hostname)
	}
	details := map[string]any{"issuer": e.Issuer}
	if e.Issuer == IssuerACME {
		details["staging"], details["directory"] = st.Staging, st.DirectoryURL
	}

	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if ierr != nil {
			msg := ierr.Error()
			if len(msg) > 1024 {
				msg = msg[:1024] + "…"
			}
			if _, err := tx.Exec(ctx, `
UPDATE endpoints SET status = 'failed', last_error = $2, updated_at = now() WHERE id = $1`, id, msg); err != nil {
				return fmt.Errorf("record issuance failure: %w", err)
			}
			return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
				Action: "endpoint.issue", TargetType: "endpoint", TargetID: id, TargetName: e.Hostname,
				Outcome: audit.Failure, Details: map[string]any{"error": msg, "issuer": e.Issuer},
			})
		}
		sealed, err := s.box.Seal(keyPEM, keyAD(id))
		if err != nil {
			return fmt.Errorf("seal certificate key: %w", err)
		}
		tag, err := tx.Exec(ctx, `
UPDATE endpoints SET status = 'valid', last_error = '', cert_pem = $2, key_pem = $3, staging = $4,
  issued_at = now(), not_after = $5, updated_at = now() WHERE id = $1`, id, string(certPEM), sealed, staging, notAfter)
		if err != nil {
			return fmt.Errorf("store certificate: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return nil // deleted meanwhile
		}
		if err := bumpGeneration(ctx, tx); err != nil {
			return err
		}
		details["not_after"] = notAfter
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "endpoint.issue", TargetType: "endpoint", TargetID: id, TargetName: e.Hostname,
			Details: details,
		})
	})
	if err != nil {
		return err //nolint:wrapcheck // wrapped in the callback.
	}
	if ierr != nil {
		s.log.Warn("certificate not issued", "hostname", e.Hostname, "err", ierr)
		return ierr
	}
	s.log.Info("certificate issued", "hostname", e.Hostname, "not_after", notAfter)
	s.syncLocal(ctx)
	return nil
}

// accountKey returns the ACME account key, created on first use.
func (s *Service) accountKey(ctx context.Context, st Settings) (*ecdsa.PrivateKey, error) {
	if len(st.accountKey) == 0 {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ACME account key: %w", err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, fmt.Errorf("encode ACME account key: %w", err)
		}
		sealed, err := s.box.Seal(der, []byte(adAccountKey))
		if err != nil {
			return nil, fmt.Errorf("seal ACME account key: %w", err)
		}
		// Another worker may have stored one first: keep it.
		if _, err := s.pool.Exec(ctx, `UPDATE acme_settings SET account_key = $1 WHERE account_key IS NULL`, sealed); err != nil {
			return nil, fmt.Errorf("store ACME account key: %w", err)
		}
		if st, err = s.GetSettings(ctx); err != nil {
			return nil, err
		}
	}
	der, err := s.box.Open(st.accountKey, []byte(adAccountKey))
	if err != nil {
		return nil, fmt.Errorf("open ACME account key: %w", err)
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse ACME account key: %w", err)
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("ACME account key: ECDSA expected")
	}
	return ek, nil
}

// obtain runs an ACME order for hostname, validated over DNS-01. It
// returns the chain and the key (PEM) and the expiry.
func (s *Service) obtain(ctx context.Context, st Settings, hostname string) (certPEM, keyPEM []byte, notAfter time.Time, err error) {
	key, err := s.accountKey(ctx, st)
	if err != nil {
		return nil, nil, notAfter, err
	}
	client := &acme.Client{Key: key, DirectoryURL: st.DirectoryURL, HTTPClient: s.HTTPClient, UserAgent: "libreds"}
	if _, err := client.Register(ctx, &acme.Account{Contact: []string{"mailto:" + st.Email}}, acme.AcceptTOS); err != nil &&
		!errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, nil, notAfter, fmt.Errorf("ACME account: %w", err)
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(hostname))
	if err != nil {
		return nil, nil, notAfter, fmt.Errorf("ACME order: %w", err)
	}
	var published []Route
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		for _, r := range published {
			if err := r.client.DeleteTXT(cctx, r.Zone, r.Target); err != nil {
				s.log.Warn("challenge record not removed", "name", r.Target, "provider", r.ProviderName, "err", err)
			}
		}
	}()
	for _, u := range order.AuthzURLs {
		z, err := client.GetAuthorization(ctx, u)
		if err != nil {
			return nil, nil, notAfter, fmt.Errorf("ACME authorization: %w", err)
		}
		if z.Status == acme.StatusValid {
			continue
		}
		i := slices.IndexFunc(z.Challenges, func(c *acme.Challenge) bool { return c.Type == "dns-01" })
		if i < 0 {
			return nil, nil, notAfter, errors.New("the ACME authority offers no DNS-01 challenge")
		}
		chal := z.Challenges[i]
		value, err := client.DNS01ChallengeRecord(chal.Token)
		if err != nil {
			return nil, nil, notAfter, fmt.Errorf("DNS-01 record: %w", err)
		}
		r, err := s.Route(ctx, z.Identifier.Value)
		if err != nil {
			return nil, nil, notAfter, err
		}
		if err := r.client.SetTXT(ctx, r.Zone, r.Target, value); err != nil {
			return nil, nil, notAfter, fmt.Errorf("publish %s (%s): %w", strings.TrimSuffix(r.Target, "."), r.ProviderName, err)
		}
		published = append(published, r)
		if err := s.WaitTXT(ctx, r.Zone, r.Target, value); err != nil {
			return nil, nil, notAfter, err
		}
		if _, err := client.Accept(ctx, chal); err != nil {
			return nil, nil, notAfter, fmt.Errorf("ACME challenge: %w", err)
		}
		if _, err := client.WaitAuthorization(ctx, z.URI); err != nil {
			return nil, nil, notAfter, fmt.Errorf("DNS-01 validation of %s: %w", hostname, err)
		}
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return nil, nil, notAfter, fmt.Errorf("ACME order: %w", err)
	}
	ck, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, notAfter, fmt.Errorf("generate certificate key: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{hostname}}, ck)
	if err != nil {
		return nil, nil, notAfter, fmt.Errorf("certificate request: %w", err)
	}
	ders, _, err := client.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return nil, nil, notAfter, fmt.Errorf("ACME finalize: %w", err)
	}
	if len(ders) == 0 {
		return nil, nil, notAfter, errors.New("the ACME authority returned no certificate")
	}
	leaf, err := x509.ParseCertificate(ders[0])
	if err != nil {
		return nil, nil, notAfter, fmt.Errorf("parse certificate: %w", err)
	}
	if err := leaf.VerifyHostname(hostname); err != nil {
		return nil, nil, notAfter, fmt.Errorf("certificate: %w", err)
	}
	for _, der := range ders {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(ck)
	if err != nil {
		return nil, nil, notAfter, fmt.Errorf("encode certificate key: %w", err)
	}
	return certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), leaf.NotAfter, nil
}

// propagation bounds the wait for the challenge record.
const propagation = 3 * time.Minute

// waitAuthoritative waits until the zone's name servers that answer all
// serve the challenge value. When they cannot be found or reached, it
// waits a little and lets the authority try.
func waitAuthoritative(ctx context.Context, zone, fqdn, value string) error {
	nss, err := net.DefaultResolver.LookupNS(ctx, zone)
	if err != nil || len(nss) == 0 {
		return sleep(ctx, 30*time.Second)
	}
	start := time.Now()
	for {
		answered, missing := 0, ""
		for _, ns := range nss {
			ok, reached := servesTXT(ctx, ns.Host, fqdn, value)
			if !reached {
				continue
			}
			answered++
			if !ok {
				missing = strings.TrimSuffix(ns.Host, ".")
			}
		}
		if answered > 0 && missing == "" {
			return nil
		}
		if answered == 0 && time.Since(start) > 30*time.Second {
			return nil // no server reachable from here: let the authority check
		}
		if time.Since(start) > propagation {
			return fmt.Errorf("the record %s is still not served by %s after %s: check the DNS provider (zone %s)",
				strings.TrimSuffix(fqdn, "."), missing, propagation, strings.TrimSuffix(zone, "."))
		}
		if err := sleep(ctx, 5*time.Second); err != nil {
			return err
		}
	}
}

// servesTXT asks name server ns for the TXT records of fqdn.
func servesTXT(ctx context.Context, ns, fqdn, value string) (found, reached bool) {
	addrs, err := net.DefaultResolver.LookupHost(ctx, ns)
	if err != nil || len(addrs) == 0 {
		return false, false
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, net.JoinHostPort(addrs[0], "53"))
	}}
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	txts, err := r.LookupTXT(qctx, strings.TrimSuffix(fqdn, ".")+".")
	var dnsErr *net.DNSError
	if err != nil && (!errors.As(err, &dnsErr) || !dnsErr.IsNotFound) {
		return false, false
	}
	return slices.Contains(txts, value), true
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err() //nolint:wrapcheck // context error.
	case <-t.C:
		return nil
	}
}

// selfSignedValidity is the life of a self-signed certificate.
const selfSignedValidity = 365 * 24 * time.Hour

// selfSigned returns a self-signed certificate for hostname.
func selfSigned(hostname string, now time.Time) (certPEM, keyPEM []byte, notAfter time.Time, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, notAfter, fmt.Errorf("generate key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, notAfter, fmt.Errorf("serial number: %w", err)
	}
	notAfter = now.Add(selfSignedValidity).UTC().Truncate(time.Second)
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hostname, Organization: []string{"LibreDS"}},
		DNSNames:              []string{hostname},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return nil, nil, notAfter, fmt.Errorf("self-sign certificate: %w", err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, nil, notAfter, fmt.Errorf("encode key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), notAfter, nil
}
