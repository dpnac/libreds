package endpoints

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/db"
	"github.com/dpnac/libreds/internal/pubcert"
)

// DNSProvider is a configured DNS provider (its secrets stay sealed).
type DNSProvider struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Kind   string            `json:"kind"`
	Config map[string]string `json:"config"`
	// Zones restricts the provider to these zones; empty: those its API
	// lists.
	Zones []string `json:"zones"`
	// SecretsSet names the secret settings that are stored.
	SecretsSet []string  `json:"secrets_set"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`

	secrets []byte
}

// AuditView is the provider as recorded in audit (never a secret).
func (p DNSProvider) AuditView() map[string]any {
	return map[string]any{"name": p.Name, "kind": p.Kind, "config": p.Config, "zones": p.Zones, "secrets_set": p.SecretsSet}
}

// ProviderInput creates or changes a provider. Secrets left empty keep the
// stored ones.
type ProviderInput struct {
	Name    string
	Kind    string
	Config  map[string]string
	Secrets map[string]string
	Zones   []string
}

func providerAD(id string) []byte { return []byte("dns_providers:secrets:" + id) }

const providerColumns = `id, name, kind, config, zones, secrets, created_at, updated_at`

func (s *Service) scanProvider(r pgx.Row) (DNSProvider, error) {
	var p DNSProvider
	var cfg []byte
	err := r.Scan(&p.ID, &p.Name, &p.Kind, &cfg, &p.Zones, &p.secrets, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrProviderNotFound
	}
	if err != nil {
		return p, fmt.Errorf("scan DNS provider: %w", err)
	}
	p.Config = map[string]string{}
	_ = json.Unmarshal(cfg, &p.Config)
	if p.Zones == nil {
		p.Zones = []string{}
	}
	sec, err := s.openSecrets(p)
	if err != nil {
		return p, err
	}
	p.SecretsSet = []string{}
	for k, v := range sec {
		if v != "" {
			p.SecretsSet = append(p.SecretsSet, k)
		}
	}
	sort.Strings(p.SecretsSet)
	return p, nil
}

func (s *Service) openSecrets(p DNSProvider) (map[string]string, error) {
	out := map[string]string{}
	if len(p.secrets) == 0 {
		return out, nil
	}
	b, err := s.box.Open(p.secrets, providerAD(p.ID))
	if err != nil {
		return nil, fmt.Errorf("open DNS provider secrets: %w", err)
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("decode DNS provider secrets: %w", err)
	}
	return out, nil
}

// ListProviders returns the DNS providers by name.
func (s *Service) ListProviders(ctx context.Context) ([]DNSProvider, error) {
	return s.listProviders(ctx, s.pool)
}

func (s *Service) listProviders(ctx context.Context, q db.Querier) ([]DNSProvider, error) {
	rows, err := q.Query(ctx, `SELECT `+providerColumns+` FROM dns_providers ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list DNS providers: %w", err)
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DNSProvider, error) { return s.scanProvider(r) }) //nolint:wrapcheck // wrapped by scanProvider.
}

func (s *Service) getProvider(ctx context.Context, q db.Querier, id string) (DNSProvider, error) {
	if !validUUID(id) {
		return DNSProvider{}, ErrProviderNotFound
	}
	return s.scanProvider(q.QueryRow(ctx, `SELECT `+providerColumns+` FROM dns_providers WHERE id = $1`, id))
}

// normalize checks the input against its kind. stored holds the secrets
// already saved (update). It returns the config and secrets to store.
func (s *Service) normalize(in *ProviderInput, stored, storedCfg map[string]string) (cfg, secrets map[string]string, err error) {
	fe := FieldErrors{}
	in.Name = strings.TrimSpace(in.Name)
	switch {
	case in.Name == "":
		fe["name"] = "required"
	case len(in.Name) > 64:
		fe["name"] = "invalid"
	}
	k, ok := kindByID(in.Kind)
	if !ok {
		fe["kind"] = "invalid"
		return nil, nil, fe
	}
	zones := []string{}
	for _, z := range in.Zones {
		z = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(z)), ".")
		if z == "" {
			continue
		}
		if !pubcert.ValidHostname(z) {
			fe["zones"] = "invalid"
			continue
		}
		if !slices.Contains(zones, z+".") {
			zones = append(zones, z+".")
		}
	}
	if k.ZonesRequired && len(zones) == 0 && fe["zones"] == "" {
		fe["zones"] = "required"
	}
	in.Zones = zones
	cfg, secrets = map[string]string{}, map[string]string{}
	values := map[string]string{}
	for _, f := range k.Fields {
		if f.Secret {
			v := strings.TrimSpace(in.Secrets[f.Name])
			if v == "" {
				v = stored[f.Name]
			}
			if v != "" {
				secrets[f.Name] = v
			}
			values[f.Name] = v
			continue
		}
		v := strings.TrimSpace(in.Config[f.Name])
		if v == "" {
			v = f.Default
		}
		if v != "" {
			cfg[f.Name] = v
		}
		values[f.Name] = v
	}
	moved := false
	for _, f := range k.Fields {
		if !f.Destination || values[f.Name] == "" {
			continue
		}
		if !secureDestination(values[f.Name]) {
			fe[f.Name] = "https_required"
		}
		if storedCfg != nil && strings.TrimRight(values[f.Name], "/") != strings.TrimRight(storedCfg[f.Name], "/") {
			moved = true
		}
	}
	if moved {
		// A new address: the stored secrets are not sent there.
		for _, f := range k.Fields {
			if f.Secret && strings.TrimSpace(in.Secrets[f.Name]) == "" && stored[f.Name] != "" {
				fe[f.Name] = "required_again"
			}
		}
	}
	if _, err := s.Build(in.Kind, values); err != nil {
		var bfe FieldErrors
		if !errors.As(err, &bfe) {
			return nil, nil, err
		}
		for f, c := range bfe {
			fe[f] = c
		}
	}
	if len(fe) > 0 {
		return nil, nil, fe
	}
	return cfg, secrets, nil
}

func (s *Service) sealSecrets(id string, secrets map[string]string) ([]byte, error) {
	b, err := json.Marshal(secrets)
	if err != nil {
		return nil, fmt.Errorf("encode DNS provider secrets: %w", err)
	}
	sealed, err := s.box.Seal(b, providerAD(id))
	if err != nil {
		return nil, fmt.Errorf("seal DNS provider secrets: %w", err)
	}
	return sealed, nil
}

func nameTaken(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// CreateProvider adds a DNS provider.
func (s *Service) CreateProvider(ctx context.Context, in ProviderInput) (DNSProvider, error) {
	cfg, secrets, err := s.normalize(&in, nil, nil)
	if err != nil {
		return DNSProvider{}, err
	}
	var out DNSProvider
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id string
		cj, _ := json.Marshal(cfg)
		err := tx.QueryRow(ctx, `INSERT INTO dns_providers (name, kind, config, zones) VALUES ($1, $2, $3, $4) RETURNING id`,
			in.Name, in.Kind, cj, in.Zones).Scan(&id)
		if nameTaken(err) {
			return FieldErrors{"name": "taken"}
		}
		if err != nil {
			return fmt.Errorf("create DNS provider: %w", err)
		}
		sealed, err := s.sealSecrets(id, secrets)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE dns_providers SET secrets = $2 WHERE id = $1`, id, sealed); err != nil {
			return fmt.Errorf("store DNS provider secrets: %w", err)
		}
		if out, err = s.getProvider(ctx, tx, id); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "dns_provider.create", TargetType: "dns_provider", TargetID: id, TargetName: out.Name, After: out.AuditView(),
		})
	})
	return out, err //nolint:wrapcheck // wrapped in the callback.
}

// UpdateProvider changes a DNS provider (its kind stays).
func (s *Service) UpdateProvider(ctx context.Context, id string, in ProviderInput) (DNSProvider, error) {
	var out DNSProvider
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := s.getProvider(ctx, tx, id)
		if err != nil {
			return err
		}
		stored, err := s.openSecrets(before)
		if err != nil {
			return err
		}
		in.Kind = before.Kind
		cfg, secrets, err := s.normalize(&in, stored, before.Config)
		if err != nil {
			return err
		}
		sealed, err := s.sealSecrets(id, secrets)
		if err != nil {
			return err
		}
		cj, _ := json.Marshal(cfg)
		_, err = tx.Exec(ctx, `
UPDATE dns_providers SET name = $2, config = $3, zones = $4, secrets = $5, updated_at = now() WHERE id = $1`,
			id, in.Name, cj, in.Zones, sealed)
		if nameTaken(err) {
			return FieldErrors{"name": "taken"}
		}
		if err != nil {
			return fmt.Errorf("update DNS provider: %w", err)
		}
		if out, err = s.getProvider(ctx, tx, id); err != nil {
			return err
		}
		changed := []string{}
		for k, v := range secrets {
			if stored[k] != v {
				changed = append(changed, k)
			}
		}
		sort.Strings(changed)
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "dns_provider.update", TargetType: "dns_provider", TargetID: id, TargetName: out.Name,
			Before: before.AuditView(), After: out.AuditView(), Details: map[string]any{"secrets_changed": changed},
		})
	})
	return out, err //nolint:wrapcheck // wrapped in the callback.
}

// DeleteProvider removes a DNS provider.
func (s *Service) DeleteProvider(ctx context.Context, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck // wrapped in the callback.
		p, err := s.getProvider(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM dns_providers WHERE id = $1`, id); err != nil {
			return fmt.Errorf("delete DNS provider: %w", err)
		}
		return audit.Record(ctx, tx, audit.Entry{ //nolint:wrapcheck // wrapped by audit.
			Action: "dns_provider.delete", TargetType: "dns_provider", TargetID: id, TargetName: p.Name, Before: p.AuditView(),
		})
	})
}

// provider builds the client of a stored provider.
func (s *Service) provider(p DNSProvider) (Provider, error) {
	sec, err := s.openSecrets(p)
	if err != nil {
		return nil, err
	}
	values := map[string]string{}
	for k, v := range p.Config {
		values[k] = v
	}
	for k, v := range sec {
		values[k] = v
	}
	return s.Build(p.Kind, values)
}

// zones returns the zones a provider serves: the restriction, or its API's.
func (s *Service) zones(ctx context.Context, p DNSProvider, client Provider) ([]string, error) {
	if len(p.Zones) > 0 {
		return p.Zones, nil
	}
	zs, err := client.Zones(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.Name, err)
	}
	return zs, nil
}

// CheckProvider calls a provider's API and returns the zones it serves.
func (s *Service) CheckProvider(ctx context.Context, id string) ([]string, error) {
	p, err := s.getProvider(ctx, s.pool, id)
	if err != nil {
		return nil, err
	}
	c, err := s.provider(p)
	if err != nil {
		return nil, err
	}
	zs, err := c.Zones(ctx)
	if err != nil {
		return nil, err //nolint:wrapcheck // the provider's error is explicit.
	}
	if len(p.Zones) > 0 { // RFC 2136, or a restriction
		return p.Zones, nil
	}
	return zs, nil
}

// Route is where a host name's challenge record is published.
type Route struct {
	// Challenge is _acme-challenge.<host name>; Target is where it leads
	// (itself, or the name a CNAME delegates it to).
	Challenge    string `json:"challenge"`
	Target       string `json:"target"`
	ProviderID   string `json:"provider_id"`
	ProviderName string `json:"provider"`
	Zone         string `json:"zone"`

	client Provider
}

// maxCNAME bounds the delegation chain followed.
const maxCNAME = 8

// Route finds the provider and zone for hostname's challenge record,
// following a CNAME delegation of _acme-challenge.<hostname>.
func (s *Service) Route(ctx context.Context, hostname string) (Route, error) {
	r := Route{Challenge: canonical("_acme-challenge." + hostname)}
	r.Target = r.Challenge
	for range maxCNAME {
		next, err := s.LookupCNAME(ctx, r.Target)
		if err != nil || next == "" || canonical(next) == r.Target {
			break
		}
		r.Target = canonical(next)
	}
	ps, err := s.listProviders(ctx, s.pool)
	if err != nil {
		return r, err
	}
	if len(ps) == 0 {
		return r, ErrNotConfigured
	}
	var errs []error
	for _, p := range ps {
		c, err := s.provider(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.Name, err))
			continue
		}
		zs, err := s.zones(ctx, p, c)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if z := longestZone(zs, r.Target); z != "" && len(z) > len(r.Zone) {
			r.Zone, r.ProviderID, r.ProviderName, r.client = z, p.ID, p.Name, c
		}
	}
	if r.client == nil {
		errs = append([]error{fmt.Errorf("%s: %w", strings.TrimSuffix(r.Target, "."), ErrNoZone)}, errs...)
		return r, errors.Join(errs...)
	}
	return r, nil
}

// secureDestination accepts https://, and http:// on the loopback only (a
// DNS server on the console's host).
func secureDestination(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "http" && (u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback()))
}
