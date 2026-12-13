package dirsvc

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/dpnac/libreds/internal/audit"
	"github.com/dpnac/libreds/internal/directory"
)

// Record origins shown in the console.
const (
	OriginManual  = "manual"
	OriginSamba   = "samba"
	OriginDynamic = "dynamic"
)

// DNSRecord is a record as the API shows it.
type DNSRecord struct {
	ID string `json:"id"`
	directory.DNSRecord
	// Origin: manual, samba (created and maintained by the domain
	// controllers) or dynamic (registered by a client).
	Origin string `json:"origin"`
}

// DNSInput adds a record.
type DNSInput struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
}

// Types the console may add.
var editableDNSTypes = []string{
	directory.DNSTypeA, directory.DNSTypeAAAA, directory.DNSTypeCNAME, directory.DNSTypeTXT,
	directory.DNSTypeSRV, directory.DNSTypeMX, directory.DNSTypePTR,
}

var labelRe = regexp.MustCompile(`^(\*|[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?)$`)

func recordID(r directory.DNSRecord) string {
	return base64.RawURLEncoding.EncodeToString([]byte(r.Name + "\x00" + r.Type + "\x00" + r.Value))
}

// DNSZones lists the zones of the domain.
func (s *Service) DNSZones(ctx context.Context) ([]directory.DNSZone, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	zs, err := d.DNSZones(ctx)
	if err != nil {
		return nil, fmt.Errorf("list DNS zones: %w", err)
	}
	return zs, nil
}

func (s *Service) zone(ctx context.Context, d Connector, zone string) (string, error) {
	zs, err := d.DNSZones(ctx)
	if err != nil {
		return "", fmt.Errorf("list DNS zones: %w", err)
	}
	for _, z := range zs {
		if strings.EqualFold(z.Name, zone) {
			return z.Name, nil
		}
	}
	return "", fmt.Errorf("zone %s: %w", zone, directory.ErrNotFound)
}

// DNSRecords lists the records of a zone with their origin.
func (s *Service) DNSRecords(ctx context.Context, zone string) ([]DNSRecord, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	if zone, err = s.zone(ctx, d, zone); err != nil {
		return nil, err
	}
	rs, err := d.DNSRecords(ctx, zone)
	if err != nil {
		return nil, fmt.Errorf("list DNS records: %w", err)
	}
	return classify(rs, zone), nil
}

// classify tells the records Samba maintains (the apex, service records,
// the controllers' own names) from the others.
func classify(rs []directory.DNSRecord, zone string) []DNSRecord {
	suffix := "." + strings.ToLower(zone)
	hosts := map[string]bool{}
	for _, r := range rs {
		if r.Type == directory.DNSTypeSRV || r.Type == directory.DNSTypeNS || r.Type == directory.DNSTypeSOA {
			f := strings.Fields(r.Value)
			if len(f) == 0 {
				continue
			}
			target := f[0]
			if r.Type == directory.DNSTypeSRV {
				target = f[len(f)-1]
			}
			if h, ok := strings.CutSuffix(strings.ToLower(target), suffix); ok {
				hosts[h] = true
			}
		}
	}
	out := make([]DNSRecord, len(rs))
	for i, r := range rs {
		origin := OriginManual
		name := strings.ToLower(r.Name)
		switch {
		case r.Dynamic:
			origin = OriginDynamic
		case name == "@" || strings.HasPrefix(name, "_") || name == "domaindnszones" || name == "forestdnszones" ||
			strings.HasSuffix(name, "._msdcs") || hosts[name]:
			origin = OriginSamba
		}
		out[i] = DNSRecord{ID: recordID(r), DNSRecord: r, Origin: origin}
	}
	return out
}

// normalize checks a new record and puts it in canonical form: relative
// lower-case name, targets made absolute within the zone.
func normalize(in DNSInput, zone string) (directory.DNSRecord, error) {
	fe := FieldErrors{}
	in.Type = strings.ToUpper(strings.TrimSpace(in.Type))
	if !slices.Contains(editableDNSTypes, in.Type) {
		fe["type"] = "invalid"
	}
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Name), "."))
	if n, ok := strings.CutSuffix(name, "."+strings.ToLower(zone)); ok {
		name = n
	} else if name == strings.ToLower(zone) || name == "" {
		name = "@"
	}
	if name != "@" {
		for i, l := range strings.Split(name, ".") {
			if !labelRe.MatchString(l) || (l == "*" && i > 0) {
				fe["name"] = "invalid"
				break
			}
		}
		if len(name) > 200 {
			fe["name"] = "invalid"
		}
	}
	if name == "@" && in.Type == directory.DNSTypeCNAME {
		fe["name"] = "cname_apex"
	}
	value := strings.TrimSpace(in.Value)
	if value == "" {
		fe["value"] = "required"
	}
	if in.TTL > 604800 {
		fe["ttl"] = "invalid"
	}
	if err := fe.err(); err != nil {
		return directory.DNSRecord{}, err
	}
	// A target without a dot is a name of this zone.
	absolute := func(h string) string {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if !strings.Contains(h, ".") {
			h += "." + strings.ToLower(zone)
		}
		return h
	}
	switch in.Type {
	case directory.DNSTypeCNAME, directory.DNSTypePTR:
		value = absolute(value)
	case directory.DNSTypeMX, directory.DNSTypeSRV:
		f := strings.Fields(value)
		if len(f) > 0 {
			f[len(f)-1] = absolute(f[len(f)-1])
		}
		value = strings.Join(f, " ")
	}
	return directory.DNSRecord{Name: name, Type: in.Type, Value: value, TTL: in.TTL}, nil
}

// AddDNSRecord adds a record to a zone.
func (s *Service) AddDNSRecord(ctx context.Context, zone string, in DNSInput) (DNSRecord, error) {
	d, err := s.connect(ctx)
	if err != nil {
		return DNSRecord{}, err
	}
	if zone, err = s.zone(ctx, d, zone); err != nil {
		return DNSRecord{}, err
	}
	rec, err := normalize(in, zone)
	if err != nil {
		return DNSRecord{}, err
	}
	existing, err := d.DNSRecords(ctx, zone)
	if err != nil {
		return DNSRecord{}, fmt.Errorf("list DNS records: %w", err)
	}
	for _, r := range existing {
		if !strings.EqualFold(r.Name, rec.Name) {
			continue
		}
		// A CNAME cannot share its name with any other record.
		if r.Type == directory.DNSTypeCNAME || rec.Type == directory.DNSTypeCNAME {
			return DNSRecord{}, FieldErrors{"name": "cname_conflict"}
		}
	}
	if err := d.AddDNSRecord(ctx, zone, rec); err != nil {
		if errors.Is(err, directory.ErrInvalidValue) {
			return DNSRecord{}, FieldErrors{"value": "invalid"}
		}
		return DNSRecord{}, fmt.Errorf("add DNS record: %w", err)
	}
	if rec.TTL == 0 {
		rec.TTL = 900
	}
	out := DNSRecord{ID: recordID(rec), DNSRecord: rec, Origin: OriginManual}
	return out, s.record(ctx, audit.Entry{
		Action: "dns.create", TargetType: "dns_record", TargetID: zone, TargetName: dnsLabel(rec, zone), After: out,
	})
}

func dnsLabel(r directory.DNSRecord, zone string) string {
	name := r.Name + "." + zone
	if r.Name == "@" {
		name = zone
	}
	return name + " " + r.Type + " " + r.Value
}

// DeleteDNSRecord removes a record. The records the controllers maintain
// are protected.
func (s *Service) DeleteDNSRecord(ctx context.Context, zone, id string) error {
	d, err := s.connect(ctx)
	if err != nil {
		return err
	}
	if zone, err = s.zone(ctx, d, zone); err != nil {
		return err
	}
	rs, err := d.DNSRecords(ctx, zone)
	if err != nil {
		return fmt.Errorf("list DNS records: %w", err)
	}
	for _, r := range classify(rs, zone) {
		if r.ID != id {
			continue
		}
		if r.Origin == OriginSamba || r.Type == directory.DNSTypeSOA || r.Type == directory.DNSTypeNS {
			return fmt.Errorf("delete %s: %w", dnsLabel(r.DNSRecord, zone), directory.ErrProtected)
		}
		if err := d.DeleteDNSRecord(ctx, zone, r.DNSRecord); err != nil {
			return fmt.Errorf("delete DNS record: %w", err)
		}
		return s.record(ctx, audit.Entry{
			Action: "dns.delete", TargetType: "dns_record", TargetID: zone, TargetName: dnsLabel(r.DNSRecord, zone), Before: r,
		})
	}
	return fmt.Errorf("DNS record: %w", directory.ErrNotFound)
}
