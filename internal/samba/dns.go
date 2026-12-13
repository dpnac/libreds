package samba

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/dpnac/libreds/internal/directory"
)

// DNS records live in the directory as dnsNode objects (one per name)
// whose dnsRecord values follow the DnsRecord structure of [MS-DNSP]
// 2.3.2.2: a little-endian header (the TTL excepted) and type-specific data.

var dnsTypes = map[uint16]string{
	1: directory.DNSTypeA, 2: directory.DNSTypeNS, 5: directory.DNSTypeCNAME, 6: directory.DNSTypeSOA,
	12: directory.DNSTypePTR, 15: directory.DNSTypeMX, 16: directory.DNSTypeTXT, 28: directory.DNSTypeAAAA,
	33: directory.DNSTypeSRV,
}

func dnsTypeCode(t string) (uint16, bool) {
	for k, v := range dnsTypes {
		if v == t {
			return k, true
		}
	}
	return 0, false
}

const (
	dnsRecordVersion = 5
	dnsRankZone      = 0xF0
	dnsTypeTombstone = 0
	// DefaultDNSTTL is the TTL of records added without one (as samba-tool).
	DefaultDNSTTL = 900
)

// dnsRecord is a decoded dnsRecord value.
type dnsRecord struct {
	Type      uint16
	Rank      uint8
	Flags     uint16
	Serial    uint32
	TTL       uint32
	Timestamp uint32
	Data      []byte
}

func decodeDNSRecord(b []byte) (dnsRecord, error) {
	if len(b) < 24 {
		return dnsRecord{}, errors.New("dnsRecord too short")
	}
	n := int(binary.LittleEndian.Uint16(b[0:]))
	if len(b) < 24+n {
		return dnsRecord{}, errors.New("dnsRecord data truncated")
	}
	return dnsRecord{
		Type:      binary.LittleEndian.Uint16(b[2:]),
		Rank:      b[5],
		Flags:     binary.LittleEndian.Uint16(b[6:]),
		Serial:    binary.LittleEndian.Uint32(b[8:]),
		TTL:       binary.BigEndian.Uint32(b[12:]),
		Timestamp: binary.LittleEndian.Uint32(b[20:]),
		Data:      b[24 : 24+n],
	}, nil
}

func (r dnsRecord) encode() []byte {
	b := make([]byte, 24, 24+len(r.Data))
	binary.LittleEndian.PutUint16(b[0:], uint16(len(r.Data))) //nolint:gosec // data is at most a few hundred bytes.
	binary.LittleEndian.PutUint16(b[2:], r.Type)
	b[4] = dnsRecordVersion
	b[5] = r.Rank
	binary.LittleEndian.PutUint16(b[6:], r.Flags)
	binary.LittleEndian.PutUint32(b[8:], r.Serial)
	binary.BigEndian.PutUint32(b[12:], r.TTL)
	binary.LittleEndian.PutUint32(b[20:], r.Timestamp)
	return append(b, r.Data...)
}

// encodeName writes a DNS_COUNT_NAME: total length, label count, then
// length-prefixed labels and a terminating zero.
func encodeName(name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	var labels []string
	if name != "" {
		labels = strings.Split(name, ".")
	}
	raw := []byte{}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return nil, fmt.Errorf("invalid DNS name %q", name)
		}
		raw = append(raw, byte(len(l))) //nolint:gosec // at most 63, checked above.
		raw = append(raw, l...)
	}
	raw = append(raw, 0)
	if len(raw) > 255 {
		return nil, fmt.Errorf("DNS name too long: %q", name)
	}
	return append([]byte{byte(len(raw)), byte(len(labels))}, raw...), nil //nolint:gosec // raw is at most 255 bytes, so fewer labels.
}

func decodeName(b []byte) (string, []byte, error) {
	if len(b) < 2 || len(b) < 2+int(b[0]) {
		return "", nil, errors.New("truncated DNS name")
	}
	raw, rest := b[2:2+int(b[0])], b[2+int(b[0]):]
	labels := make([]string, 0, int(b[1]))
	for len(raw) > 0 && raw[0] != 0 {
		n := int(raw[0])
		if len(raw) < 1+n {
			return "", nil, errors.New("truncated DNS label")
		}
		labels = append(labels, string(raw[1:1+n]))
		raw = raw[1+n:]
	}
	return strings.Join(labels, "."), rest, nil
}

// dnsValue renders record data in presentation format.
func dnsValue(typ uint16, d []byte) (string, error) {
	switch typ {
	case 1, 28:
		a, ok := netip.AddrFromSlice(d)
		if !ok || (typ == 1) != a.Is4() {
			return "", errors.New("invalid address")
		}
		return a.String(), nil
	case 2, 5, 12:
		n, _, err := decodeName(d)
		return n, err
	case 15:
		if len(d) < 2 {
			return "", errors.New("truncated MX")
		}
		n, _, err := decodeName(d[2:])
		return strconv.Itoa(int(binary.BigEndian.Uint16(d))) + " " + n, err
	case 33:
		if len(d) < 6 {
			return "", errors.New("truncated SRV")
		}
		n, _, err := decodeName(d[6:])
		return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(d), binary.BigEndian.Uint16(d[2:]), binary.BigEndian.Uint16(d[4:]), n), err
	case 16:
		var b strings.Builder
		for len(d) > 0 {
			n := int(d[0])
			if len(d) < 1+n {
				return "", errors.New("truncated TXT")
			}
			b.Write(d[1 : 1+n])
			d = d[1+n:]
		}
		return b.String(), nil
	case 6:
		if len(d) < 20 {
			return "", errors.New("truncated SOA")
		}
		primary, rest, err := decodeName(d[20:])
		if err != nil {
			return "", err
		}
		mbox, _, err := decodeName(rest)
		return fmt.Sprintf("%s %s %d %d %d %d %d", primary, mbox, binary.BigEndian.Uint32(d), binary.BigEndian.Uint32(d[4:]),
			binary.BigEndian.Uint32(d[8:]), binary.BigEndian.Uint32(d[12:]), binary.BigEndian.Uint32(d[16:])), err
	}
	return "", fmt.Errorf("unsupported type %d", typ)
}

// dnsData parses a presentation value into record data.
func dnsData(typ, value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	switch typ {
	case directory.DNSTypeA, directory.DNSTypeAAAA:
		a, err := netip.ParseAddr(value)
		if err != nil || (typ == directory.DNSTypeA) != a.Is4() || a.Zone() != "" {
			return nil, fmt.Errorf("invalid %s address %q", typ, value)
		}
		return a.AsSlice(), nil
	case directory.DNSTypeCNAME, directory.DNSTypeNS, directory.DNSTypePTR:
		return encodeName(value)
	case directory.DNSTypeMX:
		f := strings.Fields(value)
		if len(f) != 2 {
			return nil, fmt.Errorf("MX: expected \"preference host\", got %q", value)
		}
		pref, err := strconv.ParseUint(f[0], 10, 16)
		if err != nil {
			return nil, fmt.Errorf("MX preference: %w", err)
		}
		n, err := encodeName(f[1])
		return append(binary.BigEndian.AppendUint16(nil, uint16(pref)), n...), err
	case directory.DNSTypeSRV:
		f := strings.Fields(value)
		if len(f) != 4 {
			return nil, fmt.Errorf("SRV: expected \"priority weight port target\", got %q", value)
		}
		var b []byte
		for _, s := range f[:3] {
			v, err := strconv.ParseUint(s, 10, 16)
			if err != nil {
				return nil, fmt.Errorf("SRV field %q: %w", s, err)
			}
			b = binary.BigEndian.AppendUint16(b, uint16(v))
		}
		n, err := encodeName(f[3])
		return append(b, n...), err
	case directory.DNSTypeTXT:
		if value == "" || len(value) > 4000 {
			return nil, errors.New("TXT: empty or too long")
		}
		var b []byte
		for s := value; s != ""; {
			chunk := s[:min(len(s), 255)]
			b = append(append(b, byte(len(chunk))), chunk...) //nolint:gosec // chunks are at most 255 bytes.
			s = s[len(chunk):]
		}
		return b, nil
	}
	return nil, fmt.Errorf("unsupported record type %q", typ)
}

// zonesDN is where the domain-wide zones live.
func (d *Directory) zonesDN() string { return "CN=MicrosoftDNS,DC=DomainDnsZones," + d.base }

func (d *Directory) zoneDN(zone string) string {
	return "DC=" + ldap.EscapeDN(strings.ToLower(zone)) + "," + d.zonesDN()
}

func (d *Directory) nodeDN(zone, name string) string {
	return "DC=" + ldap.EscapeDN(name) + "," + d.zoneDN(zone)
}

// DNSZones implements directory.DNSProvider (forward and reverse zones
// replicated to every DC of the domain).
func (d *Directory) DNSZones(ctx context.Context) ([]directory.DNSZone, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	es, err := search(c, d.zonesDN(), ldap.ScopeSingleLevel, "(objectClass=dnsZone)", []string{"dc"})
	if err != nil {
		return nil, err
	}
	out := []directory.DNSZone{}
	for _, e := range es {
		name := attr(e, "dc")
		if name == "RootDNSServers" || strings.HasPrefix(name, "..") {
			continue
		}
		out = append(out, directory.DNSZone{Name: name, DN: e.DN})
	}
	slices.SortFunc(out, func(a, b directory.DNSZone) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// DNSRecords implements directory.DNSProvider. Tombstoned nodes (deleted
// names awaiting scavenging) are skipped.
func (d *Directory) DNSRecords(ctx context.Context, zone string) ([]directory.DNSRecord, error) {
	c, err := d.conn(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	es, err := search(c, d.zoneDN(zone), ldap.ScopeSingleLevel, "(objectClass=dnsNode)", []string{"dc", "dnsRecord", "dNSTombstoned"})
	if err != nil {
		return nil, err
	}
	out := []directory.DNSRecord{}
	for _, e := range es {
		if strings.EqualFold(attr(e, "dNSTombstoned"), "TRUE") {
			continue
		}
		name := attr(e, "dc")
		for _, raw := range e.GetRawAttributeValues("dnsRecord") {
			r, err := decodeDNSRecord(raw)
			if err != nil || r.Type == dnsTypeTombstone {
				continue
			}
			typ, ok := dnsTypes[r.Type]
			if !ok {
				typ = "TYPE" + strconv.Itoa(int(r.Type))
			}
			v, err := dnsValue(r.Type, r.Data)
			if err != nil {
				v = fmt.Sprintf("(%d octets)", len(r.Data))
			}
			out = append(out, directory.DNSRecord{Name: name, Type: typ, Value: v, TTL: r.TTL, Dynamic: r.Timestamp != 0})
		}
	}
	slices.SortFunc(out, func(a, b directory.DNSRecord) int {
		return cmpOr(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.Type, b.Type), strings.Compare(a.Value, b.Value))
	})
	return out, nil
}

func cmpOr(v ...int) int {
	for _, x := range v {
		if x != 0 {
			return x
		}
	}
	return 0
}

// nextSerial returns the zone serial for a new record and bumps the SOA so
// that the change is visible to resolvers and secondaries.
func (d *Directory) nextSerial(c *ldap.Conn, zone string) (uint32, error) {
	apex := d.nodeDN(zone, "@")
	es, err := search(c, apex, ldap.ScopeBaseObject, "(objectClass=dnsNode)", []string{"dnsRecord"})
	if err != nil {
		return 0, err
	}
	if len(es) != 1 {
		return 0, fmt.Errorf("zone %s: %w", zone, directory.ErrNotFound)
	}
	for _, raw := range es[0].GetRawAttributeValues("dnsRecord") {
		r, err := decodeDNSRecord(raw)
		if err != nil || r.Type != 6 || len(r.Data) < 4 {
			continue
		}
		serial := binary.BigEndian.Uint32(r.Data)
		next := r
		next.Data = bytes.Clone(r.Data)
		binary.BigEndian.PutUint32(next.Data, serial+1)
		next.Serial = serial + 1
		m := ldap.NewModifyRequest(apex, nil)
		m.Delete("dnsRecord", []string{string(raw)})
		m.Add("dnsRecord", []string{string(next.encode())})
		if err := c.Modify(m); err != nil {
			return 0, fmt.Errorf("bump SOA serial: %w", mapErr(err))
		}
		return serial + 1, nil
	}
	return 0, fmt.Errorf("zone %s has no SOA record", zone)
}

// AddDNSRecord implements directory.DNSProvider.
func (d *Directory) AddDNSRecord(ctx context.Context, zone string, rec directory.DNSRecord) error {
	code, ok := dnsTypeCode(rec.Type)
	if !ok || rec.Type == directory.DNSTypeSOA {
		return fmt.Errorf("%w: unsupported record type %q", directory.ErrInvalidValue, rec.Type)
	}
	data, err := dnsData(rec.Type, rec.Value)
	if err != nil {
		return fmt.Errorf("%w: %w", directory.ErrInvalidValue, err)
	}
	ttl := rec.TTL
	if ttl == 0 {
		ttl = DefaultDNSTTL
	}
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	dn := d.nodeDN(zone, rec.Name)
	es, err := search(c, dn, ldap.ScopeBaseObject, "(objectClass=dnsNode)", []string{"dnsRecord", "dNSTombstoned"})
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		return err
	}
	live := len(es) == 1 && !strings.EqualFold(attr(es[0], "dNSTombstoned"), "TRUE")
	if live {
		for _, raw := range es[0].GetRawAttributeValues("dnsRecord") {
			if r, err := decodeDNSRecord(raw); err == nil && r.Type == code && bytes.Equal(r.Data, data) {
				return fmt.Errorf("%s %s %s: %w", rec.Name, rec.Type, rec.Value, directory.ErrExists)
			}
		}
	}
	serial, err := d.nextSerial(c, zone)
	if err != nil {
		return err
	}
	value := string(dnsRecord{Type: code, Rank: dnsRankZone, Serial: serial, TTL: ttl, Data: data}.encode())
	switch {
	case len(es) == 0:
		req := ldap.NewAddRequest(dn, nil)
		req.Attribute("objectClass", []string{"top", "dnsNode"})
		req.Attribute("dnsRecord", []string{value})
		return mapErr(c.Add(req))
	case !live:
		m := ldap.NewModifyRequest(dn, nil)
		m.Replace("dnsRecord", []string{value})
		m.Replace("dNSTombstoned", []string{"FALSE"})
		return mapErr(c.Modify(m))
	default:
		m := ldap.NewModifyRequest(dn, nil)
		m.Add("dnsRecord", []string{value})
		return mapErr(c.Modify(m))
	}
}

// DeleteDNSRecord implements directory.DNSProvider. Removing the last
// record of a name deletes its node.
func (d *Directory) DeleteDNSRecord(ctx context.Context, zone string, rec directory.DNSRecord) error {
	code, ok := dnsTypeCode(rec.Type)
	if !ok || rec.Type == directory.DNSTypeSOA {
		return fmt.Errorf("%w: unsupported record type %q", directory.ErrInvalidValue, rec.Type)
	}
	data, err := dnsData(rec.Type, rec.Value)
	if err != nil {
		return fmt.Errorf("%w: %w", directory.ErrInvalidValue, err)
	}
	c, err := d.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	dn := d.nodeDN(zone, rec.Name)
	es, err := search(c, dn, ldap.ScopeBaseObject, "(objectClass=dnsNode)", []string{"dnsRecord", "dNSTombstoned"})
	if err != nil {
		return err
	}
	if len(es) != 1 || strings.EqualFold(attr(es[0], "dNSTombstoned"), "TRUE") {
		return fmt.Errorf("%s: %w", rec.Name, directory.ErrNotFound)
	}
	var match []byte
	others := 0
	for _, raw := range es[0].GetRawAttributeValues("dnsRecord") {
		r, err := decodeDNSRecord(raw)
		if err == nil && r.Type == code && bytes.Equal(r.Data, data) && match == nil {
			match = raw
			continue
		}
		if err == nil && r.Type != dnsTypeTombstone {
			others++
		}
	}
	if match == nil {
		return fmt.Errorf("%s %s %s: %w", rec.Name, rec.Type, rec.Value, directory.ErrNotFound)
	}
	if _, err := d.nextSerial(c, zone); err != nil {
		return err
	}
	if others == 0 {
		return mapErr(c.Del(ldap.NewDelRequest(dn, nil)))
	}
	m := ldap.NewModifyRequest(dn, nil)
	m.Delete("dnsRecord", []string{string(match)})
	return mapErr(c.Modify(m))
}
