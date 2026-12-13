package samba

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/directory"
)

// Values read from a freshly provisioned Samba DC (fictitious domain).
const (
	srvBlob = "HAAhAAXwAAABAAAAAAADhAAAAAAAAAAAAAAAZAGFFAMDZGMxCmVudHJlcHJpc2UDbGFuAA=="
	soaBlob = "RwAGAAXwAAABAAAAAAAOEAAAAAAAAAAAAAAAAQAAA4QAAAJYAAFRgAAADhAUAwNkYzEKZW50cmVwcmlzZQNsYW4AGwMKaG9zdG1hc3RlcgplbnRyZXByaXNlA2xhbgA="
)

func TestDecodeSambaRecords(t *testing.T) {
	for blob, want := range map[string]string{
		srvBlob: "0 100 389 dc1.entreprise.lan",
		soaBlob: "dc1.entreprise.lan hostmaster.entreprise.lan 1 900 600 86400 3600",
	} {
		raw, _ := base64.StdEncoding.DecodeString(blob)
		r, err := decodeDNSRecord(raw)
		if err != nil {
			t.Fatal(err)
		}
		v, err := dnsValue(r.Type, r.Data)
		if err != nil || v != want {
			t.Fatalf("value = %q, %v; want %q", v, err, want)
		}
		if r.Type == 33 {
			if r.TTL != 900 || r.Rank != dnsRankZone || r.Serial != 1 {
				t.Fatalf("header = %+v", r)
			}
			// Re-encoding the parsed value gives the same bytes.
			data, err := dnsData(directory.DNSTypeSRV, v)
			if err != nil {
				t.Fatal(err)
			}
			r.Data = data
			if got := r.encode(); string(got) != string(raw) {
				t.Fatalf("re-encoded = %x, want %x", got, raw)
			}
		}
	}
}

func TestDNSDataRoundTrip(t *testing.T) {
	long := string(slices.Repeat([]byte("a"), 300))
	cases := []struct{ typ, in, out string }{
		{directory.DNSTypeA, "10.199.1.30", ""},
		{directory.DNSTypeAAAA, "2001:db8::1", ""},
		{directory.DNSTypeCNAME, "srv-web-01.entreprise.lan.", "srv-web-01.entreprise.lan"},
		{directory.DNSTypeMX, "10 mail.entreprise.fr", ""},
		{directory.DNSTypeSRV, "0 5 443 srv-web-01.entreprise.lan", ""},
		{directory.DNSTypeTXT, "v=spf1 -all", ""},
		{directory.DNSTypeTXT, long, ""},
	}
	codes := map[string]uint16{"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "SRV": 33, "TXT": 16}
	for _, c := range cases {
		d, err := dnsData(c.typ, c.in)
		if err != nil {
			t.Fatalf("%s %q: %v", c.typ, c.in, err)
		}
		v, err := dnsValue(codes[c.typ], d)
		want := c.out
		if want == "" {
			want = c.in
		}
		if err != nil || v != want {
			t.Fatalf("%s: %q → %q, %v", c.typ, c.in, v, err)
		}
	}
	for _, bad := range [][2]string{{"A", "2001:db8::1"}, {"AAAA", "10.0.0.1"}, {"A", "999.1.1.1"}, {"SRV", "0 5 host"}, {"MX", "x mail"}, {"CNAME", "a..b"}, {"TXT", ""}} {
		if _, err := dnsData(bad[0], bad[1]); err == nil {
			t.Errorf("%s %q accepted", bad[0], bad[1])
		}
	}
}

// resolve asks the test DC's DNS server directly.
func resolve(t *testing.T, addr, name string) []string {
	t.Helper()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, net.JoinHostPort(addr, "53"))
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := r.LookupHost(ctx, name)
	if err != nil {
		return nil
	}
	return ips
}

func TestSambaDNS(t *testing.T) {
	d := testDirectory(t)
	ctx := context.Background()
	zones, err := d.DNSZones(ctx)
	if err != nil {
		t.Fatal(err)
	}
	zone := d.cfg.Domain
	if !slices.ContainsFunc(zones, func(z directory.DNSZone) bool { return z.Name == zone }) {
		t.Fatalf("zones = %+v", zones)
	}
	rec := directory.DNSRecord{Name: "srv-test-dns", Type: directory.DNSTypeA, Value: "10.199.1.30"}
	_ = d.DeleteDNSRecord(ctx, zone, rec) // leftover of an interrupted run
	t.Cleanup(func() { _ = d.DeleteDNSRecord(ctx, zone, rec) })

	before, err := d.DNSRecords(ctx, zone)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(before, func(r directory.DNSRecord) bool { return r.Type == "SOA" && r.Name == "@" }) {
		t.Fatalf("no SOA in %+v", before)
	}
	if err := d.AddDNSRecord(ctx, zone, rec); err != nil {
		t.Fatal(err)
	}
	if err := d.AddDNSRecord(ctx, zone, rec); !errors.Is(err, directory.ErrExists) {
		t.Fatalf("duplicate add = %v", err)
	}
	second := directory.DNSRecord{Name: rec.Name, Type: directory.DNSTypeA, Value: "10.199.1.31", TTL: 300}
	if err := d.AddDNSRecord(ctx, zone, second); err != nil {
		t.Fatal(err)
	}
	after, _ := d.DNSRecords(ctx, zone)
	var got []directory.DNSRecord
	for _, r := range after {
		if r.Name == rec.Name {
			got = append(got, r)
		}
	}
	if len(got) != 2 || got[0].TTL != DefaultDNSTTL || got[1].TTL != 300 || got[0].Dynamic {
		t.Fatalf("records = %+v", got)
	}
	// Samba's DNS server answers from the directory.
	if ips := resolve(t, os.Getenv("LIBREDS_TEST_SAMBA_ADDRESS"), rec.Name+"."+zone); len(ips) != 0 {
		slices.Sort(ips)
		if !slices.Equal(ips, []string{"10.199.1.30", "10.199.1.31"}) {
			t.Fatalf("resolved %v", ips)
		}
	} else {
		t.Log("the test DC answers no DNS queries: resolution not checked")
	}
	if err := d.DeleteDNSRecord(ctx, zone, second); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteDNSRecord(ctx, zone, rec); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteDNSRecord(ctx, zone, rec); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("second delete = %v", err)
	}
	// The name can be reused once deleted.
	if err := d.AddDNSRecord(ctx, zone, rec); err != nil {
		t.Fatal(err)
	}
}
