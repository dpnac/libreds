package endpoints

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/miekg/dns"
)

// RFC2136 publishes the records with DNS dynamic updates signed with a
// TSIG key (BIND, Knot, PowerDNS, Windows DNS…).
type RFC2136 struct {
	Server    string // host:port of the primary name server
	KeyName   string // FQDN
	Algorithm string // dns.HmacSHA256…
	Secret    string // base64
}

var tsigAlgorithms = map[string]string{
	"hmac-sha256": dns.HmacSHA256,
	"hmac-sha512": dns.HmacSHA512,
	"hmac-sha1":   dns.HmacSHA1,
}

func newRFC2136(v map[string]string) (Provider, error) {
	fe := FieldErrors{}
	server := v["server"]
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	if host, port, err := net.SplitHostPort(server); err != nil || host == "" || port == "" {
		fe["server"] = "invalid"
	}
	if _, ok := dns.IsDomainName(v["tsig_key_name"]); !ok {
		fe["tsig_key_name"] = "invalid"
	}
	if _, err := base64.StdEncoding.DecodeString(v["tsig_secret"]); err != nil {
		fe["tsig_secret"] = "invalid"
	}
	if len(fe) > 0 {
		return nil, fe
	}
	return &RFC2136{Server: server, KeyName: dns.Fqdn(v["tsig_key_name"]),
		Algorithm: tsigAlgorithms[v["tsig_algorithm"]], Secret: v["tsig_secret"]}, nil
}

// Zones implements Provider: the zones are entered with the provider.
func (p *RFC2136) Zones(context.Context) ([]string, error) { return nil, nil }

func (p *RFC2136) update(ctx context.Context, zone, fqdn, value string) error {
	m := new(dns.Msg)
	m.SetUpdate(canonical(zone))
	rr := &dns.TXT{Hdr: dns.RR_Header{Name: canonical(fqdn), Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}}
	m.RemoveRRset([]dns.RR{rr})
	if value != "" {
		rr.Txt = []string{value}
		m.Insert([]dns.RR{rr})
	}
	m.SetTsig(p.KeyName, p.Algorithm, 300, time.Now().Unix())
	c := &dns.Client{Net: "tcp", Timeout: 15 * time.Second, TsigSecret: map[string]string{p.KeyName: p.Secret}}
	r, _, err := c.ExchangeContext(ctx, m, p.Server)
	if err != nil {
		return fmt.Errorf("RFC 2136 update on %s: %w", p.Server, err)
	}
	if r.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("RFC 2136 update on %s: %s", p.Server, dns.RcodeToString[r.Rcode])
	}
	return nil
}

// SetTXT implements Provider.
func (p *RFC2136) SetTXT(ctx context.Context, zone, fqdn, value string) error {
	if value == "" {
		return errors.New("RFC 2136: empty TXT value")
	}
	return p.update(ctx, zone, fqdn, value)
}

// DeleteTXT implements Provider.
func (p *RFC2136) DeleteTXT(ctx context.Context, zone, fqdn string) error {
	return p.update(ctx, zone, fqdn, "")
}
