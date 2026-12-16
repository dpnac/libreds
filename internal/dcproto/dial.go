package dcproto

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// DialFunc dials a network address (http.Transport.DialContext).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// FallbackDial dials like net.Dialer and, when the system cannot resolve
// the host name, asks the DNS server dnsServer (an IP address) instead.
// The console is often named in the Active Directory domain, which only
// its controllers resolve, while a computer joining the domain does not
// use them yet.
func FallbackDial(dnsServer string) (DialFunc, error) {
	var server string
	if ip, err := netip.ParseAddr(dnsServer); err == nil {
		server = netip.AddrPortFrom(ip, 53).String()
	} else if ap, err := netip.ParseAddrPort(dnsServer); err == nil {
		server = ap.String() // another port: tests
	} else {
		return nil, fmt.Errorf("--dns : adresse IP attendue, pas %q", dnsServer)
	}
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, server)
	}}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := d.DialContext(ctx, network, addr)
		var dnsErr *net.DNSError
		if err == nil || !errors.As(err, &dnsErr) {
			return conn, err //nolint:wrapcheck // as net.Dialer.
		}
		host, port, serr := net.SplitHostPort(addr)
		if serr != nil {
			return nil, err //nolint:wrapcheck // as net.Dialer.
		}
		ips, lerr := r.LookupIPAddr(ctx, host)
		if lerr == nil && len(ips) == 0 {
			lerr = errors.New("aucune adresse")
		}
		if lerr != nil {
			return nil, fmt.Errorf("%w (ni par %s : %w)", err, dnsServer, lerr)
		}
		var last error
		for _, a := range ips {
			c, err := d.DialContext(ctx, network, net.JoinHostPort(a.IP.String(), port))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last //nolint:wrapcheck // as net.Dialer.
	}, nil
}
