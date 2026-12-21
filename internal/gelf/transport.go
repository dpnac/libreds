package gelf

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Transports.
const (
	TransportUDP = "udp"
	TransportTCP = "tcp"
	TransportTLS = "tls"
)

// UDP chunking (GELF): magic bytes, 8-byte message id, sequence number,
// sequence count, then the data.
const (
	chunkSize   = 1420
	chunkHeader = 12
	maxChunks   = 128
)

// errTooLarge: a UDP message that does not fit in 128 chunks.
var errTooLarge = errors.New("message too large for GELF UDP")

// conn sends GELF documents to the server.
type conn interface {
	send(doc []byte) error
	flush() error
	close()
}

// target is where and how to send.
type target struct {
	host, transport, ca string
	port                int
	caFile              string
	timeout             time.Duration
}

func (t target) addr() string { return net.JoinHostPort(t.host, strconv.Itoa(t.port)) }

// dial opens a connection to the server.
func dial(ctx context.Context, t target) (conn, error) {
	d := &net.Dialer{Timeout: t.timeout}
	switch t.transport {
	case TransportUDP:
		c, err := d.DialContext(ctx, "udp", t.addr())
		if err != nil {
			return nil, fmt.Errorf("dial gelf udp: %w", err)
		}
		return &udpConn{c: c}, nil
	case TransportTCP:
		c, err := d.DialContext(ctx, "tcp", t.addr())
		if err != nil {
			return nil, fmt.Errorf("dial gelf tcp: %w", err)
		}
		return newStream(c, t.timeout), nil
	case TransportTLS:
		roots, err := t.roots()
		if err != nil {
			return nil, err
		}
		td := &tls.Dialer{NetDialer: d, Config: &tls.Config{RootCAs: roots, ServerName: t.host, MinVersion: tls.VersionTLS12}}
		c, err := td.DialContext(ctx, "tcp", t.addr())
		if err != nil {
			return nil, fmt.Errorf("dial gelf tls: %w", err)
		}
		return newStream(c, t.timeout), nil
	}
	return nil, fmt.Errorf("unknown gelf transport %q", t.transport)
}

// roots trusts the system, the console's internal CA and the configured
// certificates.
func (t target) roots() (*x509.CertPool, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if t.caFile != "" {
		if b, err := os.ReadFile(t.caFile); err == nil {
			roots.AppendCertsFromPEM(b)
		}
	}
	if t.ca != "" {
		cs, err := parseCAs(t.ca)
		if err != nil {
			return nil, err
		}
		for _, c := range cs {
			roots.AddCert(c)
		}
	}
	return roots, nil
}

// stream is GELF over TCP or TLS: documents ended by a null byte.
type stream struct {
	c       net.Conn
	w       *bufio.Writer
	timeout time.Duration
}

func newStream(c net.Conn, timeout time.Duration) *stream {
	return &stream{c: c, w: bufio.NewWriterSize(c, 64<<10), timeout: timeout}
}

func (s *stream) send(doc []byte) error {
	_ = s.c.SetWriteDeadline(time.Now().Add(s.timeout))
	if _, err := s.w.Write(doc); err != nil {
		return fmt.Errorf("send gelf: %w", err)
	}
	if err := s.w.WriteByte(0); err != nil {
		return fmt.Errorf("send gelf: %w", err)
	}
	return nil
}

func (s *stream) flush() error {
	_ = s.c.SetWriteDeadline(time.Now().Add(s.timeout))
	if err := s.w.Flush(); err != nil {
		return fmt.Errorf("send gelf: %w", err)
	}
	return nil
}

func (s *stream) close() { _ = s.c.Close() }

// udpConn is GELF over UDP: gzip, then chunks when the result is larger
// than a datagram.
type udpConn struct{ c net.Conn }

func (u *udpConn) send(doc []byte) error {
	dgrams, err := chunks(doc)
	if err != nil {
		return err
	}
	for _, d := range dgrams {
		if _, err := u.c.Write(d); err != nil {
			return fmt.Errorf("send gelf: %w", err)
		}
	}
	return nil
}

func (u *udpConn) flush() error { return nil }
func (u *udpConn) close()       { _ = u.c.Close() }

// chunks compresses doc and splits it into GELF UDP datagrams.
func chunks(doc []byte) ([][]byte, error) {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	_, _ = w.Write(doc)
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("compress gelf: %w", err)
	}
	data := z.Bytes()
	if len(data) <= chunkSize {
		return [][]byte{data}, nil
	}
	per := chunkSize - chunkHeader
	n := (len(data) + per - 1) / per
	if n > maxChunks {
		return nil, errTooLarge
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("gelf message id: %w", err)
	}
	out := make([][]byte, 0, n)
	for i := range n {
		part := data[i*per : min((i+1)*per, len(data))]
		d := make([]byte, 0, chunkHeader+len(part))
		d = append(d, 0x1e, 0x0f)
		d = append(d, id...)
		d = append(d, byte(i), byte(n))
		d = append(d, part...)
		out = append(out, d)
	}
	return out, nil
}

// Classify turns a transport error into a stable code (the message can
// carry the address).
func Classify(err error) string {
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	var netErr net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errTooLarge):
		return "too_large"
	case errors.As(err, &dnsErr):
		return "dns"
	case errors.As(err, &certErr), errors.As(err, &unknownAuth), errors.As(err, &hostErr), errors.As(err, &invalid):
		return "tls_certificate"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case strings.Contains(err.Error(), "tls:"):
		return "tls"
	case strings.Contains(err.Error(), "connection refused"):
		return "refused"
	default:
		return "connection"
	}
}
