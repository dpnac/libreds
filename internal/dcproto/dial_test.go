package dcproto

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers A queries for one name with 127.0.0.1 (UDP).
func fakeDNS(t *testing.T, name string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) == 0 {
				continue
			}
			q := m.Questions[0]
			m.Response, m.Authoritative = true, true
			if q.Name.String() == name+"." && q.Type == dnsmessage.TypeA {
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
				}}
			} else if q.Type == dnsmessage.TypeA {
				m.RCode = dnsmessage.RCodeNameError
			}
			out, _ := m.Pack()
			_, _ = pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestFallbackDial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "console") }))
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	// .invalid never resolves through the system (RFC 6761).
	const name = "libreds.entreprise.invalid"
	dial, err := FallbackDial(fakeDNS(t, name))
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{DialContext: dial}}
	res, err := c.Get("http://" + name + ":" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(body) != "console" {
		t.Fatalf("body %q", body)
	}
	// Addresses and names the system resolves go the usual way.
	if conn, err := dial(context.Background(), "tcp", srv.Listener.Addr().String()); err != nil {
		t.Fatal(err)
	} else {
		_ = conn.Close()
	}
	// Unknown to both: the error names the server asked.
	if _, err := dial(context.Background(), "tcp", "autre.entreprise.invalid:443"); err == nil || !strings.Contains(err.Error(), "127.0.0.1:") {
		t.Fatalf("err = %v", err)
	}
	for _, bad := range []string{"", "dc1", "192.0.2.300"} {
		if _, err := FallbackDial(bad); err == nil {
			t.Errorf("FallbackDial(%q) accepted", bad)
		}
	}
}

// TestFetchCAWithDNS pins the console's certificate through the fallback
// resolver, as join --ca-sha256 --dns does.
func TestFetchCAWithDNS(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	const name = "libreds.entreprise.invalid"
	dial, err := FallbackDial(fakeDNS(t, name))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(srv.Certificate().Raw)
	rawURL := "https://" + name + ":" + port
	got, err := FetchCAWith(context.Background(), rawURL, hex.EncodeToString(sum[:]), dial)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := pem.Decode(got); b == nil || string(b.Bytes) != string(srv.Certificate().Raw) {
		t.Fatalf("pem = %q", got)
	}
	if _, err := FetchCAWith(context.Background(), rawURL, strings.Repeat("0", 64), dial); err == nil {
		t.Fatal("wrong fingerprint accepted")
	}
	if _, err := FetchCA(context.Background(), rawURL, hex.EncodeToString(sum[:])); err == nil || !strings.Contains(err.Error(), "connexion à la console") {
		t.Fatalf("without --dns: %v", err)
	}
}
