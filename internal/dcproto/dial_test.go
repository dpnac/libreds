package dcproto

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/selftls"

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

// consoleServer serves TLS with a certificate of a fresh internal CA
// covering names; it returns the server and the CA's SHA-256.
func consoleServer(t *testing.T, names ...string) (*httptest.Server, string, []byte) {
	t.Helper()
	f, err := selftls.Ensure(filepath.Join(t.TempDir(), "tls"), names, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(f.CertFile, f.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, f.Fingerprint, pair.Certificate[len(pair.Certificate)-1]
}

// TestFetchCAWithDNS pins the console's certificate through the fallback
// resolver, as join --ca-sha256 --dns does.
func TestFetchCAWithDNS(t *testing.T) {
	const name = "libreds.entreprise.invalid"
	srv, sum, caDER := consoleServer(t, name, "localhost")
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	dial, err := FallbackDial(fakeDNS(t, name))
	if err != nil {
		t.Fatal(err)
	}
	rawURL := "https://" + name + ":" + port
	got, err := FetchCAWith(context.Background(), rawURL, sum, dial)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := pem.Decode(got); b == nil || string(b.Bytes) != string(caDER) {
		t.Fatalf("pem = %q", got)
	}
	if _, err := FetchCAWith(context.Background(), rawURL, strings.Repeat("0", 64), dial); err == nil {
		t.Fatal("wrong fingerprint accepted")
	}
	if _, err := FetchCA(context.Background(), rawURL, sum); err == nil || !strings.Contains(err.Error(), "connexion à la console") {
		t.Fatalf("without --dns: %v", err)
	}
}

// TestFetchCAOtherName: the console reached at a name its own certificate
// does not carry (a public name) cannot be pinned; the error says why.
func TestFetchCAOtherName(t *testing.T) {
	const name = "portail.entreprise.invalid"
	srv, sum, _ := consoleServer(t, "dc1.entreprise.lan", "localhost")
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	dial, err := FallbackDial(fakeDNS(t, name))
	if err != nil {
		t.Fatal(err)
	}
	_, err = FetchCAWith(context.Background(), "https://"+name+":"+port, sum, dial)
	if err == nil || !strings.Contains(err.Error(), "ne porte pas le nom "+name) || !strings.Contains(err.Error(), "dc1.entreprise.lan") ||
		!strings.Contains(err.Error(), "sans --ca-sha256") {
		t.Fatalf("err = %v", err)
	}
	// The names it carries still work.
	if _, err := FetchCA(context.Background(), "https://localhost:"+port, sum); err != nil {
		t.Fatal(err)
	}
}
