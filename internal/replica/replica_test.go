package replica

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNormalizeURL(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.10":                   "https://10.0.0.10",
		" dc1.entreprise.lan:8443 ":   "https://dc1.entreprise.lan:8443",
		"https://dc1.entreprise.lan/": "https://dc1.entreprise.lan",
		"[2001:db8::10]":              "https://[2001:db8::10]",
		"http://10.0.0.10":            "",
		"ftp://dc1":                   "",
		"https://dc1/console":         "",
		"https://user@dc1":            "",
		"":                            "",
	} {
		got, err := NormalizeURL(in)
		if (err != nil) != (want == "") || got != want {
			t.Errorf("NormalizeURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestRelayClientCertificate(t *testing.T) {
	var got []string
	primary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get(ClientCertificateHeader))
	}))
	defer primary.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: primary.Certificate().Raw}))
	h, err := Relay(&Mode{PrimaryURL: primary.URL, CAPEM: caPEM}, func(*http.Request) string { return "192.0.2.7" }, nil)
	if err != nil {
		t.Fatal(err)
	}
	peer := &x509.Certificate{Raw: []byte{1, 2, 3}}
	for _, c := range []struct {
		state  *tls.ConnectionState
		header string
	}{
		{&tls.ConnectionState{PeerCertificates: []*x509.Certificate{peer}}, "AQID"},
		{&tls.ConnectionState{}, ""},
		{nil, ""},
	} {
		r := httptest.NewRequest("GET", "https://console.example.test/api/v1/sign-in/certificate", nil)
		r.TLS = c.state
		// A browser cannot hand its own value to the primary.
		r.Header.Set(ClientCertificateHeader, "BAUG")
		h.ServeHTTP(httptest.NewRecorder(), r)
		if len(got) == 0 || got[len(got)-1] != c.header {
			t.Fatalf("relayed header = %q, want %q", got, c.header)
		}
	}
}
