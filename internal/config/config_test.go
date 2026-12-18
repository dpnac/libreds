package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	write := func(t *testing.T, body string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "libreds.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tests := []struct {
		name    string
		body    string
		wantErr string
		check   func(t *testing.T, c Config)
	}{
		{name: "empty file keeps defaults", body: "", check: func(t *testing.T, c Config) {
			if c.HTTP.Listen != "127.0.0.1:8080" || !c.Auth.RequireTOTP {
				t.Errorf("defaults not applied: %+v", c)
			}
		}},
		{name: "overrides", body: "http:\n  listen: ':9000'\nauth:\n  session_ttl: 2h\n", check: func(t *testing.T, c Config) {
			if c.HTTP.Listen != ":9000" || c.Auth.SessionTTL != 2*time.Hour {
				t.Errorf("overrides not applied: %+v", c)
			}
			if c.Auth.IdleTimeout != 30*time.Minute {
				t.Errorf("unset key lost its default")
			}
		}},
		{name: "unknown key", body: "htpp:\n  listen: x\n", wantErr: "field htpp not found"},
		{name: "bad level", body: "log:\n  level: loud\n", wantErr: "log.level"},
		{name: "tls half set", body: "http:\n  tls:\n    cert_file: /x\n", wantErr: "cert_file and http.tls.key_file"},
		{name: "tls auto and files", body: "http:\n  tls:\n    auto: true\n    cert_file: /x\n    key_file: /y\n", wantErr: "cannot be combined"},
		{name: "tls auto with http url", body: "http:\n  public_url: http://libreds.example.lan\n  tls:\n    auto: true\n", wantErr: "must start with https://"},
		{name: "bad public url", body: "http:\n  public_url: libreds.lan\n", wantErr: "public_url"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Load(write(t, tt.body))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tt.check(t, c)
		})
	}
}

func TestEnvOverride(t *testing.T) {
	t.Setenv("LIBREDS_DATABASE_URL", "postgres://example/db")
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Database.URL != "postgres://example/db" {
		t.Errorf("env override not applied: %s", c.Database.URL)
	}
}

func TestSecureCookies(t *testing.T) {
	c := Default()
	if c.SecureCookies() {
		t.Error("plain http default must not force Secure cookies")
	}
	c.HTTP.PublicURL = "https://libreds.example.lan"
	if !c.SecureCookies() {
		t.Error("https public URL must force Secure cookies")
	}
	c = Default()
	c.HTTP.TLS.Auto = true
	if !c.SecureCookies() {
		t.Error("automatic TLS must force Secure cookies")
	}
}

// The packaged configuration file must load and validate as shipped.
func TestPackagedConfig(t *testing.T) {
	c, err := Load("../../packaging/libreds.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.HTTP.Listen != ":443" || !c.HTTP.TLS.Auto || !c.SecureCookies() {
		t.Fatalf("packaged http = %+v", c.HTTP)
	}
}

func TestCertificateAddr(t *testing.T) {
	cases := []struct {
		name   string
		http   HTTP
		addr   string
		port   int
		reject bool
	}{
		{"auto TLS", HTTP{Listen: ":443", TLS: TLS{Auto: true}}, ":8444", 8444, false},
		{"address kept", HTTP{Listen: "192.0.2.10:443", TLS: TLS{Auto: true}}, "192.0.2.10:8444", 8444, false},
		{"no TLS", HTTP{Listen: "127.0.0.1:8080"}, "", 0, false},
		{"off", HTTP{Listen: ":443", TLS: TLS{Auto: true}, CertificateListen: "off"}, "", 0, false},
		{"set", HTTP{Listen: ":443", TLS: TLS{Auto: true}, CertificateListen: ":9443"}, ":9443", 9443, false},
		{"bad", HTTP{Listen: ":443", TLS: TLS{Auto: true}, CertificateListen: "9443"}, "9443", 0, true},
		{"same", HTTP{Listen: ":443", TLS: TLS{Auto: true}, CertificateListen: ":443"}, ":443", 443, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := Default()
			cfg.HTTP = c.http
			if got := cfg.CertificateAddr(); got != c.addr {
				t.Errorf("addr = %q, want %q", got, c.addr)
			}
			if got := cfg.CertificatePort(); got != c.port {
				t.Errorf("port = %d, want %d", got, c.port)
			}
			if err := cfg.Validate(); (err != nil) != c.reject {
				t.Errorf("validate = %v, reject %v", err, c.reject)
			}
		})
	}
}
