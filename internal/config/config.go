// Package config loads the LibreDS server configuration from a YAML file,
// applies defaults and environment overrides, and validates the result.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// DefaultPath is the configuration file installed by the Debian package.
const DefaultPath = "/etc/libreds/libreds.yaml"

// Config is the root configuration document.
type Config struct {
	DataDir  string   `yaml:"data_dir"`
	HTTP     HTTP     `yaml:"http"`
	Database Database `yaml:"database"`
	Log      Log      `yaml:"log"`
	Auth     Auth     `yaml:"auth"`
	Workers  Workers  `yaml:"workers"`
	ACME     ACME     `yaml:"acme"`
	SSO      SSO      `yaml:"sso"`
	Updates  Updates  `yaml:"updates"`
}

// Updates configures the check for new LibreDS versions: the console
// shows when a newer version is published. Only the repository's package
// index is read; nothing about the instance is sent.
type Updates struct {
	// Check turns the check on (default) or off.
	Check bool `yaml:"check"`
	// Repository is the APT repository the packages come from.
	Repository string `yaml:"repository"`
}

// SSO configures the single sign-on server (Ory Hydra), which libreds runs
// itself; the other settings are made in the console.
type SSO struct {
	// HydraBinary is Hydra's executable (package libreds-hydra).
	HydraBinary string `yaml:"hydra_binary"`
}

// ACME configures the authority of the public endpoints' certificates.
type ACME struct {
	// DirectoryURL replaces Let's Encrypt with another ACME authority
	// (e.g. an internal step-ca); its root must be trusted by the system.
	DirectoryURL string `yaml:"directory_url"`
}

// HTTP configures the API and console listener.
type HTTP struct {
	Listen string `yaml:"listen"`
	// PublicURL is the externally visible base URL of the console
	// (e.g. https://libreds.example.lan). It is used for Origin checks
	// and to decide whether cookies are marked Secure.
	PublicURL string `yaml:"public_url"`
	TLS       TLS    `yaml:"tls"`
	// CertificateListen is the address of the listener that asks the
	// browsers for a client certificate (smart card sign-in to the SSO).
	// Empty: port 8444 on the host of Listen when TLS is on; "off": none.
	CertificateListen string `yaml:"certificate_listen"`
	// TrustedProxies lists reverse proxy addresses (IP or CIDR) whose
	// X-Forwarded-For header is trusted for client IP attribution.
	TrustedProxies []string `yaml:"trusted_proxies"`
}

// TLS enables HTTPS directly on the listener: with a certificate and key
// (CertFile, KeyFile), or with Auto, a certificate issued by an internal
// CA kept in data_dir/tls.
type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	Auto     bool   `yaml:"auto"`
}

// Database configures the PostgreSQL connection.
type Database struct {
	// URL is a libpq-compatible connection string or URI.
	URL      string `yaml:"url"`
	MaxConns int32  `yaml:"max_conns"`
	// AutoMigrate applies pending migrations when the server starts.
	// Packages run migrations from postinst instead, after a backup.
	AutoMigrate bool `yaml:"auto_migrate"`
}

// Log configures structured logging.
type Log struct {
	Level  string `yaml:"level"`  // debug, info, warn, error
	Format string `yaml:"format"` // text or json
}

// Auth configures administrator authentication.
type Auth struct {
	SessionTTL  time.Duration `yaml:"session_ttl"`
	IdleTimeout time.Duration `yaml:"idle_timeout"`
	// RequireTOTP forces every administrator to enroll a TOTP
	// authenticator before reaching the console.
	RequireTOTP       bool          `yaml:"require_totp"`
	MaxFailures       int           `yaml:"max_failures"`
	LockoutDuration   time.Duration `yaml:"lockout_duration"`
	MinPasswordLength int           `yaml:"min_password_length"`
}

// Workers configures the background task queue.
type Workers struct {
	Concurrency  int           `yaml:"concurrency"`
	PollInterval time.Duration `yaml:"poll_interval"`
	// TaskTimeout is the time after which a running task whose worker
	// vanished is handed back to the queue.
	TaskTimeout time.Duration `yaml:"task_timeout"`
}

// Default returns the configuration used when a key is absent.
func Default() Config {
	return Config{
		DataDir: "/var/lib/libreds",
		HTTP: HTTP{
			Listen: "127.0.0.1:8080",
		},
		Database: Database{
			URL:      "postgres:///libreds?host=/var/run/postgresql",
			MaxConns: 10,
		},
		Log:     Log{Level: "info", Format: "text"},
		SSO:     SSO{HydraBinary: "/usr/lib/libreds-hydra/hydra"},
		Updates: Updates{Check: true, Repository: "https://libreds.dpnac.fr/apt"},
		Auth: Auth{
			SessionTTL:        8 * time.Hour,
			IdleTimeout:       30 * time.Minute,
			RequireTOTP:       true,
			MaxFailures:       10,
			LockoutDuration:   15 * time.Minute,
			MinPasswordLength: 12,
		},
		Workers: Workers{
			Concurrency:  4,
			PollInterval: 2 * time.Second,
			TaskTimeout:  15 * time.Minute,
		},
	}
}

// Load reads the file at path (which may be empty to use defaults only)
// and applies LIBREDS_* environment overrides.
func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config: %w", err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		// An empty file decodes to io.EOF: keep the defaults.
		if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
			return Config{}, fmt.Errorf("parse config %s: %w", path, err)
		}
	}
	applyEnv(&cfg)
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) {
	if v := os.Getenv("LIBREDS_DATABASE_URL"); v != "" {
		cfg.Database.URL = v
	}
	if v := os.Getenv("LIBREDS_HTTP_LISTEN"); v != "" {
		cfg.HTTP.Listen = v
	}
	if v := os.Getenv("LIBREDS_DATA_DIR"); v != "" {
		cfg.DataDir = v
	}
	if v := os.Getenv("LIBREDS_LOG_LEVEL"); v != "" {
		cfg.Log.Level = v
	}
}

// Validate reports configuration errors that would prevent startup.
func (c Config) Validate() error {
	var errs []error
	if c.DataDir == "" {
		errs = append(errs, errors.New("data_dir is required"))
	}
	if c.HTTP.Listen == "" {
		errs = append(errs, errors.New("http.listen is required"))
	}
	if c.HTTP.PublicURL != "" {
		u, err := url.Parse(c.HTTP.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("http.public_url %q must be an absolute http(s) URL", c.HTTP.PublicURL))
		}
	}
	if c.ACME.DirectoryURL != "" {
		if u, err := url.Parse(c.ACME.DirectoryURL); err != nil || u.Scheme != "https" || u.Host == "" {
			errs = append(errs, fmt.Errorf("acme.directory_url %q must be an https URL", c.ACME.DirectoryURL))
		}
	}
	if (c.HTTP.TLS.CertFile == "") != (c.HTTP.TLS.KeyFile == "") {
		errs = append(errs, errors.New("http.tls.cert_file and http.tls.key_file must be set together"))
	}
	if c.HTTP.TLS.Auto && c.HTTP.TLS.CertFile != "" {
		errs = append(errs, errors.New("http.tls.auto cannot be combined with http.tls.cert_file"))
	}
	if c.HTTP.TLS.Auto && strings.HasPrefix(c.HTTP.PublicURL, "http://") {
		errs = append(errs, errors.New("http.public_url must start with https:// when http.tls.auto is on"))
	}
	if l := c.HTTP.CertificateListen; l != "" && l != "off" {
		if _, p, err := net.SplitHostPort(l); err != nil {
			errs = append(errs, fmt.Errorf("http.certificate_listen %q must be host:port or off", l))
		} else if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			errs = append(errs, fmt.Errorf("http.certificate_listen %q: bad port", l))
		} else if l == c.HTTP.Listen {
			errs = append(errs, errors.New("http.certificate_listen must differ from http.listen"))
		}
	}
	if c.Database.URL == "" {
		errs = append(errs, errors.New("database.url is required"))
	}
	if c.Database.MaxConns < 2 {
		errs = append(errs, errors.New("database.max_conns must be at least 2"))
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("log.level %q is not one of debug, info, warn, error", c.Log.Level))
	}
	switch c.Log.Format {
	case "text", "json":
	default:
		errs = append(errs, fmt.Errorf("log.format %q is not one of text, json", c.Log.Format))
	}
	if c.Auth.SessionTTL <= 0 || c.Auth.IdleTimeout <= 0 {
		errs = append(errs, errors.New("auth.session_ttl and auth.idle_timeout must be positive"))
	}
	if c.Auth.MaxFailures < 1 || c.Auth.LockoutDuration <= 0 {
		errs = append(errs, errors.New("auth.max_failures and auth.lockout_duration must be positive"))
	}
	if c.Auth.MinPasswordLength < 8 {
		errs = append(errs, errors.New("auth.min_password_length must be at least 8"))
	}
	if c.Workers.Concurrency < 1 || c.Workers.PollInterval <= 0 || c.Workers.TaskTimeout <= 0 {
		errs = append(errs, errors.New("workers.concurrency, poll_interval and task_timeout must be positive"))
	}
	return errors.Join(errs...)
}

// CertificateAddr is the address of the client certificate listener,
// empty when there is none (no TLS on the listener, or "off").
func (c Config) CertificateAddr() string {
	if c.HTTP.CertificateListen == "off" || (c.HTTP.TLS.CertFile == "" && !c.HTTP.TLS.Auto) {
		return ""
	}
	if c.HTTP.CertificateListen != "" {
		return c.HTTP.CertificateListen
	}
	host, _, err := net.SplitHostPort(c.HTTP.Listen)
	if err != nil {
		return ""
	}
	return net.JoinHostPort(host, "8444")
}

// CertificatePort is the port of CertificateAddr, 0 without listener.
func (c Config) CertificatePort() int {
	_, p, err := net.SplitHostPort(c.CertificateAddr())
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return 0
	}
	return n
}

// SecureCookies reports whether session cookies must carry the Secure flag.
func (c Config) SecureCookies() bool {
	if c.HTTP.TLS.CertFile != "" || c.HTTP.TLS.Auto {
		return true
	}
	return strings.HasPrefix(c.HTTP.PublicURL, "https://")
}
