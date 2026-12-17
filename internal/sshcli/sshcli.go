// Package sshcli is the client side of the SSH certificate authority used
// by libreds-cli: it asks the console for a short certificate (approved by
// the user in Mon espace), puts it in ssh-agent or in files, and writes the
// known_hosts line that trusts the servers' host certificates.
package sshcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Errors of the sign-in.
var (
	ErrDisabled = errors.New("l'autorité SSH n'est pas activée sur cette console")
	ErrDenied   = errors.New("demande refusée dans Mon espace")
	ErrExpired  = errors.New("code expiré : relancez « libreds-cli ssh login »")
)

// Client talks to a LibreDS console.
type Client struct {
	// URL is the console's address (https://…), without a trailing slash.
	URL  string
	HTTP *http.Client
	// PollEvery overrides the polling interval the console gives (tests).
	PollEvery time.Duration
}

// New returns a client for url; caFile adds a trusted authority (the
// console's internal CA).
func New(rawURL, caFile string) (*Client, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	plainLocal := u != nil && u.Scheme == "http" && isLoopback(u.Hostname())
	if err != nil || u.Host == "" || (u.Scheme != "https" && !plainLocal) {
		return nil, fmt.Errorf("adresse de la console invalide %q : https://nom attendu", rawURL)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		data, err := os.ReadFile(caFile) //nolint:gosec // G304: file chosen by the user.
		if err != nil {
			return nil, fmt.Errorf("lire %s : %w", caFile, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("%s : aucun certificat PEM", caFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &Client{URL: strings.TrimSuffix(u.Scheme+"://"+u.Host+u.Path, "/"), HTTP: &http.Client{Transport: tr, Timeout: 30 * time.Second}}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// apiError is an error answer of the console.
type apiError struct {
	Status  int
	Code    string
	Message string
}

func (e *apiError) Error() string { return fmt.Sprintf("console : %s (%s)", e.Message, e.Code) }

func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encode: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.URL+"/api/v1"+path, body)
	if err != nil {
		return fmt.Errorf("request: %w", err)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("console injoignable : %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("lire la réponse : %w", err)
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error apiError `json:"error"`
		}
		if json.Unmarshal(data, &e) != nil || e.Error.Code == "" {
			return &apiError{Status: resp.StatusCode, Code: "http_" + fmt.Sprint(resp.StatusCode), Message: http.StatusText(resp.StatusCode)}
		}
		e.Error.Status = resp.StatusCode
		return &e.Error
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("réponse illisible : %w", err)
	}
	return nil
}

func code(err error) string {
	var e *apiError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// CA is what the console publishes about its SSH authorities.
type CA struct {
	UserCA            string `json:"user_ca"`
	HostCA            string `json:"host_ca"`
	KnownHosts        string `json:"known_hosts"`
	Domain            string `json:"domain"`
	UserValidityHours int    `json:"user_validity_hours"`
}

// CA returns the authorities' public keys.
func (c *Client) CA(ctx context.Context) (CA, error) {
	var ca CA
	err := c.call(ctx, http.MethodGet, "/ssh/ca", nil, &ca)
	if code(err) == "ssh_disabled" {
		return ca, ErrDisabled
	}
	return ca, err
}

// Credential is a new key and its certificate.
type Credential struct {
	Key         ed25519.PrivateKey
	Cert        *ssh.Certificate
	CertText    string
	Principals  []string
	ValidBefore time.Time
}

// Prompt shows the code to approve and the page where to approve it.
type Prompt func(userCode, verifyURL string)

// Login creates a key, has the user approve it in Mon espace and returns
// it with its certificate.
func (c *Client) Login(ctx context.Context, clientName string, prompt Prompt) (*Credential, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("générer la clé : %w", err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("clé publique : %w", err)
	}
	var start struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
		ExpiresIn  int    `json:"expires_in"`
		Interval   int    `json:"interval"`
	}
	in := map[string]string{"public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))), "client_name": clientName}
	if err := c.call(ctx, http.MethodPost, "/ssh/device", in, &start); err != nil {
		if code(err) == "ssh_disabled" {
			return nil, ErrDisabled
		}
		return nil, err
	}
	prompt(start.UserCode, c.URL+"/compte/ssh?code="+url.QueryEscape(start.UserCode))
	every := time.Duration(start.Interval) * time.Second
	if c.PollEvery > 0 {
		every = c.PollEvery
	}
	if every <= 0 {
		every = 5 * time.Second
	}
	deadline := time.Now().Add(time.Duration(start.ExpiresIn)*time.Second + every)
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err() //nolint:wrapcheck // cancelled.
		case <-time.After(every):
		}
		var got struct {
			Certificate string    `json:"certificate"`
			Principals  []string  `json:"principals"`
			ValidBefore time.Time `json:"valid_before"`
		}
		err := c.call(ctx, http.MethodPost, "/ssh/device/token", map[string]string{"device_code": start.DeviceCode}, &got)
		switch code(err) {
		case "":
			if err != nil {
				return nil, err
			}
			k, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(got.Certificate))
			cert, ok := k.(*ssh.Certificate)
			if perr != nil || !ok || !bytes.Equal(cert.Key.Marshal(), sp.Marshal()) {
				return nil, errors.New("certificat reçu invalide")
			}
			return &Credential{Key: priv, Cert: cert, CertText: strings.TrimSpace(got.Certificate), Principals: got.Principals, ValidBefore: got.ValidBefore}, nil
		case "authorization_pending", "rate_limited":
		case "access_denied":
			return nil, ErrDenied
		case "expired_token":
			return nil, ErrExpired
		default:
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, ErrExpired
		}
	}
}

// AddToAgent adds the key and its certificate to ssh-agent until the
// certificate expires.
func AddToAgent(conn io.ReadWriter, cred *Credential) error {
	life := time.Until(cred.ValidBefore)
	if life <= 0 {
		return errors.New("certificat déjà expiré")
	}
	err := agent.NewClient(conn).Add(agent.AddedKey{PrivateKey: cred.Key, Certificate: cred.Cert,
		Comment: cred.Cert.KeyId, LifetimeSecs: uint32(life / time.Second)}) //nolint:gosec // at most a day.
	if err != nil {
		return fmt.Errorf("ssh-agent : %w", err)
	}
	return nil
}

// WriteFiles writes the key (base, mode 0600), its public key and its
// certificate (base-cert.pub, which ssh loads next to the key).
func WriteFiles(base string, cred *Credential) error {
	if err := os.MkdirAll(filepath.Dir(base), 0o700); err != nil {
		return fmt.Errorf("créer %s : %w", filepath.Dir(base), err)
	}
	block, err := ssh.MarshalPrivateKey(cred.Key, cred.Cert.KeyId)
	if err != nil {
		return fmt.Errorf("clé privée : %w", err)
	}
	files := []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{base, pem.EncodeToMemory(block), 0o600},
		{base + ".pub", ssh.MarshalAuthorizedKey(cred.Cert.Key), 0o644},
		{base + "-cert.pub", []byte(cred.CertText + "\n"), 0o644},
	}
	for _, f := range files {
		tmp := f.path + ".tmp"
		if err := os.WriteFile(tmp, f.data, f.mode); err != nil {
			return fmt.Errorf("écrire %s : %w", f.path, err)
		}
		if err := os.Chmod(tmp, f.mode); err != nil {
			return fmt.Errorf("droits de %s : %w", f.path, err)
		}
		if err := os.Rename(tmp, f.path); err != nil {
			return fmt.Errorf("écrire %s : %w", f.path, err)
		}
	}
	return nil
}

// UpdateKnownHosts writes line (an @cert-authority line) in a known_hosts
// file, in place of the one for the same host pattern; it reports whether
// the file changed.
func UpdateKnownHosts(path, line string) (bool, error) {
	f := strings.Fields(line)
	if len(f) < 3 || f[0] != "@cert-authority" {
		return false, errors.New("ligne known_hosts invalide")
	}
	old, err := os.ReadFile(path) //nolint:gosec // G304: the user's file.
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("lire %s : %w", path, err)
	}
	var out []string
	found := false
	for _, l := range strings.Split(strings.TrimRight(string(old), "\n"), "\n") {
		if l == "" && len(out) == 0 {
			continue
		}
		g := strings.Fields(l)
		if len(g) >= 2 && g[0] == "@cert-authority" && g[1] == f[1] {
			if !found {
				out = append(out, line)
				found = true
			}
			continue
		}
		out = append(out, l)
	}
	if !found {
		out = append(out, line)
	}
	data := strings.Join(out, "\n") + "\n"
	if data == string(old) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, fmt.Errorf("créer %s : %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil { //nolint:gosec // G306: known_hosts is public.
		return false, fmt.Errorf("écrire %s : %w", path, err)
	}
	return true, nil
}
