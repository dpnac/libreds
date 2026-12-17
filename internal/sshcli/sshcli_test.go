package sshcli

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestNew(t *testing.T) {
	for _, u := range []string{"http://console.example.test", "ftp://x", "console.example.test", ""} {
		if _, err := New(u, ""); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	for u, want := range map[string]string{"https://console.example.test/": "https://console.example.test", "http://127.0.0.1:8080": "http://127.0.0.1:8080"} {
		if c, err := New(u, ""); err != nil || c.URL != want {
			t.Errorf("New(%q) = %v, %v", u, c, err)
		}
	}
	if _, err := New("https://console.example.test", filepath.Join(t.TempDir(), "absent.pem")); err == nil {
		t.Error("missing CA file accepted")
	}
}

func credential(t *testing.T) *Credential {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caPriv)
	k, _ := ssh.NewPublicKey(pub)
	until := time.Now().Add(time.Hour)
	c := &ssh.Certificate{Key: k, CertType: ssh.UserCert, KeyId: "libreds:emma.moreau:1", ValidPrincipals: []string{"emma.moreau"},
		ValidBefore: uint64(until.Unix())} //nolint:gosec // test.
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return &Credential{Key: priv, Cert: c, CertText: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c))), Principals: []string{"emma.moreau"}, ValidBefore: until}
}

func TestWriteFilesAndAgent(t *testing.T) {
	cred := credential(t)
	base := filepath.Join(t.TempDir(), ".ssh", "libreds_ed25519")
	if err := WriteFiles(base, cred); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(base)
	if s, err := ssh.ParsePrivateKey(data); err != nil || string(s.PublicKey().Marshal()) != string(cred.Cert.Key.Marshal()) {
		t.Fatalf("private key: %v", err)
	}
	if st, _ := os.Stat(base); st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", st.Mode())
	}
	if c, _ := os.ReadFile(base + "-cert.pub"); string(c) != cred.CertText+"\n" {
		t.Errorf("certificate = %q", c)
	}

	// ssh-agent: the key with its certificate, for its lifetime.
	keyring := agent.NewKeyring()
	a, b := net.Pipe()
	go func() { _ = agent.ServeAgent(keyring, b) }()
	ag := agent.NewClient(a)
	if err := AddToAgent(ag, cred); err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.List()
	if err != nil || len(keys) != 1 || keys[0].Format != ssh.CertAlgoED25519v01 {
		t.Fatalf("agent keys = %v, %v", keys, err)
	}
	cred.ValidBefore = time.Now().Add(-time.Minute)
	if err := AddToAgent(ag, cred); err == nil {
		t.Error("expired certificate added")
	}
}

func TestUpdateKnownHosts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts")
	const other = "serveur.example.org ssh-ed25519 AAAAautre\n"
	if err := os.WriteFile(path, []byte(other), 0o644); err != nil {
		t.Fatal(err)
	}
	line := "@cert-authority *.example.test ssh-ed25519 AAAAun libreds-host-ca"
	if ch, err := UpdateKnownHosts(path, line); err != nil || !ch {
		t.Fatalf("add: %v, %v", ch, err)
	}
	if ch, err := UpdateKnownHosts(path, line); err != nil || ch {
		t.Fatalf("again: %v, %v", ch, err)
	}
	line2 := "@cert-authority *.example.test ssh-ed25519 AAAAdeux libreds-host-ca"
	if ch, err := UpdateKnownHosts(path, line2); err != nil || !ch {
		t.Fatalf("replace: %v, %v", ch, err)
	}
	if data, _ := os.ReadFile(path); string(data) != other+line2+"\n" {
		t.Fatalf("known_hosts = %q", data)
	}
	if _, err := UpdateKnownHosts(path, "pas une ligne"); err == nil {
		t.Error("bad line accepted")
	}
	fresh := filepath.Join(t.TempDir(), "sub", "known_hosts")
	if ch, err := UpdateKnownHosts(fresh, line); err != nil || !ch {
		t.Fatalf("new file: %v, %v", ch, err)
	}
}

func TestCertUntil(t *testing.T) {
	cred := credential(t)
	base := filepath.Join(t.TempDir(), "libreds_ed25519")
	if !FileCertUntil(base).IsZero() {
		t.Fatal("expiry without files")
	}
	if err := WriteFiles(base, cred); err != nil {
		t.Fatal(err)
	}
	if got := FileCertUntil(base); got.Unix() != cred.ValidBefore.Unix() {
		t.Fatalf("file expiry = %v, want %v", got, cred.ValidBefore)
	}
	keyring := agent.NewKeyring()
	a, b := net.Pipe()
	go func() { _ = agent.ServeAgent(keyring, b) }()
	ag := agent.NewClient(a)
	if !AgentCertUntil(ag).IsZero() {
		t.Fatal("expiry with an empty agent")
	}
	if err := AddToAgent(ag, cred); err != nil {
		t.Fatal(err)
	}
	if got := AgentCertUntil(ag); got.Unix() != cred.ValidBefore.Unix() {
		t.Fatalf("agent expiry = %v", got)
	}
	// Another certificate (not LibreDS's) does not count.
	cred.Cert.KeyId = "autre"
	_ = os.WriteFile(base+"-cert.pub", ssh.MarshalAuthorizedKey(cred.Cert), 0o644)
	if !FileCertUntil(base).IsZero() {
		t.Fatal("foreign certificate counted")
	}
}
