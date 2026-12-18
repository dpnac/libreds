package sshkrl

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The KRL is checked by OpenSSH itself (ssh-keygen -Q) when installed.
func TestMarshalWithSSHKeygen(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cert := func(serial uint64) string {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		k, _ := ssh.NewPublicKey(pub)
		c := &ssh.Certificate{Key: k, Serial: serial, CertType: ssh.UserCert, KeyId: "test", ValidPrincipals: []string{"a.martin"},
			ValidBefore: ssh.CertTimeInfinity}
		if err := c.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, strings.ReplaceAll(t.Name(), "/", "_")+"-"+string(rune('a'+serial%26))+"-cert.pub")
		if err := os.WriteFile(p, ssh.MarshalAuthorizedKey(c), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	revoked, kept, big := cert(7), cert(8), cert(1<<63+5)
	krl := filepath.Join(dir, "revoked.krl")
	if err := os.WriteFile(krl, Marshal([]ssh.PublicKey{ca.PublicKey()}, []uint64{1<<63 + 5, 7, 7}, 3, time.Now()), 0o600); err != nil {
		t.Fatal(err)
	}
	query := func(p string) bool {
		out, err := exec.Command(keygen, "-Q", "-f", krl, p).CombinedOutput() //nolint:gosec // test.
		if err != nil && !strings.Contains(string(out), "REVOKED") {
			t.Fatalf("ssh-keygen -Q: %v %s", err, out)
		}
		return strings.Contains(string(out), "REVOKED")
	}
	if !query(revoked) || !query(big) {
		t.Error("revoked certificate not in the KRL")
	}
	if query(kept) {
		t.Error("certificate revoked by mistake")
	}

	// An empty KRL revokes nothing and is read without error.
	if err := os.WriteFile(krl, Marshal([]ssh.PublicKey{ca.PublicKey()}, nil, 1, time.Now()), 0o600); err != nil {
		t.Fatal(err)
	}
	if query(revoked) {
		t.Error("empty KRL revokes")
	}
}
