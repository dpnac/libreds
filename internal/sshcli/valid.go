package sshcli

import (
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// keyIDPrefix starts the KeyId of the certificates LibreDS signs.
const keyIDPrefix = "libreds:"

// certUntil returns when a LibreDS user certificate expires (zero when it
// is not one).
func certUntil(k ssh.PublicKey) time.Time {
	c, ok := k.(*ssh.Certificate)
	if !ok || c.CertType != ssh.UserCert || !strings.HasPrefix(c.KeyId, keyIDPrefix) || c.ValidBefore == ssh.CertTimeInfinity {
		return time.Time{}
	}
	return time.Unix(int64(c.ValidBefore), 0) //nolint:gosec // certificate times fit.
}

// FileCertUntil returns when the certificate written next to a key
// (base-cert.pub) expires; zero when there is none.
func FileCertUntil(base string) time.Time {
	data, err := os.ReadFile(base + "-cert.pub") //nolint:gosec // G304: the user's file.
	if err != nil {
		return time.Time{}
	}
	if _, err := os.Stat(base); err != nil {
		return time.Time{}
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return time.Time{}
	}
	return certUntil(k)
}

// AgentCertUntil returns the latest expiry of the LibreDS certificates in
// ssh-agent; zero when there is none.
func AgentCertUntil(ag agent.Agent) time.Time {
	keys, err := ag.List()
	if err != nil {
		return time.Time{}
	}
	var best time.Time
	for _, k := range keys {
		pk, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			continue
		}
		if t := certUntil(pk); t.After(best) {
			best = t
		}
	}
	return best
}
