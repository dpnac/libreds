package sshca

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dpnac/libreds/internal/secretbox"
	"github.com/dpnac/libreds/internal/testdb"
)

func newService(t *testing.T) *Service {
	t.Helper()
	box, err := secretbox.New(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return New(testdb.New(t), box)
}

func userKey(t *testing.T) (ssh.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " p.martin@poste"
}

func parseCert(t *testing.T, text string) *ssh.Certificate {
	t.Helper()
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := k.(*ssh.Certificate)
	if !ok {
		t.Fatalf("not a certificate: %s", text)
	}
	return c
}

func enable(t *testing.T, s *Service) Settings {
	t.Helper()
	on := true
	st, err := s.UpdateSettings(context.Background(), SettingsInput{Enabled: &on})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestUserCertificate(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	key, line := userKey(t)
	req := UserRequest{PublicKey: line, UserID: "u1", Login: "P.Martin", Domain: "Entreprise.LAN", Source: "account"}

	if _, err := s.SignUser(ctx, req); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	if k, err := s.UserCAKeys(ctx); err != nil || k != nil {
		t.Fatalf("CA keys while off = %v %v", k, err)
	}
	st := enable(t, s)
	if !strings.HasPrefix(st.UserCA, "ssh-ed25519 ") || !strings.HasPrefix(st.HostCA, "ssh-ed25519 ") || st.UserCA == st.HostCA || st.UserValidityHours != 12 {
		t.Fatalf("settings = %+v", st)
	}
	bad := 30
	if _, err := s.UpdateSettings(ctx, SettingsInput{UserValidityHours: &bad}); err == nil {
		t.Fatal("30 h accepted")
	}

	uc, err := s.SignUser(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	c := parseCert(t, uc.Certificate)
	caKey, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(st.UserCA))
	checker := ssh.CertChecker{IsUserAuthority: func(a ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), caKey.Marshal()) }}
	if _, err := checker.Authenticate(connMeta("p.martin@entreprise.lan"), c); err != nil {
		t.Fatalf("certificate refused: %v", err)
	}
	if _, err := checker.Authenticate(connMeta("root"), c); err == nil {
		t.Fatal("root accepted")
	}
	if !bytes.Equal(c.Key.Marshal(), key.Marshal()) || c.CertType != ssh.UserCert ||
		strings.Join(c.ValidPrincipals, ",") != "p.martin,p.martin@entreprise.lan" {
		t.Fatalf("cert = %+v", c)
	}
	if d := time.Until(uc.ValidBefore); d < 11*time.Hour || d > 12*time.Hour {
		t.Fatalf("valid for %v", d)
	}

	// Refused: system name, certificate, short RSA, garbage.
	for _, r := range []UserRequest{
		{PublicKey: line, Login: "root"},
		{PublicKey: line, Login: "a b"},
		{PublicKey: uc.Certificate, Login: "p.martin"},
		{PublicKey: rsaKey(t, 1024), Login: "p.martin"},
		{PublicKey: "ssh-ed25519 AAAA", Login: "p.martin"},
		{PublicKey: line + "\n" + line, Login: "p.martin"},
	} {
		if _, err := s.SignUser(ctx, r); err == nil {
			t.Errorf("accepted %+v", r.Login)
		}
	}
	if _, err := s.SignUser(ctx, UserRequest{PublicKey: rsaKey(t, 3072), Login: "p.martin"}); err != nil {
		t.Errorf("RSA 3072: %v", err)
	}

	// Off then on again: same keys.
	off := false
	if _, err := s.UpdateSettings(ctx, SettingsInput{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if st2 := enable(t, s); st2.UserCA != st.UserCA || st2.HostCA != st.HostCA {
		t.Fatal("keys changed")
	}

	// Audit: never a private key; the certificates are recorded.
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'ssh.user_cert'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("user_cert events = %d %v", n, err)
	}
}

type meta string

func (m meta) User() string                 { return string(m) }
func (meta) SessionID() []byte              { return nil }
func (meta) ClientVersion() []byte          { return nil }
func (meta) ServerVersion() []byte          { return nil }
func (meta) RemoteAddr() net.Addr           { return &net.TCPAddr{} }
func (meta) LocalAddr() net.Addr            { return &net.TCPAddr{} }
func connMeta(user string) ssh.ConnMetadata { return meta(user) }

func rsaKey(t *testing.T, bits int) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits) //nolint:gosec // short keys are what is tested.
	if err != nil {
		t.Fatal(err)
	}
	p, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p)))
}

func TestParsePublicKeyPostQuantum(t *testing.T) {
	_, err := ParsePublicKey("ssh-mldsa87-p384@openssh.com AAAAB3NzaC1tbGRzYQ== emma@pc")
	if !errors.Is(err, ErrPostQuantumKey) || !errors.Is(err, ErrBadKey) {
		t.Fatalf("post-quantum key: %v", err)
	}
	if _, err := ParsePublicKey("ssh-ed25519 AAAA"); errors.Is(err, ErrPostQuantumKey) || !errors.Is(err, ErrBadKey) {
		t.Fatalf("bad key: %v", err)
	}
}

func TestHostCertificate(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	_, line := userKey(t)
	names := []string{"srv-web1", "SRV-WEB1.entreprise.lan"}
	if c, err := s.HostCertificate(ctx, "d1", "srv-web1", names, line, ""); err != nil || c != "" {
		t.Fatalf("while off: %q %v", c, err)
	}
	st := enable(t, s)
	c1, err := s.HostCertificate(ctx, "d1", "srv-web1", names, line, "")
	if err != nil || c1 == "" {
		t.Fatalf("first: %q %v", c1, err)
	}
	cert := parseCert(t, c1)
	hostCA, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(st.HostCA))
	if cert.CertType != ssh.HostCert || strings.Join(cert.ValidPrincipals, ",") != "srv-web1,srv-web1.entreprise.lan" ||
		!bytes.Equal(cert.SignatureKey.Marshal(), hostCA.Marshal()) {
		t.Fatalf("host cert = %+v", cert)
	}
	// Still good: nothing new.
	if c, err := s.HostCertificate(ctx, "d1", "srv-web1", names, line, c1); err != nil || c != "" {
		t.Fatalf("again: %q %v", c, err)
	}
	// Other names, other key, or near its end: a new one.
	if c, _ := s.HostCertificate(ctx, "d1", "srv-web1", []string{"srv-web2"}, line, c1); c == "" {
		t.Fatal("names changed, no new certificate")
	}
	_, other := userKey(t)
	if c, _ := s.HostCertificate(ctx, "d1", "srv-web1", names, other, c1); c == "" {
		t.Fatal("key changed, no new certificate")
	}
	s.now = func() time.Time { return time.Now().Add(HostValidity - 10*24*time.Hour) }
	if c, _ := s.HostCertificate(ctx, "d1", "srv-web1", names, line, c1); c == "" {
		t.Fatal("near expiry, no new certificate")
	}
}

func TestDeviceFlow(t *testing.T) {
	s := newService(t)
	ctx := context.Background()
	_, line := userKey(t)
	if _, err := s.StartDevice(ctx, line, "poste-1", "192.0.2.10"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	enable(t, s)
	if _, err := s.StartDevice(ctx, "pas une clé", "poste-1", "192.0.2.10"); !errors.Is(err, ErrBadKey) {
		t.Fatalf("bad key: %v", err)
	}
	d, err := s.StartDevice(ctx, line, "poste-1", "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.UserCode) != 9 || d.UserCode[4] != '-' || !strings.HasPrefix(d.DeviceCode, "lds_ssh_") {
		t.Fatalf("start = %+v", d)
	}
	if _, err := s.PollDevice(ctx, d.DeviceCode); !errors.Is(err, ErrPending) {
		t.Fatalf("poll pending: %v", err)
	}
	// The code is typed loosely.
	loose := strings.ToLower(strings.ReplaceAll(d.UserCode, "-", " "))
	info, err := s.Device(ctx, loose)
	if err != nil || info.ClientName != "poste-1" || info.KeyType != ssh.KeyAlgoED25519 || !strings.HasPrefix(info.Fingerprint, "SHA256:") {
		t.Fatalf("info = %+v %v", info, err)
	}
	uc, err := s.ApproveDevice(ctx, loose, UserRequest{UserID: "u1", Login: "p.martin", Domain: "entreprise.lan"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApproveDevice(ctx, d.UserCode, UserRequest{UserID: "u2", Login: "a.durand"}); !errors.Is(err, ErrExpired) {
		t.Fatalf("approved twice: %v", err)
	}
	got, err := s.PollDevice(ctx, d.DeviceCode)
	if err != nil || got.Certificate != uc.Certificate || got.Serial != uc.Serial {
		t.Fatalf("poll = %+v %v", got, err)
	}
	if _, err := s.PollDevice(ctx, d.DeviceCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("given twice: %v", err)
	}
	if _, err := s.PollDevice(ctx, "lds_ssh_"+strings.Repeat("a", 32)); !errors.Is(err, ErrExpired) {
		t.Fatalf("unknown: %v", err)
	}

	// Denied.
	d2, _ := s.StartDevice(ctx, line, "poste-2", "192.0.2.11")
	if err := s.DenyDevice(ctx, d2.UserCode, "u1", "p.martin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PollDevice(ctx, d2.DeviceCode); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied: %v", err)
	}

	// Expired.
	d3, _ := s.StartDevice(ctx, line, "poste-3", "192.0.2.12")
	s.now = func() time.Time { return time.Now().Add(DeviceTTL + time.Minute) }
	if _, err := s.Device(ctx, d3.UserCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired info: %v", err)
	}
	if _, err := s.PollDevice(ctx, d3.DeviceCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired poll: %v", err)
	}
}
