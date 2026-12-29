package sshkeys

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dpnac/libreds/internal/directory"
	"github.com/dpnac/libreds/internal/testdb"
)

func authorized(t *testing.T, k any, comment string) string {
	t.Helper()
	pub, err := ssh.NewPublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment != "" {
		line += " " + comment
	}
	return line
}

func ed25519Key(t *testing.T, comment string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return authorized(t, pub, comment)
}

func TestParseKey(t *testing.T) {
	ed := ed25519Key(t, "agent@build-01")
	p, code := parseKey("  " + ed + "\n")
	if code != "" || p.typ != ssh.KeyAlgoED25519 || p.bits != 256 || p.comment != "agent@build-01" ||
		!strings.HasPrefix(p.fingerprint, "SHA256:") || strings.Contains(p.line, "agent@") {
		t.Fatalf("ed25519: %+v %q", p, code)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if p, code := parseKey(authorized(t, &ec.PublicKey, "")); code != "" || p.bits != 384 {
		t.Errorf("ecdsa: %+v %q", p, code)
	}
	big, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if p, code := parseKey(authorized(t, &big.PublicKey, "")); code != "" || p.bits != 2048 || p.typ != ssh.KeyAlgoRSA {
		t.Errorf("rsa 2048: %+v %q", p, code)
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	// A certificate is not a key one registers.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	edPub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(ed))
	cert := &ssh.Certificate{Key: edPub, CertType: ssh.UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"":                                     "required",
		"ssh-ed25519 AAAA":                     "invalid",
		"not a key":                            "invalid",
		`from="192.0.2.1" ` + ed:               "options",
		"command=\"true\" " + ed:               "options",
		ed + "\n" + ed25519Key(t, ""):          "multiple",
		authorized(t, &small.PublicKey, ""):    "too_short",
		string(ssh.MarshalAuthorizedKey(cert)): "certificate",
		"ssh-mldsa87-p384@openssh.com AAAAB3NzaC1tbGRzYQ== emma@pc": "post_quantum",
	} {
		if _, code := parseKey(in); code != want {
			t.Errorf("parseKey(%.40q) = %q, want %q", in, code, want)
		}
	}
}

func TestCleanFrom(t *testing.T) {
	got, code := cleanFrom([]string{" 192.0.2.10 ", "198.51.100.7/24", "2001:DB8::1", "2001:db8::/32", "*.Entreprise.lan", "!203.0.113.5", "", "192.0.2.10"})
	want := []string{"192.0.2.10", "198.51.100.0/24", "2001:db8::1", "2001:db8::/32", "*.entreprise.lan", "!203.0.113.5"}
	if code != "" || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("cleanFrom = %v %q", got, code)
	}
	if got, code := cleanFrom(nil); code != "" || got == nil || len(got) != 0 {
		t.Errorf("empty = %v %q", got, code)
	}
	for _, bad := range [][]string{
		{`192.0.2.1"`}, {"192.0.2.1,198.51.100.1"}, {"fe80::1%eth0"}, {"192.0.2.0/33"}, {"host name"}, {"!192.0.2.1"},
	} {
		if _, code := cleanFrom(bad); code == "" {
			t.Errorf("cleanFrom(%q) accepted", bad)
		}
	}
	many := make([]string, MaxFrom+1)
	for i := range many {
		many[i] = "host" + strings.Repeat("x", i)
	}
	if _, code := cleanFrom(many); code != "too_many" {
		t.Errorf("too many = %q", code)
	}
}

func TestAuthorizedLine(t *testing.T) {
	k := Key{PublicKey: "ssh-ed25519 AAAAC3", Comment: `CI "build" é`, From: []string{"192.0.2.0/24", "!192.0.2.9"}}
	if got := AuthorizedLine(k); got != `from="192.0.2.0/24,!192.0.2.9" ssh-ed25519 AAAAC3 CI__build___` {
		t.Errorf("line = %q", got)
	}
	if got := AuthorizedLine(Key{PublicKey: "ssh-ed25519 AAAAC3"}); got != "ssh-ed25519 AAAAC3" {
		t.Errorf("line = %q", got)
	}
}

type fakeDir map[string]directory.User

func (f fakeDir) User(_ context.Context, id string) (directory.User, error) {
	if u, ok := f[id]; ok {
		return u, nil
	}
	return directory.User{}, directory.ErrNotFound
}

func TestStore(t *testing.T) {
	ctx := context.Background()
	s := New(testdb.New(t))
	alice := directory.User{GUID: "0b6f4c1e-8a62-4f0e-9d1b-2f3c4d5e6f70", Login: "C.Martin", UPN: "C.Martin@Entreprise.fr", Enabled: true}
	svc := directory.User{GUID: "1c7a5d2f-9b73-4a1f-8e2c-3a4b5c6d7e81", Login: "svc.build", Enabled: false}

	k, err := s.Add(ctx, alice, NewKey{PublicKey: ed25519Key(t, "portable"), From: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if k.UserLogin != "c.martin" || k.Comment != "portable" || k.Suspended || len(k.From) != 1 {
		t.Fatalf("added %+v", k)
	}
	if _, err := s.Add(ctx, alice, NewKey{PublicKey: k.PublicKey + " autre"}); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	var fe FieldErrors
	if _, err := s.Add(ctx, alice, NewKey{PublicKey: "x", Comment: "a\x01", From: []string{"!x"}}); !errors.As(err, &fe) ||
		fe["public_key"] != "invalid" || fe["comment"] != "invalid" || fe["from"] != "negations_only" {
		t.Errorf("invalid: %v", err)
	}
	// A disabled account's key is suspended at once.
	sk, err := s.Add(ctx, svc, NewKey{PublicKey: ed25519Key(t, ""), Comment: "agent IA"})
	if err != nil || !sk.Suspended {
		t.Fatalf("disabled account key: %+v %v", sk, err)
	}
	ak, err := s.AuthorizedKeys(ctx)
	if err != nil || len(ak) != 1 || ak[0].User != "c.martin" || ak[0].UPN != "c.martin@entreprise.fr" || len(ak[0].Keys) != 1 ||
		!strings.HasPrefix(ak[0].Keys[0], `from="192.0.2.0/24" ssh-ed25519 `) {
		t.Fatalf("authorized = %+v %v", ak, err)
	}

	// Update and delete stay within the account.
	if _, err := s.Update(ctx, svc.GUID, k.ID, KeyUpdate{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update of another account's key: %v", err)
	}
	none := []string{}
	u, err := s.Update(ctx, alice.GUID, k.ID, KeyUpdate{From: &none})
	if err != nil || len(u.From) != 0 || u.Comment != "portable" {
		t.Errorf("update: %+v %v", u, err)
	}
	if err := s.Delete(ctx, svc.GUID, k.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete of another account's key: %v", err)
	}
	if err := s.Delete(ctx, alice.GUID, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete bad id: %v", err)
	}

	// Account life: enabled, disabled, deleted.
	svc.Enabled = true
	if n, err := s.RestoreCredentials(ctx, svc); err != nil || n != 1 {
		t.Errorf("restore: %d %v", n, err)
	}
	if n, err := s.RevokeCertificates(ctx, alice, "disabled"); err != nil || n != 1 {
		t.Errorf("suspend: %d %v", n, err)
	}
	if n, err := s.RevokeCertificates(ctx, alice, "password_reset"); err != nil || n != 0 {
		t.Errorf("reset: %d %v", n, err)
	}
	if ak, _ := s.AuthorizedKeys(ctx); len(ak) != 1 || ak[0].User != "svc.build" {
		t.Errorf("after suspension: %+v", ak)
	}
	if n, err := s.RevokeCertificates(ctx, svc, "deleted"); err != nil || n != 1 {
		t.Errorf("delete: %d %v", n, err)
	}
	if ks, _ := s.List(ctx, svc.GUID); len(ks) != 0 {
		t.Errorf("deleted account keeps %d keys", len(ks))
	}

	// Limit per account.
	for range MaxPerUser - 1 {
		if _, err := s.Add(ctx, alice, NewKey{PublicKey: ed25519Key(t, "")}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Add(ctx, alice, NewKey{PublicKey: ed25519Key(t, "")}); !errors.Is(err, ErrTooMany) {
		t.Errorf("limit: %v", err)
	}
}

func TestReconcile(t *testing.T) {
	ctx := context.Background()
	s := New(testdb.New(t))
	now := time.Now()
	gone := directory.User{GUID: "2d8b6e3a-0c84-4b2a-9f3d-4b5c6d7e8f92", Login: "ancien", Enabled: true}
	expired := directory.User{GUID: "3e9c7f4b-1d95-4c3b-8a4e-5c6d7e8f9a03", Login: "expire", Enabled: true}
	renamed := directory.User{GUID: "4fad805c-2ea6-4d4c-9b5f-6d7e8f9a0b14", Login: "avant", Enabled: false}
	for _, u := range []directory.User{gone, expired, renamed} {
		if _, err := s.Add(ctx, u, NewKey{PublicKey: ed25519Key(t, "")}); err != nil {
			t.Fatal(err)
		}
	}
	past := now.Add(-time.Hour)
	expired.Expires = &past
	renamed.Login, renamed.Enabled, renamed.UPN = "Apres", true, "Apres@Entreprise.fr"
	if err := s.Reconcile(ctx, fakeDir{expired.GUID: expired, renamed.GUID: renamed}); err != nil {
		t.Fatal(err)
	}
	if ks, _ := s.List(ctx, gone.GUID); len(ks) != 0 {
		t.Error("keys of a missing account kept")
	}
	if ks, _ := s.List(ctx, expired.GUID); len(ks) != 1 || !ks[0].Suspended {
		t.Errorf("expired account: %+v", ks)
	}
	if ks, _ := s.List(ctx, renamed.GUID); len(ks) != 1 || ks[0].Suspended || ks[0].UserLogin != "apres" || ks[0].UserUPN != "apres@entreprise.fr" {
		t.Errorf("renamed account: %+v", ks)
	}
	if ak, _ := s.AuthorizedKeys(ctx); len(ak) != 1 || ak[0].User != "apres" || ak[0].UPN != "apres@entreprise.fr" {
		t.Errorf("authorized after reconciliation: %+v", ak)
	}
	// A directory that cannot answer changes nothing.
	if err := s.Reconcile(ctx, errDir{}); err == nil {
		t.Error("no error from a failing directory")
	}
	if ks, _ := s.List(ctx, renamed.GUID); len(ks) != 1 {
		t.Error("keys removed while the directory failed")
	}
}

type errDir struct{}

func (errDir) User(context.Context, string) (directory.User, error) {
	return directory.User{}, errors.New("directory unreachable")
}
