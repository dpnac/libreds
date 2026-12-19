package api

import (
	"context"
	"crypto/rsa"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/dpnac/libreds/internal/scenroll"
	"github.com/dpnac/libreds/internal/smartcard"
	"github.com/dpnac/libreds/internal/sshcli"
)

// filePrompter gives the password of a certificate file.
type filePrompter struct {
	password string
	asked    int
	messages []string
}

func (p *filePrompter) FilePassword(int) (string, error) { p.asked++; return p.password, nil }
func (p *filePrompter) Step(msg string)                  { p.messages = append(p.messages, msg) }

// TestSmartcardFileEnroll runs libreds-cli's enrollment of a certificate
// file against the API: refused until allowed, key made here, PKCS#12
// read back, renewal into a new file, no PIN unblocking.
func TestSmartcardFileEnroll(t *testing.T) {
	env := newTLSTestEnv(t)
	env.useTestDirectory()
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	admin.must(200, "PUT", "/smartcards/settings", map[string]any{"enabled": true})
	ctx := context.Background()

	cu := admin.must(201, "POST", "/users", map[string]any{"given_name": "Inès", "family_name": "Moreau"})
	uid := cu["user"].(map[string]any)["id"].(string)
	t.Cleanup(func() { admin.do("DELETE", "/users/"+uid, nil) })
	console, err := sshcli.New(env.srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	console.HTTP = env.srv.Client()
	code := func(renew string) string {
		body := map[string]any{}
		if renew != "" {
			body["renew_card"] = renew
		}
		return admin.must(201, "POST", "/users/"+uid+"/smartcards/enrollments", body)["code"].(string)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "inès.p12")
	const password = "Phrase de passe du fichier"
	leftovers := func() {
		t.Helper()
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".tmp") {
				t.Fatalf("temporary file left: %s", e.Name())
			}
		}
	}

	// Files not allowed: refused, nothing written.
	p := &filePrompter{password: password}
	c1 := code("")
	_, err = scenroll.EnrollFile(ctx, console, c1, scenroll.FileOptions{Path: path}, p)
	if err == nil || !strings.Contains(err.Error(), ".p12") {
		t.Fatalf("files not allowed: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file written: %v", err)
	}
	leftovers()
	st := admin.must(200, "PUT", "/smartcards/settings", map[string]any{"enabled": true, "allow_files": true})
	if st["allow_files"] != true {
		t.Fatalf("settings = %v", st)
	}

	// A short password is refused before the code is used.
	_, err = scenroll.EnrollFile(ctx, console, c1, scenroll.FileOptions{Path: path}, &filePrompter{password: "court"})
	if err == nil || !strings.Contains(err.Error(), "caractères") {
		t.Fatalf("short password: %v", err)
	}
	leftovers()

	res, err := scenroll.EnrollFile(ctx, console, c1, scenroll.FileOptions{Path: path}, p)
	if err != nil {
		t.Fatalf("enroll: %v (%v)", err, p.messages)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", fi, err)
	}
	leftovers()
	data, _ := os.ReadFile(path)
	key, cert, chain, err := pkcs12.DecodeChain(data, password)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !cert.Equal(res.Certificate) || !key.(*rsa.PrivateKey).PublicKey.Equal(cert.PublicKey) || key.(*rsa.PrivateKey).N.BitLen() != 3072 {
		t.Fatal("certificate or key in the file")
	}
	if len(chain) != 1 || cert.CheckSignatureFrom(chain[0]) != nil {
		t.Fatalf("authority in the file: %d", len(chain))
	}
	if _, _, _, err := pkcs12.DecodeChain(data, "Mauvais mot de passe"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if len(cert.EmailAddresses) == 0 && cert.Subject.CommonName == "" {
		t.Fatal("certificate names")
	}
	lc, err := env.server.smartcard.VerifyLogin(ctx, cert)
	if err != nil || lc.Kind != smartcard.KindFile || lc.UserID != uid {
		t.Fatalf("verify login: %+v %v", lc, err)
	}
	cards := admin.must(200, "GET", "/users/"+uid+"/smartcards", nil)["cards"].([]any)
	card := cards[0].(map[string]any)
	cardID, serial := card["id"].(string), card["card_serial"].(string)
	if len(cards) != 1 || card["card_kind"] != "file" || !strings.HasPrefix(serial, "p12-") || card["card_model"] != scenroll.FileModel || card["status"] != "active" {
		t.Fatalf("cards = %v", cards)
	}
	admin.expectErr(409, "smartcard_token", "POST", "/smartcards/"+cardID+"/unblock", nil)

	// The file is not replaced without --force: refused before the
	// code is used.
	c2 := code(cardID)
	if _, err := scenroll.EnrollFile(ctx, console, c2, scenroll.FileOptions{Path: path}, p); !errors.Is(err, scenroll.ErrFileExists) {
		t.Fatalf("existing file: %v", err)
	}

	// Renewal, legacy encryption, file replaced: same card, new key.
	res2, err := scenroll.EnrollFile(ctx, console, c2, scenroll.FileOptions{Path: path, Legacy: true, Force: true}, p)
	if err != nil || !res2.Renewal {
		t.Fatalf("renew: %v %v", res2, err)
	}
	data, _ = os.ReadFile(path)
	if _, cert2, _, err := pkcs12.DecodeChain(data, password); err != nil || !cert2.Equal(res2.Certificate) {
		t.Fatalf("legacy decode: %v", err)
	}
	leftovers()
	cards = admin.must(200, "GET", "/users/"+uid+"/smartcards", nil)["cards"].([]any)
	card = cards[0].(map[string]any)
	if len(cards) != 1 || card["id"] != cardID || card["card_serial"] == serial {
		t.Fatalf("cards after renewal = %v", cards)
	}
	if _, err := env.server.smartcard.VerifyLogin(ctx, cert); err == nil {
		t.Fatal("old certificate still accepted")
	}
}
