package piv_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/piv"
	"github.com/dpnac/libreds/internal/piv/pivsim"
)

func TestCard(t *testing.T) {
	for _, tc := range []struct {
		name    string
		yubikey bool
		alg     byte
	}{
		{"yubikey-3des", true, pivsim.TDES},
		{"yubikey-aes192", true, pivsim.AES192},
		{"generic-3des", false, pivsim.TDES},
		{"generic-aes192", false, pivsim.AES192},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := pivsim.New(tc.yubikey, tc.alg)
			c, err := piv.New(sim)
			if err != nil {
				t.Fatal(err)
			}
			if c.YubiKey != tc.yubikey {
				t.Fatalf("YubiKey = %v", c.YubiKey)
			}
			id, err := c.Identifier()
			if err != nil {
				t.Fatal(err)
			}
			if tc.yubikey && id != "12345678" {
				t.Fatalf("identifier = %q", id)
			}
			if !tc.yubikey && id != "" {
				t.Fatalf("identifier without CHUID = %q", id)
			}

			// Wrong key, then the factory key.
			if err := c.Authenticate(bytes.Repeat([]byte{9}, 24)); !errors.Is(err, piv.ErrWrongManagementKey) {
				t.Fatalf("wrong key: %v", err)
			}
			if err := c.Authenticate(piv.DefaultManagementKey); err != nil {
				t.Fatal(err)
			}
			guid, err := c.WriteCHUID()
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := c.GUID(); got != guid || len(guid) != 32 {
				t.Fatalf("GUID %q, written %q", got, guid)
			}
			if !tc.yubikey {
				if id, _ := c.Identifier(); id != guid {
					t.Fatalf("identifier = %q", id)
				}
			}

			newKey := bytes.Repeat([]byte{0x42}, 24)
			if tc.yubikey {
				if err := c.SetManagementKey(newKey); err != nil {
					t.Fatal(err)
				}
				if err := c.Authenticate(piv.DefaultManagementKey); !errors.Is(err, piv.ErrWrongManagementKey) {
					t.Fatalf("old key after change: %v", err)
				}
				if err := c.Authenticate(newKey); err != nil {
					t.Fatal(err)
				}
			}

			// PUK, then the PIN through the PUK.
			if err := c.ChangePUK("00000000", "87654321"); err == nil {
				t.Fatal("wrong PUK accepted")
			} else if n, ok := piv.Retries(err); !ok || n != 2 {
				t.Fatalf("retries after a wrong PUK: %d %v (%v)", n, ok, err)
			}
			if err := c.ChangePUK(piv.DefaultPUK, "87654321"); err != nil {
				t.Fatal(err)
			}
			if err := c.ResetPIN("87654321", "24681357"); err != nil {
				t.Fatal(err)
			}
			if err := c.VerifyPIN("123456"); err == nil {
				t.Fatal("old PIN accepted")
			}
			if n, err := c.PINRetries(); err != nil || n != 2 {
				t.Fatalf("PIN retries %d %v", n, err)
			}
			if err := c.ChangePIN("24681357", "13572468"); err != nil {
				t.Fatal(err)
			}

			pub, err := c.GenerateRSA(piv.SlotAuthenticate)
			if err != nil {
				t.Fatal(err)
			}
			signer := c.Signer(piv.SlotAuthenticate, pub)
			tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "card"}}
			if _, err := x509.CreateCertificateRequest(rand.Reader, tmpl, signer); err == nil {
				t.Fatal("signature without the PIN")
			}
			if err := c.VerifyPIN("13572468"); err != nil {
				t.Fatal(err)
			}
			der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, signer)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509.ParseCertificateRequest(der)
			if err != nil || csr.CheckSignature() != nil {
				t.Fatalf("CSR: %v", err)
			}

			// Self-signed certificate written and read back (long object:
			// command chaining and GET RESPONSE).
			cert := selfSigned(t, signer)
			if got, err := c.Certificate(); err != nil || got != nil {
				t.Fatalf("certificate before: %v %v", got, err)
			}
			if err := c.WriteCertificate(cert); err != nil {
				t.Fatal(err)
			}
			got, err := c.Certificate()
			if err != nil || !bytes.Equal(got.Raw, cert.Raw) {
				t.Fatalf("certificate read back: %v", err)
			}

			// Reset forgets the PIN and the management key.
			_ = c.Close()
			c, err = piv.New(sim)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := x509.CreateCertificateRequest(rand.Reader, tmpl, c.Signer(piv.SlotAuthenticate, pub)); err == nil {
				t.Fatal("PIN kept after a reset")
			}
			if err := c.WriteCertificate(cert); err == nil {
				t.Fatal("management key kept after a reset")
			}
		})
	}
}

func selfSigned(t *testing.T, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "card"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestPINRules(t *testing.T) {
	c, err := piv.New(pivsim.New(false, pivsim.TDES))
	if err != nil {
		t.Fatal(err)
	}
	for _, pin := range []string{"12345", "123456789", "12345\x01"} {
		if err := c.VerifyPIN(pin); err == nil {
			t.Fatalf("PIN %q accepted", pin)
		}
	}
}
