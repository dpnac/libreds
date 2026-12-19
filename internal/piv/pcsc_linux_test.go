package piv_test

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dpnac/libreds/internal/piv"
	"github.com/dpnac/libreds/internal/piv/pivsim"
)

// atr of a T=1 card (YubiKey 5).
var atr = []byte{0x3b, 0xfd, 0x13, 0x00, 0x00, 0x81, 0x31, 0xfe, 0x15, 0x80, 0x73, 0xc0, 0x21, 0xc0, 0x57, 0x59, 0x75, 0x62, 0x69, 0x4b, 0x65, 0x79, 0x40}

// vicc plugs a simulated card into vsmartcard's vpcd reader driver:
// messages are a 2-byte length then a control byte (0 off, 1 on,
// 2 reset, 4 ATR) or an APDU.
func vicc(t *testing.T, addr string, card *pivsim.Card) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("vpcd: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		for {
			var n [2]byte
			if _, err := io.ReadFull(conn, n[:]); err != nil {
				return
			}
			msg := make([]byte, binary.BigEndian.Uint16(n[:]))
			if _, err := io.ReadFull(conn, msg); err != nil {
				return
			}
			var out []byte
			switch {
			case len(msg) == 1 && msg[0] == 4:
				out = atr
			case len(msg) == 1:
				_ = card.Close() // off, on, reset
				continue
			default:
				out, _ = card.Transmit(msg)
			}
			if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
				return
			}
		}
	}()
}

// TestPCSC runs the card through pcscd and vsmartcard's vpcd reader
// (LIBREDS_TEST_VPCD=host:port of vpcd, pcscd running).
func TestPCSC(t *testing.T) {
	addr := os.Getenv("LIBREDS_TEST_VPCD")
	if addr == "" {
		t.Skip("LIBREDS_TEST_VPCD not set")
	}
	sim := pivsim.New(false, pivsim.AES192)
	vicc(t, addr, sim)

	var readers []string
	deadline := time.Now().Add(10 * time.Second)
	var c *piv.Card
	for {
		var err error
		readers, err = piv.Readers()
		if err != nil {
			t.Fatal(err)
		}
		if c, err = piv.Open("Virtual PCD"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("open (readers %v): %v", readers, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !strings.HasPrefix(c.Reader, "Virtual PCD") || c.Model() != "Virtual PCD" {
		t.Fatalf("reader %q, model %q", c.Reader, c.Model())
	}
	if err := c.Authenticate(piv.DefaultManagementKey); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WriteCHUID(); err != nil {
		t.Fatal(err)
	}
	pub, err := c.GenerateRSA(piv.SlotAuthenticate)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.VerifyPIN(piv.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	signer := c.Signer(piv.SlotAuthenticate, pub)
	if _, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "card"}}, signer); err != nil {
		t.Fatal(err)
	}
	cert := selfSigned(t, signer)
	if err := c.WriteCertificate(cert); err != nil {
		t.Fatal(err)
	}
	if got, err := c.Certificate(); err != nil || got == nil || string(got.Raw) != string(cert.Raw) {
		t.Fatalf("certificate read back: %v", err)
	}
	// PIN unblock: a new PIN with the PUK, then a new PUK.
	if err := c.ResetPIN(piv.DefaultPUK, "24681357"); err != nil {
		t.Fatalf("reset PIN: %v", err)
	}
	if err := c.ChangePUK(piv.DefaultPUK, "13572468"); err != nil {
		t.Fatalf("change PUK: %v", err)
	}
	if err := c.VerifyPIN("24681357"); err != nil {
		t.Fatalf("new PIN: %v", err)
	}
	if err := c.ResetPIN(piv.DefaultPUK, "97531864"); err == nil {
		t.Fatal("former PUK accepted")
	} else if n, refused := piv.Retries(err); !refused || n != 2 {
		t.Fatalf("former PUK: %v", err)
	}
	resets := sim.ResetCount()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if sim.ResetCount() == resets {
		t.Fatal("card not reset on close")
	}
}
