package piv

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // G502: 3DES is the PIV default management key algorithm.
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
)

// Instructions and objects (SP 800-73-4 and Yubico's extensions).
const (
	insSelect        = 0xa4
	insVerify        = 0x20
	insChangeRef     = 0x24
	insResetRetry    = 0x2c
	insGenerate      = 0x47
	insAuthenticate  = 0x87
	insGetData       = 0xcb
	insPutData       = 0xdb
	insYKVersion     = 0xfd
	insYKSerial      = 0xf8
	insYKMetadata    = 0xf7
	insYKSetMgmt     = 0xff
	keyPIN           = 0x80
	keyPUK           = 0x81
	keyManagement    = 0x9b
	SlotAuthenticate = 0x9a

	// Algorithms.
	AlgTDES    = 0x03
	AlgAES128  = 0x08
	AlgAES192  = 0x0a
	AlgAES256  = 0x0c
	algRSA2048 = 0x07
)

var (
	aidPIV       = []byte{0xa0, 0x00, 0x00, 0x03, 0x08}
	objCHUID     = []byte{0x5f, 0xc1, 0x02}
	objCertSlot9 = []byte{0x5f, 0xc1, 0x05}
)

// Factory defaults of PIV cards (YubiKey, Nitrokey, Token2…).
const (
	DefaultPIN = "123456"
	DefaultPUK = "12345678"
)

// DefaultManagementKey is the factory management key (3DES on most
// cards, AES-192 on recent YubiKeys).
var DefaultManagementKey = []byte{1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8}

// ErrWrongManagementKey is returned when the card refuses the management key.
var ErrWrongManagementKey = errors.New("clé de gestion refusée par la carte")

// Card is a PIV application selected on a card.
type Card struct {
	t Transport
	// Reader is the PC/SC reader name (empty for a simulated card).
	Reader string
	// YubiKey is set when the card answers Yubico's version instruction.
	YubiKey bool
	Version string
	// Serial is Yubico's serial number, when the card has one.
	Serial uint32
	// mgmtAlg is the management key algorithm, 0 when not known yet.
	mgmtAlg byte
	rand    io.Reader
}

// ErrNoPIV is returned by New for a card without PIV application (a
// token driven by its maker's middleware, for instance).
var ErrNoPIV = errors.New("pas d'application PIV sur la carte")

// New selects the PIV application on the card behind t.
func New(t Transport) (*Card, error) {
	c := &Card{t: t, rand: rand.Reader}
	if _, err := send(t, apdu{ins: insSelect, p1: 0x04, data: aidPIV, le: true}); err != nil {
		return nil, fmt.Errorf("%w : %w", ErrNoPIV, err)
	}
	if v, err := send(t, apdu{ins: insYKVersion}); err == nil && len(v) == 3 {
		c.YubiKey = true
		c.Version = fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2])
		if s, err := send(t, apdu{ins: insYKSerial}); err == nil && len(s) == 4 {
			c.Serial = uint32(s[0])<<24 | uint32(s[1])<<16 | uint32(s[2])<<8 | uint32(s[3])
		}
	}
	return c, nil
}

// Close releases the card.
func (c *Card) Close() error { return c.t.Close() } //nolint:wrapcheck // reader errors are explicit.

// Model names the card: the YubiKey and its version, or the reader.
func (c *Card) Model() string {
	if c.YubiKey {
		return "YubiKey"
	}
	// PC/SC names end with the slot numbers ("… 00 00").
	f := strings.Fields(c.Reader)
	for len(f) > 1 && len(f[len(f)-1]) == 2 && strings.Trim(f[len(f)-1], "0123456789") == "" {
		f = f[:len(f)-1]
	}
	return strings.Join(f, " ")
}

// getData reads a data object; nil when it is absent.
func (c *Card) getData(obj []byte) ([]byte, error) {
	resp, err := send(c.t, apdu{ins: insGetData, p1: 0x3f, p2: 0xff, data: tlv(0x5c, obj), le: true})
	if IsStatus(err, 0x6a82) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m, err := parseTLV(resp)
	if err != nil {
		return nil, err
	}
	return m[0x53], nil
}

func (c *Card) putData(obj, value []byte) error {
	_, err := send(c.t, apdu{ins: insPutData, p1: 0x3f, p2: 0xff, data: append(tlv(0x5c, obj), tlv(0x53, value)...)})
	return err
}

// GUID returns the card holder unique identifier's GUID (hexadecimal),
// empty when the card has no CHUID.
func (c *Card) GUID() (string, error) {
	v, err := c.getData(objCHUID)
	if err != nil || v == nil {
		return "", err
	}
	m, err := parseTLV(v)
	if err != nil {
		return "", fmt.Errorf("CHUID illisible : %w", err)
	}
	g := m[0x34]
	if len(g) != 16 || bytes.Equal(g, make([]byte, 16)) {
		return "", nil
	}
	return hex.EncodeToString(g), nil
}

// WriteCHUID gives the card a CHUID with a random GUID (Windows tells
// the cards apart by it). Needs the management key.
func (c *Card) WriteCHUID() (string, error) {
	guid := make([]byte, 16)
	if _, err := io.ReadFull(c.rand, guid); err != nil {
		return "", fmt.Errorf("GUID : %w", err)
	}
	// FASC-N of a non-federal card (all 9s, as Yubico writes it).
	fascn := []byte{0xd4, 0xe7, 0x39, 0xda, 0x73, 0x9c, 0xed, 0x39, 0xce, 0x73, 0x9d, 0x83, 0x68,
		0x58, 0x21, 0x08, 0x42, 0x10, 0x84, 0x21, 0xc8, 0x42, 0x10, 0xc3, 0xeb}
	var v []byte
	v = append(v, tlv(0x30, fascn)...)
	v = append(v, tlv(0x34, guid)...)
	v = append(v, tlv(0x35, []byte("20301231"))...)
	v = append(v, tlv(0x3e, nil)...)
	v = append(v, tlv(0xfe, nil)...)
	if err := c.putData(objCHUID, v); err != nil {
		return "", fmt.Errorf("écrire le CHUID : %w", err)
	}
	return hex.EncodeToString(guid), nil
}

// Identifier is what tells the card apart: Yubico's serial number, or
// the CHUID's GUID ("" when the card has neither).
func (c *Card) Identifier() (string, error) {
	if c.Serial != 0 {
		return strconv.FormatUint(uint64(c.Serial), 10), nil
	}
	return c.GUID()
}

func encodePIN(pin string) ([]byte, error) {
	if len(pin) < 6 || len(pin) > 8 {
		return nil, errors.New("le code doit avoir de 6 à 8 caractères")
	}
	b := bytes.Repeat([]byte{0xff}, 8)
	for i := range len(pin) {
		if pin[i] < 0x20 || pin[i] > 0x7e {
			return nil, errors.New("le code ne doit contenir que des caractères ASCII imprimables")
		}
		b[i] = pin[i]
	}
	return b, nil
}

// VerifyPIN presents the PIN (a refusal tells the tries left: Retries).
func (c *Card) VerifyPIN(pin string) error {
	b, err := encodePIN(pin)
	if err != nil {
		return err
	}
	_, err = send(c.t, apdu{ins: insVerify, p2: keyPIN, data: b})
	return err
}

// PINRetries returns the PIN tries left.
func (c *Card) PINRetries() (int, error) {
	_, err := send(c.t, apdu{ins: insVerify, p2: keyPIN})
	if err == nil {
		return 3, nil // already verified: the counter is at its maximum
	}
	if n, ok := Retries(err); ok {
		return n, nil
	}
	return 0, err
}

// ChangePUK replaces the PUK.
func (c *Card) ChangePUK(oldPUK, newPUK string) error {
	o, err := encodePIN(oldPUK)
	if err != nil {
		return err
	}
	n, err := encodePIN(newPUK)
	if err != nil {
		return err
	}
	_, err = send(c.t, apdu{ins: insChangeRef, p2: keyPUK, data: append(o, n...)})
	return err
}

// ChangePIN replaces the PIN.
func (c *Card) ChangePIN(oldPIN, newPIN string) error {
	o, err := encodePIN(oldPIN)
	if err != nil {
		return err
	}
	n, err := encodePIN(newPIN)
	if err != nil {
		return err
	}
	_, err = send(c.t, apdu{ins: insChangeRef, p2: keyPIN, data: append(o, n...)})
	return err
}

// ResetPIN sets a new PIN with the PUK, blocked or not.
func (c *Card) ResetPIN(puk, newPIN string) error {
	p, err := encodePIN(puk)
	if err != nil {
		return err
	}
	n, err := encodePIN(newPIN)
	if err != nil {
		return err
	}
	_, err = send(c.t, apdu{ins: insResetRetry, p2: keyPIN, data: append(p, n...)})
	return err
}

// managementAlgs returns the algorithms to try for a key: the one the
// card reports (YubiKey 5.3+), else those of the key's length.
func (c *Card) managementAlgs(key []byte) []byte {
	if c.mgmtAlg != 0 {
		return []byte{c.mgmtAlg}
	}
	if c.YubiKey {
		if m, err := send(c.t, apdu{ins: insYKMetadata, p2: keyManagement}); err == nil {
			if t, err := parseTLV(m); err == nil && len(t[0x01]) == 1 {
				return []byte{t[0x01][0]}
			}
		}
	}
	switch len(key) {
	case 16:
		return []byte{AlgAES128}
	case 24:
		return []byte{AlgTDES, AlgAES192}
	case 32:
		return []byte{AlgAES256}
	}
	return nil
}

func blockCipher(alg byte, key []byte) (cipher.Block, error) {
	switch alg {
	case AlgTDES:
		if len(key) != 24 {
			return nil, errors.New("clé 3DES : 24 octets attendus")
		}
		return des.NewTripleDESCipher(key) //nolint:gosec,wrapcheck // G405: required by the card.
	case AlgAES128, AlgAES192, AlgAES256:
		want := map[byte]int{AlgAES128: 16, AlgAES192: 24, AlgAES256: 32}[alg]
		if len(key) != want {
			return nil, fmt.Errorf("clé AES : %d octets attendus", want)
		}
		return aes.NewCipher(key) //nolint:wrapcheck // length checked.
	}
	return nil, fmt.Errorf("algorithme de clé de gestion %#x non pris en charge", alg)
}

// Authenticate proves the management key (mutual authentication), which
// key generation, certificates and CHUID writes need.
func (c *Card) Authenticate(key []byte) error {
	algs := c.managementAlgs(key)
	if len(algs) == 0 {
		return errors.New("longueur de clé de gestion non prise en charge")
	}
	var last error
	for _, alg := range algs {
		err := c.authenticate(alg, key)
		if err == nil {
			c.mgmtAlg = alg
			return nil
		}
		last = err
		if !unsupported(err) {
			break
		}
	}
	if errors.Is(last, ErrWrongManagementKey) || IsStatus(last, 0x6982) || IsStatus(last, 0x6a80) || unsupported(last) {
		return ErrWrongManagementKey
	}
	return last
}

func (c *Card) authenticate(alg byte, key []byte) error {
	block, err := blockCipher(alg, key)
	if err != nil {
		return err
	}
	bs := block.BlockSize()
	resp, err := send(c.t, apdu{ins: insAuthenticate, p1: alg, p2: keyManagement, data: tlv(0x7c, tlv(0x80, nil)), le: true})
	if err != nil {
		return err
	}
	outer, err := parseTLV(resp)
	if err != nil {
		return fmt.Errorf("réponse d'authentification : %w", err)
	}
	inner, err := parseTLV(outer[0x7c])
	if err != nil || len(inner[0x80]) != bs {
		return errors.New("réponse d'authentification illisible")
	}
	witness := make([]byte, bs)
	block.Decrypt(witness, inner[0x80])
	challenge := make([]byte, bs)
	if _, err := io.ReadFull(c.rand, challenge); err != nil {
		return fmt.Errorf("défi : %w", err)
	}
	resp, err = send(c.t, apdu{ins: insAuthenticate, p1: alg, p2: keyManagement,
		data: tlv(0x7c, append(tlv(0x80, witness), tlv(0x81, challenge)...)), le: true})
	if err != nil {
		if IsStatus(err, 0x6982) || IsStatus(err, 0x6a80) {
			return ErrWrongManagementKey
		}
		return err
	}
	outer, err = parseTLV(resp)
	if err != nil {
		return fmt.Errorf("réponse d'authentification : %w", err)
	}
	inner, err = parseTLV(outer[0x7c])
	if err != nil || len(inner[0x82]) != bs {
		return errors.New("réponse d'authentification illisible")
	}
	want := make([]byte, bs)
	block.Encrypt(want, challenge)
	if subtle.ConstantTimeCompare(want, inner[0x82]) != 1 {
		return errors.New("la carte n'a pas prouvé la clé de gestion")
	}
	return nil
}

// SetManagementKey replaces the management key, same algorithm (Yubico's
// instruction, also on Nitrokey 3); Authenticate must come first.
func (c *Card) SetManagementKey(key []byte) error {
	alg := c.mgmtAlg
	if alg == 0 {
		return errors.New("authentification par la clé de gestion requise")
	}
	if _, err := blockCipher(alg, key); err != nil {
		return err
	}
	data := append([]byte{alg}, tlv(keyManagement, key)...)
	if _, err := send(c.t, apdu{ins: insYKSetMgmt, p1: 0xff, p2: 0xff, data: data}); err != nil {
		if unsupported(err) {
			return errors.New("cette carte ne permet pas de changer la clé de gestion")
		}
		return err
	}
	return nil
}

// GenerateRSA makes an RSA 2048 key in a slot (the private key never
// leaves the card) and returns its public key.
func (c *Card) GenerateRSA(slot byte) (*rsa.PublicKey, error) {
	resp, err := send(c.t, apdu{ins: insGenerate, p2: slot, data: tlv(0xac, tlv(0x80, []byte{algRSA2048})), le: true})
	if err != nil {
		return nil, fmt.Errorf("générer la clé sur la carte : %w", err)
	}
	outer, err := parseTLV(resp)
	if err != nil {
		return nil, fmt.Errorf("clé publique : %w", err)
	}
	inner, err := parseTLV(outer[0x7f49])
	if err != nil {
		return nil, fmt.Errorf("clé publique : %w", err)
	}
	n, e := new(big.Int).SetBytes(inner[0x81]), new(big.Int).SetBytes(inner[0x82])
	if n.BitLen() != 2048 || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31 {
		return nil, errors.New("clé publique de la carte inattendue")
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

// signRaw applies the slot's RSA private key to a full block (the
// PIN must be verified).
func (c *Card) signRaw(slot byte, block []byte) ([]byte, error) {
	data := tlv(0x7c, append(tlv(0x82, nil), tlv(0x81, block)...))
	resp, err := send(c.t, apdu{ins: insAuthenticate, p1: algRSA2048, p2: slot, data: data, le: true})
	if err != nil {
		return nil, fmt.Errorf("signature par la carte : %w", err)
	}
	outer, err := parseTLV(resp)
	if err != nil {
		return nil, fmt.Errorf("signature : %w", err)
	}
	inner, err := parseTLV(outer[0x7c])
	if err != nil || len(inner[0x82]) == 0 {
		return nil, errors.New("signature illisible")
	}
	return inner[0x82], nil
}

// Signer is a crypto.Signer for the RSA key of a slot (PKCS #1 v1.5,
// SHA-256): the PIN must be verified first.
func (c *Card) Signer(slot byte, pub *rsa.PublicKey) crypto.Signer {
	return &signer{c: c, slot: slot, pub: pub}
}

type signer struct {
	c    *Card
	slot byte
	pub  *rsa.PublicKey
}

func (s *signer) Public() crypto.PublicKey { return s.pub }

// sha256Prefix is the DigestInfo header of a SHA-256 digest.
var sha256Prefix = []byte{0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20}

func (s *signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, errors.New("seul SHA-256 (PKCS #1 v1.5) est pris en charge")
	}
	if _, ok := opts.(*rsa.PSSOptions); ok {
		return nil, errors.New("RSA-PSS non pris en charge")
	}
	k := (s.pub.N.BitLen() + 7) / 8
	t := append(append([]byte(nil), sha256Prefix...), digest...)
	em := make([]byte, k)
	em[1] = 0x01
	for i := 2; i < k-len(t)-1; i++ {
		em[i] = 0xff
	}
	copy(em[k-len(t):], t)
	sig, err := s.c.signRaw(s.slot, em)
	if err != nil {
		return nil, err
	}
	if len(sig) < k { // left-pad to the modulus length
		sig = append(make([]byte, k-len(sig)), sig...)
	}
	if err := rsa.VerifyPKCS1v15(s.pub, crypto.SHA256, digest, sig); err != nil {
		return nil, errors.New("signature de la carte invalide")
	}
	return sig, nil
}

// WriteCertificate stores the certificate of slot 9A (needs the
// management key).
func (c *Card) WriteCertificate(cert *x509.Certificate) error {
	var v []byte
	v = append(v, tlv(0x70, cert.Raw)...)
	v = append(v, tlv(0x71, []byte{0x00})...)
	v = append(v, tlv(0xfe, nil)...)
	if err := c.putData(objCertSlot9, v); err != nil {
		return fmt.Errorf("écrire le certificat sur la carte : %w", err)
	}
	return nil
}

// Certificate reads the certificate of slot 9A, nil when there is none.
func (c *Card) Certificate() (*x509.Certificate, error) {
	v, err := c.getData(objCertSlot9)
	if err != nil || v == nil {
		return nil, err
	}
	m, err := parseTLV(v)
	if err != nil {
		return nil, fmt.Errorf("certificat de la carte illisible : %w", err)
	}
	if info := m[0x71]; len(info) == 1 && info[0] != 0 {
		return nil, errors.New("certificat compressé non pris en charge")
	}
	cert, err := x509.ParseCertificate(m[0x70])
	if err != nil {
		return nil, fmt.Errorf("certificat de la carte illisible : %w", err)
	}
	return cert, nil
}
