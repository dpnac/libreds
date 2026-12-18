//go:build windows

package winsc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/dpnac/libreds/internal/piv"
	"github.com/dpnac/libreds/internal/scenroll"
)

var (
	ncrypt = windows.NewLazySystemDLL("ncrypt.dll")
	advapi = windows.NewLazySystemDLL("advapi32.dll")

	procOpenStorageProvider = ncrypt.NewProc("NCryptOpenStorageProvider")
	procCreatePersistedKey  = ncrypt.NewProc("NCryptCreatePersistedKey")
	procOpenKey             = ncrypt.NewProc("NCryptOpenKey")
	procSetProperty         = ncrypt.NewProc("NCryptSetProperty")
	procGetProperty         = ncrypt.NewProc("NCryptGetProperty")
	procFinalizeKey         = ncrypt.NewProc("NCryptFinalizeKey")
	procExportKey           = ncrypt.NewProc("NCryptExportKey")
	procSignHash            = ncrypt.NewProc("NCryptSignHash")
	procEnumKeys            = ncrypt.NewProc("NCryptEnumKeys")
	procDeleteKey           = ncrypt.NewProc("NCryptDeleteKey")
	procFreeObject          = ncrypt.NewProc("NCryptFreeObject")
	procFreeBuffer          = ncrypt.NewProc("NCryptFreeBuffer")

	procAcquireContext = advapi.NewProc("CryptAcquireContextW")
	procGetProvParam   = advapi.NewProc("CryptGetProvParam")
	procReleaseContext = advapi.NewProc("CryptReleaseContext")
)

const (
	kspName = "Microsoft Smart Card Key Storage Provider"
	cspName = "Microsoft Base Smart Card Crypto Provider"

	ncryptSilent   = 0x40
	bcryptPadPKCS1 = 0x2
	atKeyExchange  = 1

	provRSAFull      = 1
	cryptVerifyCtx   = 0xF0000000
	cryptSilent      = 0x40
	ppSmartcardGUID  = 45
	keyPrefix        = "libreds-"
	caName           = "LibreDS Smart Card CA"
	statusNoMoreItem = 0x8009002A // NTE_NO_MORE_ITEMS

	scardWrongCHV   = 0x8010006B
	scardCHVBlocked = 0x8010006C
	scardCancelled  = 0x8010006E
	scardNoCard     = 0x8010000C
	scardRemoved    = 0x80100069
)

// Error is a refusal of the key storage provider.
type Error struct {
	Func   string
	Status uint32
}

func (e *Error) Error() string {
	switch e.Status {
	case scardNoCard, scardRemoved:
		return e.Func + " : token absent ou retiré"
	case scardCancelled:
		return e.Func + " : opération annulée"
	case 0x80090029: // NTE_NOT_SUPPORTED
		return e.Func + " : opération non prise en charge par le pilote du token"
	case 0x8010002A, 0x80100066: // SCARD_E_NO_KEY_CONTAINER, SCARD_W_UNSUPPORTED_CARD
		return e.Func + " : token non pris en charge par Windows (pilote du fabricant absent ?)"
	case 0x80090016: // NTE_BAD_KEYSET
		return e.Func + " : conteneur de clé introuvable"
	case 0x8010006A, 0x80100028: // SCARD_W_SECURITY_VIOLATION, SCARD_E_WRITE_TOO_MANY
		return e.Func + " : le token refuse l'écriture (mémoire pleine ou token verrouillé par son émetteur)"
	}
	return fmt.Sprintf("%s : erreur 0x%08X", e.Func, e.Status)
}

func status(name string, r uintptr) error {
	s := uint32(r) //nolint:gosec // G115: SECURITY_STATUS is 32 bits.
	switch s {
	case 0:
		return nil
	case scardWrongCHV:
		return scenroll.ErrWrongPIN
	case scardCHVBlocked:
		return scenroll.ErrPINLocked
	}
	return &Error{Func: name, Status: s}
}

func utf16(s string) *uint16 {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		p, _ = windows.UTF16PtrFromString("")
	}
	return p
}

// Token is a token in a reader, seen through the key storage provider.
type Token struct {
	reader string
	guid   string
	prov   uintptr
	pin    string
	// The key GenerateKey made.
	newKey  uintptr
	newName string
}

var _ scenroll.Token = (*Token)(nil)

// Open finds the token to enroll: the only reader whose card Windows can
// drive (or the one whose name contains filter).
func Open(filter string) (*Token, error) {
	readers, err := piv.Readers()
	if err != nil {
		return nil, err //nolint:wrapcheck // messages for the user.
	}
	var found []*Token
	var errs []error
	for _, r := range readers {
		if filter != "" && !strings.Contains(strings.ToLower(r), strings.ToLower(filter)) {
			continue
		}
		guid, err := cardGUID(r)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s : %w", r, err))
			continue
		}
		found = append(found, &Token{reader: r, guid: guid})
	}
	switch len(found) {
	case 0:
		if len(errs) > 0 {
			return nil, fmt.Errorf("aucun token utilisable : %w", errors.Join(errs...))
		}
		return nil, piv.ErrNoReader
	case 1:
	default:
		n := make([]string, len(found))
		for i, t := range found {
			n[i] = t.reader
		}
		return nil, fmt.Errorf("plusieurs tokens présents (%s) : choisissez-en un avec --reader", strings.Join(n, ", "))
	}
	t := found[0]
	if r, _, _ := procOpenStorageProvider.Call(uintptr(unsafe.Pointer(&t.prov)), uintptr(unsafe.Pointer(utf16(kspName))), 0); r != 0 {
		return nil, status("NCryptOpenStorageProvider", r)
	}
	return t, nil
}

// cardGUID reads the identifier of the card in a reader (its minidriver's
// card identifier) through the smart card CSP.
func cardGUID(reader string) (string, error) {
	var h uintptr
	if r, _, err := procAcquireContext.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(utf16(`\\.\`+reader+`\`))),
		uintptr(unsafe.Pointer(utf16(cspName))), provRSAFull, cryptVerifyCtx|cryptSilent); r == 0 {
		return "", fmt.Errorf("carte non reconnue par Windows : %w", err)
	}
	defer procReleaseContext.Call(h, 0) //nolint:errcheck // nothing to do.
	guid := make([]byte, 16)
	n := uint32(len(guid)) //nolint:gosec // G115: 16.
	if r, _, err := procGetProvParam.Call(h, ppSmartcardGUID, uintptr(unsafe.Pointer(&guid[0])), uintptr(unsafe.Pointer(&n)), 0); r == 0 {
		return "", fmt.Errorf("identifiant de la carte : %w", err)
	}
	return strings.ToUpper(hex.EncodeToString(guid[:n])), nil
}

// Close releases the provider.
func (t *Token) Close() error {
	if t.newKey != 0 {
		procFreeObject.Call(t.newKey) //nolint:errcheck // nothing to do.
		t.newKey = 0
	}
	if t.prov != 0 {
		procFreeObject.Call(t.prov) //nolint:errcheck // nothing to do.
		t.prov = 0
	}
	return nil
}

var trailingDigits = regexp.MustCompile(`(\s+\d+)+$`)

// Describe implements scenroll.Token.
func (t *Token) Describe() (serial, model, version string) {
	return t.guid, trailingDigits.ReplaceAllString(t.reader, ""), ""
}

// PINLength implements scenroll.Token: not told by the provider.
func (t *Token) PINLength() (minLen, maxLen int) { return 0, 0 }

// PINState implements scenroll.Token: not told by the provider.
func (t *Token) PINState() (locked, finalTry, known bool, err error) { return false, false, false, nil }

// CanChangePIN implements scenroll.Token: the PIN is changed with
// Windows (Ctrl+Alt+Suppr) or the maker's tool.
func (t *Token) CanChangePIN() bool { return false }

// Login implements scenroll.Token: the provider checks the PIN when the
// key is made.
func (t *Token) Login(pin string) error {
	t.pin = pin
	return nil
}

// ChangePIN implements scenroll.Token.
func (t *Token) ChangePIN(string, string) error {
	return errors.New("changez le code PIN avec Ctrl+Alt+Suppr, « Modifier un mot de passe », ou l'outil du fabricant")
}

func (t *Token) scope() string { return `\\.\` + t.reader + `\` }

// setPIN gives the PIN to a key handle, so that the provider asks nothing.
func (t *Token) setPIN(k uintptr) error {
	p, err := windows.UTF16FromString(t.pin)
	if err != nil {
		return fmt.Errorf("code PIN : %w", err)
	}
	r, _, _ := procSetProperty.Call(k, uintptr(unsafe.Pointer(utf16("SmartCardPin"))), uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)*2), 0)
	return status("NCryptSetProperty(SmartCardPin)", r)
}

// getProperty reads a property of a key.
func getProperty(k uintptr, name string) ([]byte, error) {
	var n uint32
	pn := utf16(name)
	if r, _, _ := procGetProperty.Call(k, uintptr(unsafe.Pointer(pn)), 0, 0, uintptr(unsafe.Pointer(&n)), ncryptSilent); r != 0 {
		return nil, status("NCryptGetProperty", r)
	}
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, n)
	if r, _, _ := procGetProperty.Call(k, uintptr(unsafe.Pointer(pn)), uintptr(unsafe.Pointer(&buf[0])), uintptr(n),
		uintptr(unsafe.Pointer(&n)), ncryptSilent); r != 0 {
		return nil, status("NCryptGetProperty", r)
	}
	return buf[:n], nil
}

// keyName is NCryptKeyName.
type keyName struct {
	name       *uint16
	alg        *uint16
	legacySpec uint32
	flags      uint32
}

type container struct {
	name       string
	legacySpec uint32
	cert       *x509.Certificate
}

// containers lists the key containers of the card, with the LibreDS
// certificate each holds (nil for others).
func (t *Token) containers() ([]container, error) {
	var out []container
	var state uintptr
	scope := utf16(t.scope())
	defer func() {
		if state != 0 {
			procFreeBuffer.Call(state) //nolint:errcheck // nothing to do.
		}
	}()
	for {
		var kn *keyName
		r, _, _ := procEnumKeys.Call(t.prov, uintptr(unsafe.Pointer(scope)), uintptr(unsafe.Pointer(&kn)), uintptr(unsafe.Pointer(&state)), ncryptSilent)
		if uint32(r) == statusNoMoreItem { //nolint:gosec // G115: SECURITY_STATUS is 32 bits.
			return out, nil
		}
		if r != 0 {
			return nil, status("NCryptEnumKeys", r)
		}
		c := container{name: windows.UTF16PtrToString(kn.name), legacySpec: kn.legacySpec}
		procFreeBuffer.Call(uintptr(unsafe.Pointer(kn))) //nolint:errcheck // nothing to do.
		if k, err := t.openKey(c); err == nil {
			if der, err := getProperty(k, "SmartCardKeyCertificate"); err == nil && len(der) > 0 {
				if cert, err := x509.ParseCertificate(der); err == nil && cert.Issuer.CommonName == caName {
					c.cert = cert
				}
			}
			procFreeObject.Call(k) //nolint:errcheck // nothing to do.
		}
		out = append(out, c)
	}
}

func (t *Token) openKey(c container) (uintptr, error) {
	var k uintptr
	r, _, _ := procOpenKey.Call(t.prov, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(utf16(t.scope()+c.name))), uintptr(c.legacySpec), ncryptSilent)
	if r != 0 {
		return 0, status("NCryptOpenKey", r)
	}
	return k, nil
}

// Certificate implements scenroll.Token: the latest LibreDS certificate.
func (t *Token) Certificate() (*x509.Certificate, error) {
	cs, err := t.containers()
	if err != nil {
		return nil, err
	}
	var last *x509.Certificate
	for _, c := range cs {
		if c.cert != nil && (last == nil || c.cert.NotBefore.After(last.NotBefore)) {
			last = c.cert
		}
	}
	return last, nil
}

// GenerateKey implements scenroll.Token: an RSA 2048 key pair in a new
// container of the card; the PIN is checked here.
func (t *Token) GenerateKey() (crypto.Signer, error) {
	id := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, id); err != nil {
		return nil, fmt.Errorf("nom de conteneur : %w", err)
	}
	name := keyPrefix + hex.EncodeToString(id)
	var k uintptr
	if r, _, _ := procCreatePersistedKey.Call(t.prov, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(utf16("RSA"))),
		uintptr(unsafe.Pointer(utf16(t.scope()+name))), atKeyExchange, 0); r != 0 {
		return nil, status("NCryptCreatePersistedKey", r)
	}
	bits := uint32(2048)
	if r, _, _ := procSetProperty.Call(k, uintptr(unsafe.Pointer(utf16("Length"))), uintptr(unsafe.Pointer(&bits)), 4, 0); r != 0 {
		procFreeObject.Call(k) //nolint:errcheck // nothing to do.
		return nil, status("NCryptSetProperty(Length)", r)
	}
	if err := t.setPIN(k); err != nil {
		procFreeObject.Call(k) //nolint:errcheck // nothing to do.
		return nil, err
	}
	if r, _, _ := procFinalizeKey.Call(k, ncryptSilent); r != 0 {
		procFreeObject.Call(k) //nolint:errcheck // nothing to do.
		return nil, status("NCryptFinalizeKey", r)
	}
	t.newKey, t.newName = k, name
	pub, err := exportPublic(k)
	if err != nil {
		_ = t.Discard()
		return nil, err
	}
	return &signer{k: k, pub: pub}, nil
}

// exportPublic reads the public key (BCRYPT_RSAKEY_BLOB).
func exportPublic(k uintptr) (*rsa.PublicKey, error) {
	blobType := utf16("RSAPUBLICBLOB")
	var n uint32
	if r, _, _ := procExportKey.Call(k, 0, uintptr(unsafe.Pointer(blobType)), 0, 0, 0, uintptr(unsafe.Pointer(&n)), ncryptSilent); r != 0 {
		return nil, status("NCryptExportKey", r)
	}
	buf := make([]byte, n)
	if r, _, _ := procExportKey.Call(k, 0, uintptr(unsafe.Pointer(blobType)), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(n),
		uintptr(unsafe.Pointer(&n)), ncryptSilent); r != 0 {
		return nil, status("NCryptExportKey", r)
	}
	buf = buf[:n]
	if len(buf) < 24 || binary.LittleEndian.Uint32(buf) != 0x31415352 { // "RSA1"
		return nil, errors.New("clé publique du token illisible")
	}
	expLen, modLen := int(binary.LittleEndian.Uint32(buf[8:])), int(binary.LittleEndian.Uint32(buf[12:]))
	if expLen == 0 || expLen > 8 || len(buf) < 24+expLen+modLen {
		return nil, errors.New("clé publique du token illisible")
	}
	e := new(big.Int).SetBytes(buf[24 : 24+expLen])
	return &rsa.PublicKey{N: new(big.Int).SetBytes(buf[24+expLen : 24+expLen+modLen]), E: int(e.Int64())}, nil
}

// Discard implements scenroll.Token.
func (t *Token) Discard() error {
	if t.newKey == 0 {
		return nil
	}
	r, _, _ := procDeleteKey.Call(t.newKey, ncryptSilent) // frees the handle too
	t.newKey, t.newName = 0, ""
	return status("NCryptDeleteKey", r)
}

// Store implements scenroll.Token: the certificate in the new container,
// then the former LibreDS containers are deleted.
func (t *Token) Store(cert *x509.Certificate) error {
	if t.newKey == 0 {
		return errors.New("aucune clé générée")
	}
	r, _, _ := procSetProperty.Call(t.newKey, uintptr(unsafe.Pointer(utf16("SmartCardKeyCertificate"))),
		uintptr(unsafe.Pointer(&cert.Raw[0])), uintptr(len(cert.Raw)), 0)
	if err := status("NCryptSetProperty(SmartCardKeyCertificate)", r); err != nil {
		return err
	}
	cs, err := t.containers()
	if err != nil {
		return err
	}
	var errs []error
	for _, c := range cs {
		if c.name == t.newName || (c.cert == nil && !strings.HasPrefix(c.name, keyPrefix)) {
			continue
		}
		k, err := t.openKey(c)
		if err == nil {
			if err = t.setPIN(k); err == nil {
				r, _, _ := procDeleteKey.Call(k, ncryptSilent)
				err = status("NCryptDeleteKey", r)
			} else {
				procFreeObject.Call(k) //nolint:errcheck // nothing to do.
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s : %w", c.name, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("retirer les anciennes clés LibreDS : %w", errors.Join(errs...))
	}
	return nil
}

// signer signs with the new key (RSA PKCS#1 v1.5, SHA-256).
type signer struct {
	k   uintptr
	pub *rsa.PublicKey
}

func (s *signer) Public() crypto.PublicKey { return s.pub }

func (s *signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, pss := opts.(*rsa.PSSOptions); pss || opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, errors.New("seules les signatures RSA PKCS#1 v1.5 SHA-256 sont prises en charge")
	}
	padding := &struct{ alg *uint16 }{alg: utf16("SHA256")}
	sig := make([]byte, (s.pub.N.BitLen()+7)/8)
	var n uint32
	r, _, _ := procSignHash.Call(s.k, uintptr(unsafe.Pointer(padding)), uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		uintptr(unsafe.Pointer(&sig[0])), uintptr(len(sig)), uintptr(unsafe.Pointer(&n)), bcryptPadPKCS1|ncryptSilent)
	if err := status("NCryptSignHash", r); err != nil {
		return nil, err
	}
	sig = sig[:n]
	if err := rsa.VerifyPKCS1v15(s.pub, crypto.SHA256, digest, sig); err != nil {
		return nil, fmt.Errorf("signature du token invalide : %w", err)
	}
	return sig, nil
}
