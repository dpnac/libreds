//go:build (linux || darwin) && (amd64 || arm64)

// Package p11 drives a token through a PKCS#11 module (p11-kit's proxy,
// OpenSC, or the maker's library) without cgo: the module is loaded with
// purego. It implements scenroll.Token: key pair made on the token, PIN
// checked by the token, certificate written next to the key.
package p11

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"github.com/ebitengine/purego"

	"github.com/dpnac/libreds/internal/scenroll"
)

// ulong is CK_ULONG: C's unsigned long, 64 bits on the platforms built
// (linux and darwin, amd64 and arm64).
type ulong = uint

// Return values.
const (
	ckrOK                         ulong = 0x000
	ckrFunctionNotSupported       ulong = 0x054
	ckrPINIncorrect               ulong = 0x0A0
	ckrPINInvalid                 ulong = 0x0A1
	ckrPINLenRange                ulong = 0x0A2
	ckrPINLocked                  ulong = 0x0A4
	ckrUserAlreadyLoggedIn        ulong = 0x100
	ckrCryptokiAlreadyInitialized ulong = 0x191
)

// Functions of CK_FUNCTION_LIST, by position.
const (
	fnInitialize        = 0
	fnFinalize          = 1
	fnGetSlotList       = 4
	fnGetSlotInfo       = 5
	fnGetTokenInfo      = 6
	fnGetMechanismList  = 7
	fnSetPIN            = 11
	fnOpenSession       = 12
	fnCloseSession      = 13
	fnLogin             = 18
	fnLogout            = 19
	fnCreateObject      = 20
	fnDestroyObject     = 22
	fnGetAttributeValue = 24
	fnFindObjectsInit   = 26
	fnFindObjects       = 27
	fnFindObjectsFinal  = 28
	fnSignInit          = 42
	fnSign              = 43
	fnGenerateKeyPair   = 59
)

// Flags, attributes, classes and mechanisms.
const (
	ckfOSLockingOK    ulong = 0x2
	ckfTokenPresent   ulong = 0x1
	ckfRWSession      ulong = 0x2
	ckfSerialSession  ulong = 0x4
	ckfWriteProtected ulong = 0x2
	ckfUserPINInit    ulong = 0x8
	ckfProtectedPath  ulong = 0x100
	ckfTokenInit      ulong = 0x400
	ckfPINFinalTry    ulong = 0x20000
	ckfPINLocked      ulong = 0x40000

	ckuUser ulong = 1

	ckaClass           ulong = 0x000
	ckaToken           ulong = 0x001
	ckaPrivate         ulong = 0x002
	ckaLabel           ulong = 0x003
	ckaValue           ulong = 0x011
	ckaCertificateType ulong = 0x080
	ckaIssuer          ulong = 0x081
	ckaSerialNumber    ulong = 0x082
	ckaKeyType         ulong = 0x100
	ckaSubject         ulong = 0x101
	ckaID              ulong = 0x102
	ckaSensitive       ulong = 0x103
	ckaDecrypt         ulong = 0x105
	ckaSign            ulong = 0x108
	ckaVerify          ulong = 0x10A
	ckaModulus         ulong = 0x120
	ckaModulusBits     ulong = 0x121
	ckaPublicExponent  ulong = 0x122
	ckaExtractable     ulong = 0x162

	ckoCertificate ulong = 1
	ckoPublicKey   ulong = 2
	ckoPrivateKey  ulong = 3
	ckkRSA         ulong = 0
	ckcX509        ulong = 0

	ckmRSAKeyPairGen ulong = 0x0
	ckmRSAPKCS       ulong = 0x1

	unavailable = ^ulong(0)
)

// Label marks the keys and certificates LibreDS writes.
const Label = "LibreDS"

// caName is the subject of the smart card authority (internal/smartcard).
const caName = "LibreDS Smart Card CA"

// Error is a PKCS#11 function's refusal.
type Error struct {
	Func string
	RV   ulong
}

func (e *Error) Error() string {
	names := map[ulong]string{
		0x003: "erreur générale du token", 0x005: "erreur du module", 0x006: "erreur du module",
		0x030: "erreur du token", 0x031: "mémoire du token pleine", 0x032: "token retiré",
		0x054: "fonction non prise en charge", 0x070: "mécanisme non pris en charge",
		0x0A0: "code PIN incorrect", 0x0A1: "code PIN invalide", 0x0A2: "longueur du code PIN refusée",
		0x0A3: "code PIN expiré", 0x0A4: "code PIN bloqué", 0x0B3: "session fermée", 0x0E0: "token absent",
		0x0E1: "token non reconnu", 0x0E2: "token protégé en écriture", 0x101: "session non ouverte",
		0x190: "module non initialisé", 0x0D1: "modèle d'objet refusé", 0x0D0: "modèle d'objet incomplet",
	}
	if n, ok := names[e.RV]; ok {
		return fmt.Sprintf("%s : %s (0x%X)", e.Func, n, e.RV)
	}
	return fmt.Sprintf("%s : erreur PKCS#11 0x%X", e.Func, e.RV)
}

// Module is a loaded PKCS#11 library.
type Module struct {
	Path string
	lib  uintptr
	list unsafe.Pointer // CK_FUNCTION_LIST*
}

// DefaultModules are tried in order: p11-kit's proxy (every module the
// system registered: OpenSC, the makers' libraries), then OpenSC.
func DefaultModules() []string {
	if runtime.GOOS == "darwin" {
		return []string{"/Library/OpenSC/lib/opensc-pkcs11.so", "/opt/homebrew/lib/opensc-pkcs11.so", "/usr/local/lib/opensc-pkcs11.so"}
	}
	return []string{
		"/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so", "/usr/lib/aarch64-linux-gnu/p11-kit-proxy.so",
		"/usr/lib64/p11-kit-proxy.so", "/usr/lib/p11-kit-proxy.so", "libp11-kit.so.0",
		"/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so", "/usr/lib/aarch64-linux-gnu/opensc-pkcs11.so", "/usr/lib64/opensc-pkcs11.so",
	}
}

// Load opens a PKCS#11 module and initializes it.
func Load(path string) (*Module, error) {
	lib, err := purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, fmt.Errorf("charger %s : %w", path, err)
	}
	sym, err := purego.Dlsym(lib, "C_GetFunctionList")
	if err != nil {
		_ = purego.Dlclose(lib)
		return nil, fmt.Errorf("%s n'est pas un module PKCS#11 : %w", path, err)
	}
	m := &Module{Path: path, lib: lib}
	if rv := ulong(syscallN(sym, uintptr(unsafe.Pointer(&m.list)))); rv != ckrOK || m.list == nil {
		_ = purego.Dlclose(lib)
		return nil, &Error{Func: "C_GetFunctionList", RV: rv}
	}
	// The module may be used by several threads: OS locking.
	args := &struct {
		create, destroy, lock, unlock uintptr
		flags                         ulong
		reserved                      uintptr
	}{flags: ckfOSLockingOK}
	if rv := ulong(m.call(fnInitialize, uintptr(unsafe.Pointer(args)))); rv != ckrOK && rv != ckrCryptokiAlreadyInitialized {
		_ = purego.Dlclose(lib)
		return nil, &Error{Func: "C_Initialize", RV: rv}
	}
	return m, nil
}

// LoadDefault loads the first default module present.
func LoadDefault() (*Module, error) {
	var errs []error
	for _, p := range DefaultModules() {
		if strings.HasPrefix(p, "/") {
			if _, err := os.Stat(p); err != nil {
				continue
			}
		}
		m, err := Load(p)
		if err == nil {
			return m, nil
		}
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		return nil, errors.New("aucun module PKCS#11 trouvé : installez p11-kit et OpenSC (« sudo apt install p11-kit opensc-pkcs11 ») " +
			"ou la bibliothèque du fabricant, et indiquez-la avec --module")
	}
	return nil, errors.Join(errs...)
}

// Close finalizes and unloads the module.
func (m *Module) Close() error {
	m.call(fnFinalize, 0)
	if err := purego.Dlclose(m.lib); err != nil {
		return fmt.Errorf("décharger %s : %w", m.Path, err)
	}
	return nil
}

// syscallN calls a C function; the objects its pointer arguments point
// to are kept on the heap and alive during the call.
//
//go:uintptrescapes
func syscallN(fn uintptr, args ...uintptr) uintptr {
	r, _, _ := purego.SyscallN(fn, args...)
	return r
}

// call calls the function at position i of the function list.
//
//go:uintptrescapes
func (m *Module) call(i int, args ...uintptr) uintptr {
	fn := *(*uintptr)(unsafe.Add(m.list, unsafe.Sizeof(uintptr(0))*uintptr(1+i)))
	r, _, _ := purego.SyscallN(fn, args...)
	return r
}

// check turns a return value into an error.
func check(name string, rv uintptr) error {
	if ulong(rv) == ckrOK {
		return nil
	}
	return &Error{Func: name, RV: ulong(rv)}
}

// tokenInfo is CK_TOKEN_INFO (same layout as C on LP64).
type tokenInfo struct {
	label, manufacturer        [32]byte
	model, serial              [16]byte
	flags                      ulong
	maxSessions, sessions      ulong
	maxRWSessions, rwSessions  ulong
	maxPINLen, minPINLen       ulong
	totalPublic, freePublic    ulong
	totalPrivate, freePrivate  ulong
	hardwareVersion, fwVersion [2]byte
	utcTime                    [16]byte
}

// slotInfo is CK_SLOT_INFO.
type slotInfo struct {
	description                [64]byte
	manufacturer               [32]byte
	flags                      ulong
	hardwareVersion, fwVersion [2]byte
}

func text(b []byte) string { return strings.TrimRight(strings.TrimSpace(string(b)), "\x00 ") }

// Slot is a slot holding a token able to make and use RSA keys.
type Slot struct {
	ID          ulong
	Description string // of the slot (the reader)
	Label       string // of the token
	Model       string // maker and model
	Serial      string
	Version     string // firmware
	flags       ulong
	minPIN      int
	maxPIN      int
}

// Name describes the slot for the user.
func (s Slot) Name() string {
	if s.Label != "" {
		return fmt.Sprintf("%s (%s, %s)", s.Label, s.Model, s.Description)
	}
	return fmt.Sprintf("%s (%s)", s.Model, s.Description)
}

// Tokens lists the slots holding a token that can make RSA keys.
func (m *Module) Tokens() ([]Slot, error) {
	var n ulong
	if err := check("C_GetSlotList", m.call(fnGetSlotList, 1, 0, uintptr(unsafe.Pointer(&n)))); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	ids := make([]ulong, n)
	if err := check("C_GetSlotList", m.call(fnGetSlotList, 1, uintptr(unsafe.Pointer(&ids[0])), uintptr(unsafe.Pointer(&n)))); err != nil {
		return nil, err
	}
	var out []Slot
	for _, id := range ids[:n] {
		si, ti := &slotInfo{}, &tokenInfo{}
		if m.call(fnGetSlotInfo, uintptr(id), uintptr(unsafe.Pointer(si))) != 0 || si.flags&ckfTokenPresent == 0 {
			continue
		}
		if m.call(fnGetTokenInfo, uintptr(id), uintptr(unsafe.Pointer(ti))) != 0 {
			continue
		}
		if ti.flags&ckfTokenInit == 0 || ti.flags&ckfWriteProtected != 0 || !m.rsaCapable(id) {
			continue
		}
		model := strings.TrimSpace(text(ti.manufacturer[:]) + " " + text(ti.model[:]))
		out = append(out, Slot{
			ID: id, Description: text(si.description[:]), Label: text(ti.label[:]), Model: model,
			Serial: text(ti.serial[:]), Version: fmt.Sprintf("%d.%d", ti.fwVersion[0], ti.fwVersion[1]),
			flags: ti.flags, minPIN: pinLen(ti.minPINLen), maxPIN: pinLen(ti.maxPINLen),
		})
	}
	return out, nil
}

func pinLen(v ulong) int {
	if v == unavailable || v > 255 {
		return 0
	}
	return int(v)
}

// rsaCapable tells whether the slot's token makes RSA key pairs and signs
// with them (p11-kit's trust module, for instance, does not).
func (m *Module) rsaCapable(id ulong) bool {
	var n ulong
	if m.call(fnGetMechanismList, uintptr(id), 0, uintptr(unsafe.Pointer(&n))) != 0 || n == 0 {
		return false
	}
	mechs := make([]ulong, n)
	if m.call(fnGetMechanismList, uintptr(id), uintptr(unsafe.Pointer(&mechs[0])), uintptr(unsafe.Pointer(&n))) != 0 {
		return false
	}
	gen, sign := false, false
	for _, mech := range mechs[:n] {
		gen = gen || mech == ckmRSAKeyPairGen
		sign = sign || mech == ckmRSAPKCS
	}
	return gen && sign
}

// Find picks the token to enroll: the only one, or the one whose name
// contains filter.
func (m *Module) Find(filter string) (Slot, error) {
	slots, err := m.Tokens()
	if err != nil {
		return Slot{}, err
	}
	var match []Slot
	for _, s := range slots {
		if filter == "" || strings.Contains(strings.ToLower(s.Name()+" "+s.Serial), strings.ToLower(filter)) {
			match = append(match, s)
		}
	}
	switch len(match) {
	case 1:
		return match[0], nil
	case 0:
		if filter != "" && len(slots) > 0 {
			return Slot{}, fmt.Errorf("aucun token ne correspond à %q (présents : %s)", filter, names(slots))
		}
		return Slot{}, fmt.Errorf("aucun token trouvé par %s : branchez-le, ou indiquez la bibliothèque du fabricant avec --module", m.Path)
	}
	return Slot{}, fmt.Errorf("plusieurs tokens présents (%s) : choisissez-en un avec --reader", names(match))
}

func names(slots []Slot) string {
	n := make([]string, len(slots))
	for i, s := range slots {
		n[i] = s.Name()
	}
	return strings.Join(n, ", ")
}

// attribute is CK_ATTRIBUTE.
type attribute struct {
	typ    ulong
	value  unsafe.Pointer
	length ulong
}

// attr is an attribute being built.
type attr struct {
	typ ulong
	val []byte
}

func boolAttr(t ulong, v bool) attr {
	if v {
		return attr{t, []byte{1}}
	}
	return attr{t, []byte{0}}
}

func ulongAttr(t, v ulong) attr {
	b := make([]byte, unsafe.Sizeof(v))
	binary.NativeEndian.PutUint64(b, uint64(v))
	return attr{t, b}
}

// template lays attributes out for C; keep it alive during the call.
func template(attrs []attr) []attribute {
	out := make([]attribute, len(attrs))
	for i, a := range attrs {
		out[i] = attribute{typ: a.typ, length: ulong(len(a.val))}
		if len(a.val) > 0 {
			out[i].value = unsafe.Pointer(&a.val[0])
		}
	}
	return out
}

func tmplPtr(t []attribute) uintptr {
	if len(t) == 0 {
		return 0
	}
	return uintptr(unsafe.Pointer(&t[0]))
}

// Token is an open session on a token, implementing scenroll.Token.
type Token struct {
	m        *Module
	slot     Slot
	session  ulong
	loggedIn bool
	// The key pair GenerateKey made.
	newID         []byte
	newPub, newPr ulong
}

var _ scenroll.Token = (*Token)(nil)

// Open opens a read-write session on the slot's token.
func (m *Module) Open(s Slot) (*Token, error) {
	if s.flags&ckfProtectedPath != 0 {
		return nil, errors.New("ce token demande son code PIN sur le clavier du lecteur : non pris en charge")
	}
	t := &Token{m: m, slot: s}
	if err := check("C_OpenSession", m.call(fnOpenSession, uintptr(s.ID), uintptr(ckfRWSession|ckfSerialSession), 0, 0,
		uintptr(unsafe.Pointer(&t.session)))); err != nil {
		return nil, err
	}
	return t, nil
}

// Close logs out and closes the session.
func (t *Token) Close() error {
	if t.loggedIn {
		t.m.call(fnLogout, uintptr(t.session))
	}
	return check("C_CloseSession", t.m.call(fnCloseSession, uintptr(t.session)))
}

// Describe implements scenroll.Token.
func (t *Token) Describe() (serial, model, version string) {
	model = t.slot.Model
	if model == "" {
		model = t.slot.Label
	}
	return t.slot.Serial, model, t.slot.Version
}

// PINLength implements scenroll.Token.
func (t *Token) PINLength() (minLen, maxLen int) { return t.slot.minPIN, t.slot.maxPIN }

// PINState implements scenroll.Token: from the token's flags, which do
// not tell the tries left.
func (t *Token) PINState() (locked, finalTry, known bool, err error) {
	ti := &tokenInfo{}
	if err := check("C_GetTokenInfo", t.m.call(fnGetTokenInfo, uintptr(t.slot.ID), uintptr(unsafe.Pointer(ti)))); err != nil {
		return false, false, false, err
	}
	return ti.flags&ckfPINLocked != 0, ti.flags&ckfPINFinalTry != 0, false, nil
}

// CanChangePIN implements scenroll.Token.
func (t *Token) CanChangePIN() bool { return true }

// pinErr maps a refused PIN.
func pinErr(name string, rv uintptr) error {
	switch ulong(rv) {
	case ckrOK:
		return nil
	case ckrPINIncorrect, ckrPINInvalid, ckrPINLenRange:
		return scenroll.ErrWrongPIN
	case ckrPINLocked:
		return scenroll.ErrPINLocked
	}
	return &Error{Func: name, RV: ulong(rv)}
}

func bytePtr(b []byte) uintptr {
	if len(b) == 0 {
		return 0
	}
	return uintptr(unsafe.Pointer(&b[0]))
}

// Login implements scenroll.Token.
func (t *Token) Login(pin string) error {
	if t.loggedIn {
		t.m.call(fnLogout, uintptr(t.session))
		t.loggedIn = false
	}
	p := []byte(pin)
	rv := t.m.call(fnLogin, uintptr(t.session), uintptr(ckuUser), bytePtr(p), uintptr(len(p)))
	if ulong(rv) == ckrUserAlreadyLoggedIn {
		rv = 0
	}
	if err := pinErr("C_Login", rv); err != nil {
		return err
	}
	t.loggedIn = true
	return nil
}

// ChangePIN implements scenroll.Token.
func (t *Token) ChangePIN(oldPIN, newPIN string) error {
	o, n := []byte(oldPIN), []byte(newPIN)
	rv := t.m.call(fnSetPIN, uintptr(t.session), bytePtr(o), uintptr(len(o)), bytePtr(n), uintptr(len(n)))
	if ulong(rv) == ckrPINLenRange || ulong(rv) == ckrPINInvalid {
		return errors.New("le token refuse ce code PIN (longueur ou caractères)")
	}
	return check("C_SetPIN", rv)
}

// find lists the objects matching the attributes.
func (t *Token) find(attrs ...attr) ([]ulong, error) {
	tmpl := template(attrs)
	if err := check("C_FindObjectsInit", t.m.call(fnFindObjectsInit, uintptr(t.session), tmplPtr(tmpl), uintptr(len(tmpl)))); err != nil {
		return nil, err
	}
	runtime.KeepAlive(attrs)
	defer t.m.call(fnFindObjectsFinal, uintptr(t.session))
	var out []ulong
	buf := make([]ulong, 32)
	for {
		var n ulong
		if err := check("C_FindObjects", t.m.call(fnFindObjects, uintptr(t.session), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
			uintptr(unsafe.Pointer(&n)))); err != nil {
			return nil, err
		}
		out = append(out, buf[:n]...)
		if n < ulong(len(buf)) {
			return out, nil
		}
	}
}

// get reads attributes of an object (nil: unavailable).
func (t *Token) get(obj ulong, types ...ulong) ([][]byte, error) {
	tmpl := make([]attribute, len(types))
	for i, ty := range types {
		tmpl[i].typ = ty
	}
	// Lengths first; an unavailable attribute is not an error here.
	t.m.call(fnGetAttributeValue, uintptr(t.session), uintptr(obj), tmplPtr(tmpl), uintptr(len(tmpl)))
	bufs := make([][]byte, len(types))
	for i := range tmpl {
		if tmpl[i].length == unavailable || tmpl[i].length > 1<<20 {
			tmpl[i].length = 0
			continue
		}
		bufs[i] = make([]byte, tmpl[i].length)
		if len(bufs[i]) > 0 {
			tmpl[i].value = unsafe.Pointer(&bufs[i][0])
		}
	}
	if err := check("C_GetAttributeValue", t.m.call(fnGetAttributeValue, uintptr(t.session), uintptr(obj), tmplPtr(tmpl),
		uintptr(len(tmpl)))); err != nil {
		return nil, err
	}
	runtime.KeepAlive(bufs)
	return bufs, nil
}

// libredsCerts returns the certificates the authority issued on the
// token, with their object handle and CKA_ID.
func (t *Token) libredsCerts() ([]tokenCert, error) {
	objs, err := t.find(ulongAttr(ckaClass, ckoCertificate))
	if err != nil {
		return nil, err
	}
	var out []tokenCert
	for _, o := range objs {
		v, err := t.get(o, ckaValue, ckaID)
		if err != nil || len(v[0]) == 0 {
			continue
		}
		c, err := x509.ParseCertificate(v[0])
		if err != nil || c.Issuer.CommonName != caName {
			continue
		}
		out = append(out, tokenCert{obj: o, id: v[1], cert: c})
	}
	return out, nil
}

type tokenCert struct {
	obj  ulong
	id   []byte
	cert *x509.Certificate
}

// Certificate implements scenroll.Token: the latest LibreDS certificate.
func (t *Token) Certificate() (*x509.Certificate, error) {
	certs, err := t.libredsCerts()
	if err != nil {
		return nil, err
	}
	var last *x509.Certificate
	for _, c := range certs {
		if last == nil || c.cert.NotBefore.After(last.NotBefore) {
			last = c.cert
		}
	}
	return last, nil
}

// GenerateKey implements scenroll.Token: an RSA 2048 key pair kept on
// the token, private, sensitive, never extractable.
func (t *Token) GenerateKey() (crypto.Signer, error) {
	id := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, id); err != nil {
		return nil, fmt.Errorf("identifiant de clé : %w", err)
	}
	label := []byte(Label)
	pub := template([]attr{
		ulongAttr(ckaClass, ckoPublicKey), ulongAttr(ckaKeyType, ckkRSA), boolAttr(ckaToken, true), boolAttr(ckaVerify, true),
		ulongAttr(ckaModulusBits, 2048), {ckaPublicExponent, []byte{1, 0, 1}}, {ckaLabel, label}, {ckaID, id},
	})
	priv := template([]attr{
		ulongAttr(ckaClass, ckoPrivateKey), ulongAttr(ckaKeyType, ckkRSA), boolAttr(ckaToken, true), boolAttr(ckaPrivate, true),
		boolAttr(ckaSensitive, true), boolAttr(ckaExtractable, false), boolAttr(ckaSign, true), boolAttr(ckaDecrypt, true),
		{ckaLabel, label}, {ckaID, id},
	})
	mech := &struct {
		mech   ulong
		param  uintptr
		length ulong
	}{mech: ckmRSAKeyPairGen}
	var hPub, hPriv ulong
	rv := t.m.call(fnGenerateKeyPair, uintptr(t.session), uintptr(unsafe.Pointer(mech)), tmplPtr(pub), uintptr(len(pub)),
		tmplPtr(priv), uintptr(len(priv)), uintptr(unsafe.Pointer(&hPub)), uintptr(unsafe.Pointer(&hPriv)))
	runtime.KeepAlive(pub)
	runtime.KeepAlive(priv)
	if err := check("C_GenerateKeyPair", rv); err != nil {
		return nil, err
	}
	t.newID, t.newPub, t.newPr = id, hPub, hPriv
	v, err := t.get(hPub, ckaModulus, ckaPublicExponent)
	if err != nil || len(v[0]) == 0 || len(v[1]) == 0 || len(v[1]) > 8 {
		_ = t.Discard()
		return nil, errors.Join(errors.New("clé publique générée illisible"), err)
	}
	e := new(big.Int).SetBytes(v[1])
	return &signer{t: t, key: hPriv, pub: &rsa.PublicKey{N: new(big.Int).SetBytes(v[0]), E: int(e.Int64())}}, nil
}

// Discard implements scenroll.Token.
func (t *Token) Discard() error {
	if t.newID == nil {
		return nil
	}
	err := errors.Join(
		check("C_DestroyObject", t.m.call(fnDestroyObject, uintptr(t.session), uintptr(t.newPr))),
		check("C_DestroyObject", t.m.call(fnDestroyObject, uintptr(t.session), uintptr(t.newPub))))
	t.newID = nil
	return err
}

// Store implements scenroll.Token: the certificate next to the new key,
// then the former LibreDS keys and certificates are removed.
func (t *Token) Store(cert *x509.Certificate) error {
	if t.newID == nil {
		return errors.New("aucune clé générée")
	}
	serial, err := asn1.Marshal(cert.SerialNumber)
	if err != nil {
		return fmt.Errorf("numéro de série : %w", err)
	}
	tmpl := template([]attr{
		ulongAttr(ckaClass, ckoCertificate), ulongAttr(ckaCertificateType, ckcX509), boolAttr(ckaToken, true), boolAttr(ckaPrivate, false),
		{ckaLabel, []byte(Label)}, {ckaID, t.newID}, {ckaSubject, cert.RawSubject}, {ckaIssuer, cert.RawIssuer},
		{ckaSerialNumber, serial}, {ckaValue, cert.Raw},
	})
	var obj ulong
	rv := t.m.call(fnCreateObject, uintptr(t.session), tmplPtr(tmpl), uintptr(len(tmpl)), uintptr(unsafe.Pointer(&obj)))
	runtime.KeepAlive(tmpl)
	runtime.KeepAlive(cert)
	if err := check("C_CreateObject", rv); err != nil {
		return err
	}
	return t.removeFormer()
}

// removeFormer removes the LibreDS certificates other than the new one,
// their keys, and LibreDS keys left without a certificate.
func (t *Token) removeFormer() error {
	var errs []error
	destroy := func(o ulong) {
		if err := check("C_DestroyObject", t.m.call(fnDestroyObject, uintptr(t.session), uintptr(o))); err != nil {
			errs = append(errs, err)
		}
	}
	certs, err := t.libredsCerts()
	if err != nil {
		return err
	}
	for _, c := range certs {
		if string(c.id) == string(t.newID) {
			continue
		}
		destroy(c.obj)
		if len(c.id) == 0 {
			continue
		}
		for _, class := range []ulong{ckoPrivateKey, ckoPublicKey} {
			keys, err := t.find(ulongAttr(ckaClass, class), attr{ckaID, c.id})
			if err != nil {
				errs = append(errs, err)
				continue
			}
			for _, k := range keys {
				destroy(k)
			}
		}
	}
	for _, class := range []ulong{ckoPrivateKey, ckoPublicKey} {
		keys, err := t.find(ulongAttr(ckaClass, class), attr{ckaLabel, []byte(Label)})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, k := range keys {
			if v, err := t.get(k, ckaID); err == nil && string(v[0]) != string(t.newID) {
				destroy(k)
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("retirer les anciennes clés LibreDS : %w", errors.Join(errs...))
	}
	return nil
}

// signer signs with the new private key (RSA PKCS#1 v1.5, SHA-256).
type signer struct {
	t   *Token
	key ulong
	pub *rsa.PublicKey
}

func (s *signer) Public() crypto.PublicKey { return s.pub }

// sha256Prefix is the DigestInfo header of a SHA-256 digest.
var sha256Prefix = []byte{0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20}

func (s *signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, pss := opts.(*rsa.PSSOptions); pss || opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, errors.New("seules les signatures RSA PKCS#1 v1.5 SHA-256 sont prises en charge")
	}
	data := append(append([]byte{}, sha256Prefix...), digest...)
	mech := &struct {
		mech   ulong
		param  uintptr
		length ulong
	}{mech: ckmRSAPKCS}
	if err := check("C_SignInit", s.t.m.call(fnSignInit, uintptr(s.t.session), uintptr(unsafe.Pointer(mech)), uintptr(s.key))); err != nil {
		return nil, err
	}
	sig := make([]byte, (s.pub.N.BitLen()+7)/8)
	n := ulong(len(sig))
	rv := s.t.m.call(fnSign, uintptr(s.t.session), uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)),
		uintptr(unsafe.Pointer(&sig[0])), uintptr(unsafe.Pointer(&n)))
	if err := check("C_Sign", rv); err != nil {
		return nil, err
	}
	sig = sig[:n]
	if err := rsa.VerifyPKCS1v15(s.pub, crypto.SHA256, digest, sig); err != nil {
		return nil, fmt.Errorf("signature du token invalide : %w", err)
	}
	return sig, nil
}
