// Package pivsim is a software PIV card for tests: the commands
// libreds-cli sends (SP 800-73-4 and Yubico's extensions), with factory
// defaults, PIN and PUK counters, management key mutual authentication,
// RSA 2048 keys and data objects.
package pivsim

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // G502: PIV default management key algorithm.
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"sync"
)

// Algorithms of the management key.
const (
	TDES   = 0x03
	AES192 = 0x0a
)

// Card is a simulated PIV card.
type Card struct {
	mu sync.Mutex
	// YubiKey answers Yubico's version, serial, metadata and management
	// key instructions.
	YubiKey bool
	Serial  uint32
	MgmtAlg byte
	// NoSetManagementKey refuses Yubico's management key instruction
	// (accepted by other cards too, such as Nitrokey 3).
	NoSetManagementKey bool

	PIN, PUK           string
	PINTries, PUKTries int
	MgmtKey            []byte
	Objects            map[string][]byte
	Keys               map[byte]*rsa.PrivateKey
	// Resets counts card resets (Close).
	Resets int

	selected    bool
	pinOK       bool
	mgmtOK      bool
	witness     []byte
	chain       []byte
	pending     []byte
	defaultMgmt []byte
}

// New returns a card with factory defaults.
func New(yubikey bool, alg byte) *Card {
	def := []byte{1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8}
	return &Card{YubiKey: yubikey, Serial: 12345678, MgmtAlg: alg, PIN: "123456", PUK: "12345678", PINTries: 3, PUKTries: 3,
		MgmtKey: def, Objects: map[string][]byte{}, Keys: map[byte]*rsa.PrivateKey{}, defaultMgmt: def}
}

// Close resets the card's security state, as a reader disconnect with
// reset does.
func (c *Card) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.selected, c.pinOK, c.mgmtOK, c.witness, c.chain, c.pending = false, false, false, nil, nil, nil
	c.Resets++
	return nil
}

func sw(code uint16) []byte { return []byte{byte(code >> 8), byte(code)} }

func ok(data []byte) []byte { return append(append([]byte(nil), data...), 0x90, 0x00) }

// Transmit runs one command.
func (c *Card) Transmit(apdu []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(apdu) < 4 {
		return sw(0x6700), nil
	}
	cla, ins, p1, p2 := apdu[0], apdu[1], apdu[2], apdu[3]
	var data []byte
	if len(apdu) > 5 {
		n := int(apdu[4])
		if len(apdu) < 5+n {
			return sw(0x6700), nil
		}
		data = apdu[5 : 5+n]
	}
	if ins == 0xc0 { // GET RESPONSE
		return c.respond(nil), nil
	}
	c.pending = nil
	if cla&0x10 != 0 {
		c.chain = append(c.chain, data...)
		return sw(0x9000), nil
	}
	if c.chain != nil {
		data = append(c.chain, data...)
		c.chain = nil
	}
	if ins == 0xa4 {
		if p1 == 0x04 && bytes.HasPrefix([]byte{0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00}, data) && len(data) >= 5 {
			c.selected = true
			return c.respond([]byte{0x61, 0x03, 0x4f, 0x01, 0x00}), nil
		}
		return sw(0x6a82), nil
	}
	if !c.selected {
		return sw(0x6d00), nil
	}
	out, code := c.run(ins, p1, p2, data)
	if code != 0x9000 {
		return sw(code), nil
	}
	return c.respond(out), nil
}

// respond sends at most 256 bytes, the rest by GET RESPONSE.
func (c *Card) respond(data []byte) []byte {
	if data == nil {
		data, c.pending = c.pending, nil
	}
	if len(data) <= 256 {
		return ok(data)
	}
	c.pending = append([]byte(nil), data[256:]...)
	n := len(c.pending)
	if n > 255 {
		n = 0
	}
	return append(append([]byte(nil), data[:256]...), 0x61, byte(n))
}

func (c *Card) block(key []byte) (cipher.Block, error) {
	if c.MgmtAlg == AES192 {
		return aes.NewCipher(key) //nolint:wrapcheck // test card.
	}
	return des.NewTripleDESCipher(key) //nolint:gosec,wrapcheck // test card.
}

func pinBytes(b []byte) (string, bool) {
	if len(b) != 8 {
		return "", false
	}
	return string(bytes.TrimRight(b, "\xff")), true
}

func (c *Card) run(ins, p1, p2 byte, data []byte) ([]byte, uint16) {
	switch ins {
	case 0xfd:
		if !c.YubiKey {
			return nil, 0x6d00
		}
		return []byte{5, 4, 3}, 0x9000
	case 0xf8:
		if !c.YubiKey {
			return nil, 0x6d00
		}
		return []byte{byte(c.Serial >> 24), byte(c.Serial >> 16), byte(c.Serial >> 8), byte(c.Serial)}, 0x9000
	case 0xf7:
		if !c.YubiKey || p2 != 0x9b {
			return nil, 0x6d00
		}
		return []byte{0x01, 0x01, c.MgmtAlg}, 0x9000
	case 0x20:
		return c.verify(p2, data)
	case 0x24:
		return c.changeRef(p2, data)
	case 0x2c:
		return c.resetRetry(p2, data)
	case 0x87:
		return c.authenticate(p1, p2, data)
	case 0x47:
		return c.generate(p2, data)
	case 0xcb:
		t := parse(data)
		v, found := c.Objects[string(t[0x5c])]
		if !found {
			return nil, 0x6a82
		}
		return tlv(0x53, v), 0x9000
	case 0xdb:
		if !c.mgmtOK {
			return nil, 0x6982
		}
		t := parse(data)
		if t[0x5c] == nil {
			return nil, 0x6a80
		}
		c.Objects[string(t[0x5c])] = append([]byte(nil), t[0x53]...)
		return nil, 0x9000
	case 0xff:
		if c.NoSetManagementKey {
			return nil, 0x6d00
		}
		if !c.mgmtOK {
			return nil, 0x6982
		}
		if len(data) != 3+24 || data[0] != c.MgmtAlg || data[1] != 0x9b || data[2] != 24 {
			return nil, 0x6a80
		}
		c.MgmtKey = append([]byte(nil), data[3:]...)
		return nil, 0x9000
	}
	return nil, 0x6d00
}

func (c *Card) verify(p2 byte, data []byte) ([]byte, uint16) {
	if p2 != 0x80 {
		return nil, 0x6a86
	}
	if len(data) == 0 {
		if c.pinOK {
			return nil, 0x9000
		}
		return nil, 0x63c0 | uint16(c.PINTries)
	}
	if c.PINTries == 0 {
		return nil, 0x6983
	}
	pin, valid := pinBytes(data)
	if !valid || pin != c.PIN {
		c.PINTries--
		c.pinOK = false
		return nil, 0x63c0 | uint16(c.PINTries)
	}
	c.PINTries, c.pinOK = 3, true
	return nil, 0x9000
}

func (c *Card) changeRef(p2 byte, data []byte) ([]byte, uint16) {
	if len(data) != 16 {
		return nil, 0x6a80
	}
	cur, tries := &c.PIN, &c.PINTries
	if p2 == 0x81 {
		cur, tries = &c.PUK, &c.PUKTries
	} else if p2 != 0x80 {
		return nil, 0x6a86
	}
	if *tries == 0 {
		return nil, 0x6983
	}
	old, _ := pinBytes(data[:8])
	n, _ := pinBytes(data[8:])
	if old != *cur {
		*tries--
		return nil, 0x63c0 | uint16(*tries)
	}
	*cur, *tries = n, 3
	return nil, 0x9000
}

func (c *Card) resetRetry(p2 byte, data []byte) ([]byte, uint16) {
	if p2 != 0x80 || len(data) != 16 {
		return nil, 0x6a80
	}
	if c.PUKTries == 0 {
		return nil, 0x6983
	}
	puk, _ := pinBytes(data[:8])
	if puk != c.PUK {
		c.PUKTries--
		return nil, 0x63c0 | uint16(c.PUKTries)
	}
	c.PIN, _ = pinBytes(data[8:])
	c.PINTries, c.PUKTries = 3, 3
	return nil, 0x9000
}

func (c *Card) authenticate(p1, p2 byte, data []byte) ([]byte, uint16) {
	t := parse(parse(data)[0x7c])
	if p2 == 0x9b {
		if p1 != c.MgmtAlg {
			return nil, 0x6a86
		}
		blk, err := c.block(c.MgmtKey)
		if err != nil {
			return nil, 0x6f00
		}
		bs := blk.BlockSize()
		if w, has := t[0x80]; has && len(w) == 0 {
			c.witness = make([]byte, bs)
			_, _ = rand.Read(c.witness)
			enc := make([]byte, bs)
			blk.Encrypt(enc, c.witness)
			return tlv(0x7c, tlv(0x80, enc)), 0x9000
		}
		if c.witness == nil || !bytes.Equal(t[0x80], c.witness) || len(t[0x81]) != bs {
			c.witness, c.mgmtOK = nil, false
			return nil, 0x6982
		}
		c.witness, c.mgmtOK = nil, true
		enc := make([]byte, bs)
		blk.Encrypt(enc, t[0x81])
		return tlv(0x7c, tlv(0x82, enc)), 0x9000
	}
	k := c.Keys[p2]
	if k == nil {
		return nil, 0x6a80
	}
	if p1 != 0x07 {
		return nil, 0x6a86
	}
	if !c.pinOK {
		return nil, 0x6982
	}
	in := t[0x81]
	if len(in) != 256 {
		return nil, 0x6a80
	}
	m := new(big.Int).SetBytes(in)
	s := new(big.Int).Exp(m, k.D, k.N)
	return tlv(0x7c, tlv(0x82, s.FillBytes(make([]byte, 256)))), 0x9000
}

func (c *Card) generate(p2 byte, data []byte) ([]byte, uint16) {
	if !c.mgmtOK {
		return nil, 0x6982
	}
	t := parse(parse(data)[0xac])
	if !bytes.Equal(t[0x80], []byte{0x07}) {
		return nil, 0x6a80
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, 0x6f00
	}
	c.Keys[p2] = k
	pub := append(tlv(0x81, k.N.Bytes()), tlv(0x82, big.NewInt(int64(k.E)).Bytes())...)
	return tlv(0x7f49, pub), 0x9000
}

// ResetCount returns how many times the card was reset.
func (c *Card) ResetCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Resets
}

// ManagementKeyIsDefault reports whether the factory management key is
// still set.
func (c *Card) ManagementKeyIsDefault() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Equal(c.MgmtKey, c.defaultMgmt)
}

func tlv(tag uint16, v []byte) []byte {
	var out []byte
	if tag > 0xff {
		out = append(out, byte(tag>>8), byte(tag))
	} else {
		out = append(out, byte(tag))
	}
	switch n := len(v); {
	case n < 0x80:
		out = append(out, byte(n))
	case n <= 0xff:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, v...)
}

var errTLV = errors.New("bad TLV")

func parse(b []byte) map[uint16][]byte {
	out, _ := parseErr(b)
	return out
}

func parseErr(b []byte) (map[uint16][]byte, error) {
	out := map[uint16][]byte{}
	for len(b) > 0 {
		tag := uint16(b[0])
		b = b[1:]
		if (tag == 0x5f || tag == 0x7f) && len(b) > 0 {
			tag = tag<<8 | uint16(b[0])
			b = b[1:]
		}
		if len(b) == 0 {
			return out, errTLV
		}
		n := int(b[0])
		b = b[1:]
		if n == 0x81 && len(b) > 0 {
			n, b = int(b[0]), b[1:]
		} else if n == 0x82 && len(b) > 1 {
			n, b = int(b[0])<<8|int(b[1]), b[2:]
		}
		if len(b) < n {
			return out, errTLV
		}
		if _, dup := out[tag]; !dup {
			out[tag] = b[:n]
		}
		b = b[n:]
	}
	return out, nil
}
