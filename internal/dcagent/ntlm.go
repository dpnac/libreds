package dcagent

import (
	"crypto/des" //nolint:gosec // MS-CHAP / NTLM responses are DES by definition.
	"encoding/binary"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck,gosec // the NT hash is MD4 by definition.
)

// ntHash is MD4 of the UTF-16LE password.
func ntHash(password string) []byte {
	u := utf16.Encode([]rune(password))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	h := md4.New() //nolint:gosec // see the import.
	h.Write(b)
	return h.Sum(nil)
}

// desKey spreads 7 bytes over the 8 bytes of a DES key.
func desKey(k []byte) []byte {
	return []byte{
		k[0],
		k[0]<<7 | k[1]>>1,
		k[1]<<6 | k[2]>>2,
		k[2]<<5 | k[3]>>3,
		k[3]<<4 | k[4]>>4,
		k[4]<<3 | k[5]>>5,
		k[5]<<2 | k[6]>>6,
		k[6] << 1,
	}
}

// ntResponse is the 24-byte challenge response of MS-CHAP (RFC 2759
// ChallengeResponse) for an 8-byte challenge.
func ntResponse(password string, challenge []byte) []byte {
	h := append(ntHash(password), make([]byte, 5)...)
	out := make([]byte, 24)
	for i := range 3 {
		c, _ := des.NewCipher(desKey(h[7*i : 7*i+7])) //nolint:gosec // see the import.
		c.Encrypt(out[8*i:], challenge)
	}
	return out
}
