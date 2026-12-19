package samba

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/go-ldap/ldap/v3"
)

// guidString formats a binary objectGUID (mixed-endian) as a UUID string.
func guidString(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x",
		binary.LittleEndian.Uint32(b[0:4]),
		binary.LittleEndian.Uint16(b[4:6]),
		binary.LittleEndian.Uint16(b[6:8]),
		b[8:10], b[10:16])
}

// guidBytes parses a UUID string into the objectGUID byte order.
func guidBytes(s string) ([]byte, error) {
	h, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(h) != 16 || strings.Count(s, "-") != 4 {
		return nil, errors.New("invalid object id")
	}
	b := make([]byte, 16)
	binary.LittleEndian.PutUint32(b[0:4], binary.BigEndian.Uint32(h[0:4]))
	binary.LittleEndian.PutUint16(b[4:6], binary.BigEndian.Uint16(h[4:6]))
	binary.LittleEndian.PutUint16(b[6:8], binary.BigEndian.Uint16(h[6:8]))
	copy(b[8:], h[8:])
	return b, nil
}

// ldapBinary escapes bytes for an LDAP filter value.
func ldapBinary(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		fmt.Fprintf(&sb, "\\%02x", c)
	}
	return sb.String()
}

// fileTime converts an AD FILETIME (100 ns since 1601) to a time. Zero and
// "never" (max int64) return nil.
func fileTime(s string) *time.Time {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n == 1<<63-1 {
		return nil
	}
	const epochDiff = 116444736000000000 // 1601-01-01 to 1970-01-01 in 100 ns
	t := time.Unix(0, (n-epochDiff)*100).UTC()
	return &t
}

// toFileTime is the inverse of fileTime; nil or zero means "never".
func toFileTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "0"
	}
	return strconv.FormatInt(t.UnixNano()/100+116444736000000000, 10)
}

// generalizedTime parses whenCreated / whenChanged (20260102150405.0Z).
func generalizedTime(s string) time.Time {
	t, err := time.Parse("20060102150405.0Z", s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// unicodePwd encodes a password for the unicodePwd attribute.
func unicodePwd(p string) string {
	u := utf16.Encode([]rune(`"` + p + `"`))
	b := make([]byte, len(u)*2)
	for i, r := range u {
		binary.LittleEndian.PutUint16(b[i*2:], r)
	}
	return string(b)
}

func attr(e *ldap.Entry, name string) string { return e.GetAttributeValue(name) }

func attrInt(e *ldap.Entry, name string) int64 {
	n, _ := strconv.ParseInt(e.GetAttributeValue(name), 10, 64)
	return n
}

// userAccountControl flags.
const (
	uacDisabled      = 0x0002
	uacNormalAccount = 0x0200
	uacDontExpirePwd = 0x10000
)

// groupType flags.
const (
	gtGlobal      = 0x2
	gtDomainLocal = 0x4
	gtUniversal   = 0x8
	gtSecurity    = -0x80000000
)

// systemCritical / isCriticalSystemObject marks built-in objects.
func builtin(e *ldap.Entry) bool {
	return strings.EqualFold(attr(e, "isCriticalSystemObject"), "TRUE")
}

// sidString writes a binary objectSid as S-1-5-21-…; "" if it cannot be
// read.
func sidString(b []byte) string {
	if len(b) < 8 || b[0] != 1 || len(b) != 8+4*int(b[1]) {
		return ""
	}
	var auth uint64
	for _, c := range b[2:8] {
		auth = auth<<8 | uint64(c)
	}
	s := "S-1-" + strconv.FormatUint(auth, 10)
	for i := 8; i < len(b); i += 4 {
		s += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[i:])), 10)
	}
	return s
}
