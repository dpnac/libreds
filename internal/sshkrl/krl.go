// Package sshkrl writes OpenSSH key revocation lists (KRL, see OpenSSH's
// PROTOCOL.krl) that revoke certificates by serial number, for sshd's
// RevokedKeys.
package sshkrl

import (
	"encoding/binary"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	magic         = 0x5353484b524c0a00 // "SSHKRL\n\0"
	formatVersion = 1

	sectionCertificates = 1
	certSerialList      = 0x20
)

// Marshal returns a KRL revoking the certificates of each CA with these
// serial numbers. With no serial it revokes nothing (sshd still needs the
// file). The same input gives the same bytes when generated is fixed.
func Marshal(cas []ssh.PublicKey, serials []uint64, version uint64, generated time.Time) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint64(b, magic)
	b = binary.BigEndian.AppendUint32(b, formatVersion)
	b = binary.BigEndian.AppendUint64(b, version)
	b = binary.BigEndian.AppendUint64(b, uint64(max(generated.Unix(), 0))) //nolint:gosec // clamped.
	b = binary.BigEndian.AppendUint64(b, 0)                                // flags
	b = appendString(b, nil)                                               // reserved
	b = appendString(b, []byte("libreds"))                                 // comment
	if len(serials) == 0 {
		return b
	}
	list := slices.Clone(serials)
	slices.Sort(list)
	list = slices.Compact(list)
	var serialData []byte
	for _, n := range list {
		serialData = binary.BigEndian.AppendUint64(serialData, n)
	}
	for _, ca := range cas {
		var sec []byte
		sec = appendString(sec, ca.Marshal())
		sec = appendString(sec, nil) // reserved
		sec = append(sec, certSerialList)
		sec = appendString(sec, serialData)
		b = append(b, sectionCertificates)
		b = appendString(b, sec)
	}
	return b
}

func appendString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // small sections.
	return append(b, s...)
}
