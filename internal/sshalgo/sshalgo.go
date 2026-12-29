// Package sshalgo recognizes SSH public key types that LibreDS cannot read
// yet, so that the console names the reason instead of "invalid key".
package sshalgo

import "strings"

// pqMarks are the names post-quantum signature algorithms carry in their
// SSH key type, alone or in composites such as ssh-mldsa87-p384.
var pqMarks = []string{"mldsa", "ml-dsa", "slhdsa", "slh-dsa"}

// KeyType returns the key type of an authorized_keys line: the field
// just before the base64 key (which starts with "AAAA"), or the first
// field when there is no such key.
func KeyType(line string) string {
	f := strings.Fields(line)
	for i, v := range f {
		if strings.HasPrefix(v, "AAAA") {
			if i == 0 {
				return ""
			}
			return f[i-1]
		}
	}
	if len(f) > 0 {
		return f[0]
	}
	return ""
}

// PostQuantum tells whether the line holds a post-quantum key (ML-DSA,
// SLH-DSA, alone or composite), a type golang.org/x/crypto/ssh does not
// read yet.
func PostQuantum(line string) bool {
	t := strings.ToLower(KeyType(line))
	for _, m := range pqMarks {
		if strings.Contains(t, m) {
			return true
		}
	}
	return false
}
