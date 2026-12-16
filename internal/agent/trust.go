package agent

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
)

// TrustedCA is a root authority the policy asks the computer to trust.
type TrustedCA struct {
	DER []byte
	// SHA256 is the hex SHA-256 of DER (the certificate's fingerprint).
	SHA256 string
	// Name is the certificate's subject, for logs.
	Name string
}

// PEM encodes the certificate.
func (c TrustedCA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.DER})
}

// ParseTrustedCAs checks the policy's certificates: each one a single CA
// certificate. One bad entry refuses them all, so that nothing trusted is
// removed by mistake.
func ParseTrustedCAs(pems []string) ([]TrustedCA, error) {
	out := make([]TrustedCA, 0, len(pems))
	for i, s := range pems {
		b, rest := pem.Decode([]byte(s))
		if b == nil || b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("autorité de certification %d : certificat PEM attendu", i+1)
		}
		if extra, _ := pem.Decode(rest); extra != nil {
			return nil, fmt.Errorf("autorité de certification %d : un seul certificat attendu", i+1)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("autorité de certification %d : %w", i+1, err)
		}
		if !c.IsCA {
			return nil, fmt.Errorf("autorité de certification %d : %q n'est pas une autorité", i+1, c.Subject.String())
		}
		sum := sha256.Sum256(b.Bytes)
		out = append(out, TrustedCA{DER: b.Bytes, SHA256: hex.EncodeToString(sum[:]), Name: c.Subject.String()})
	}
	return out, nil
}
