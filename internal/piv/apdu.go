// Package piv talks to PIV smart cards and keys (NIST SP 800-73-4):
// card identification, PIN and PUK, management key, on-card RSA key
// generation and signing, certificates. It covers what libreds-cli needs
// to enroll a card for Windows and Linux logon, with the YubiKey
// extensions (version, serial, metadata, management key change) used
// when the card answers them.
package piv

import (
	"errors"
	"fmt"
)

// Transport sends one APDU to the card and returns its answer, status
// word included. Readers implement it over PC/SC; tests use a simulated
// card.
type Transport interface {
	Transmit(apdu []byte) ([]byte, error)
	Close() error
}

// StatusError is a card answer other than 9000.
type StatusError struct {
	SW uint16
}

func (e *StatusError) Error() string {
	switch {
	case e.SW&0xfff0 == 0x63c0:
		return fmt.Sprintf("refusé par la carte, %d essai(s) restant(s)", e.SW&0x0f)
	case e.SW == 0x6983:
		return "bloqué sur la carte"
	case e.SW == 0x6982:
		return "condition de sécurité non remplie (code PIN ou clé de gestion)"
	case e.SW == 0x6a82:
		return "objet absent de la carte"
	case e.SW == 0x6d00:
		return "instruction non prise en charge par la carte"
	}
	return fmt.Sprintf("erreur de la carte %04X", e.SW)
}

// Retries returns the tries left when the card refused a PIN or a PUK.
func Retries(err error) (int, bool) {
	var se *StatusError
	if errors.As(err, &se) && (se.SW&0xfff0 == 0x63c0 || se.SW&0xfff0 == 0x6300) {
		// 0x630N: older YubiKeys.
		return int(se.SW & 0x0f), true
	}
	if IsStatus(err, 0x6983) {
		return 0, true
	}
	return 0, false
}

// IsStatus reports whether err is the card status sw.
func IsStatus(err error, sw uint16) bool {
	var se *StatusError
	return errors.As(err, &se) && se.SW == sw
}

func unsupported(err error) bool {
	var se *StatusError
	if !errors.As(err, &se) {
		return false
	}
	switch se.SW {
	case 0x6d00, 0x6e00, 0x6a81, 0x6a86, 0x6a80, 0x6b00, 0x6a88:
		return true
	}
	return false
}

// apdu is a command; data longer than 255 bytes is sent in a chain. le
// asks for response data (case 4); a command without data always has Le.
type apdu struct {
	ins, p1, p2 byte
	data        []byte
	le          bool
}

// maxResponse bounds an answer (a certificate object is at most a few kB).
const maxResponse = 1 << 16

// send transmits a command (chained when long) and collects the whole
// answer (61xx: GET RESPONSE).
func send(t Transport, c apdu) ([]byte, error) {
	data := c.data
	for {
		cla := byte(0x00)
		chunk := data
		if len(chunk) > 255 {
			cla, chunk = 0x10, data[:255]
		}
		req := []byte{cla, c.ins, c.p1, c.p2}
		if len(chunk) > 0 {
			req = append(req, byte(len(chunk))) //nolint:gosec // G115: bounded (APDU and TLV lengths).
			req = append(req, chunk...)
		}
		if cla == 0x00 && (c.le || len(chunk) == 0) {
			req = append(req, 0x00) // Le: as much as the card has
		}
		resp, err := t.Transmit(req)
		if err != nil {
			return nil, err //nolint:wrapcheck // reader errors are explicit.
		}
		if len(resp) < 2 {
			return nil, errors.New("réponse de la carte trop courte")
		}
		sw := uint16(resp[len(resp)-2])<<8 | uint16(resp[len(resp)-1])
		body := resp[:len(resp)-2]
		if cla == 0x10 {
			if sw != 0x9000 {
				return nil, &StatusError{SW: sw}
			}
			data = data[255:]
			continue
		}
		out := append([]byte(nil), body...)
		for sw>>8 == 0x61 {
			resp, err = t.Transmit([]byte{0x00, 0xc0, 0x00, 0x00, byte(sw)}) //nolint:gosec // G115: bounded (APDU and TLV lengths).
			if err != nil {
				return nil, err //nolint:wrapcheck // reader errors are explicit.
			}
			if len(resp) < 2 {
				return nil, errors.New("réponse de la carte trop courte")
			}
			sw = uint16(resp[len(resp)-2])<<8 | uint16(resp[len(resp)-1])
			out = append(out, resp[:len(resp)-2]...)
			if len(out) > maxResponse {
				return nil, errors.New("réponse de la carte trop longue")
			}
		}
		if sw != 0x9000 {
			return nil, &StatusError{SW: sw}
		}
		return out, nil
	}
}

// tlv encodes a BER-TLV with a one- or two-byte tag.
func tlv(tag uint16, value []byte) []byte {
	var out []byte
	if tag > 0xff {
		out = append(out, byte(tag>>8), byte(tag)) //nolint:gosec // G115: bounded (APDU and TLV lengths).
	} else {
		out = append(out, byte(tag))
	}
	n := len(value)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n <= 0xff:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n)) //nolint:gosec // G115: bounded (APDU and TLV lengths).
	}
	return append(out, value...)
}

// parseTLV splits b into tag → value (first occurrence of each tag).
// Two-byte tags start with 0x5F or 0x7F.
func parseTLV(b []byte) (map[uint16][]byte, error) {
	out := map[uint16][]byte{}
	for len(b) > 0 {
		tag := uint16(b[0])
		b = b[1:]
		if tag == 0x5f || tag == 0x7f {
			if len(b) == 0 {
				return nil, errors.New("TLV tronqué")
			}
			tag = tag<<8 | uint16(b[0])
			b = b[1:]
		}
		if len(b) == 0 {
			return nil, errors.New("TLV tronqué")
		}
		n := int(b[0])
		b = b[1:]
		switch n {
		case 0x81:
			if len(b) < 1 {
				return nil, errors.New("TLV tronqué")
			}
			n, b = int(b[0]), b[1:]
		case 0x82:
			if len(b) < 2 {
				return nil, errors.New("TLV tronqué")
			}
			n, b = int(b[0])<<8|int(b[1]), b[2:]
		default:
			if n >= 0x80 {
				return nil, errors.New("longueur TLV non prise en charge")
			}
		}
		if len(b) < n {
			return nil, errors.New("TLV tronqué")
		}
		if _, ok := out[tag]; !ok {
			out[tag] = b[:n]
		}
		b = b[n:]
	}
	return out, nil
}
