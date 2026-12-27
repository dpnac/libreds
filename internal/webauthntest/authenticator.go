// Package webauthntest is a software WebAuthn authenticator for tests: it
// answers the options of a registration or a sign-in as a browser with a
// passkey would (attestation "none", ES256, user verified).
package webauthntest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/fxamacker/cbor/v2"
)

// Authenticator holds passkeys in memory.
type Authenticator struct {
	// Origin is the origin the browser reports (https://host).
	Origin string
	// Synced marks the passkeys as backup eligible and backed up.
	Synced bool
	// NoUV answers without user verification (refused by LibreDS).
	NoUV bool
	// AAGUID of the authenticator model.
	AAGUID [16]byte
	// FrozenCounter keeps the signature counter at 0 (synced passkeys).
	FrozenCounter bool

	mu    sync.Mutex
	creds []*credential
}

type credential struct {
	id     []byte
	rpID   string
	user   []byte
	key    *ecdsa.PrivateKey
	count  uint32
	synced bool
}

var b64 = base64.RawURLEncoding

type creationOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		Exclude []struct {
			ID string `json:"id"`
		} `json:"excludeCredentials"`
	} `json:"publicKey"`
}

type requestOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rpId"`
		Allow     []struct {
			ID string `json:"id"`
		} `json:"allowCredentials"`
	} `json:"publicKey"`
}

// ErrExcluded is returned when the authenticator already holds a passkey of the exclude
// list.
var ErrExcluded = errors.New("webauthntest: credential excluded")

// ErrNoCredential is returned when no passkey matches the request.
var ErrNoCredential = errors.New("webauthntest: no credential")

func (a *Authenticator) flags(at bool, synced bool) byte {
	f := byte(0x01) // UP
	if !a.NoUV {
		f |= 0x04 // UV
	}
	if synced {
		f |= 0x08 | 0x10 // BE, BS
	}
	if at {
		f |= 0x40
	}
	return f
}

func (a *Authenticator) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.Origin, "crossOrigin": false})
	return b
}

// Create answers credential creation options (the JSON the server
// sends: {"publicKey": {...}}) and returns the registration response.
func (a *Authenticator) Create(options []byte) ([]byte, error) {
	var o creationOptions
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, fmt.Errorf("decode creation options: %w", err)
	}
	user, err := b64.DecodeString(o.PublicKey.User.ID)
	if err != nil {
		return nil, fmt.Errorf("user id: %w", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, ex := range o.PublicKey.Exclude {
		id, _ := b64.DecodeString(ex.ID)
		for _, c := range a.creds {
			if bytes.Equal(c.id, id) {
				return nil, ErrExcluded
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	c := &credential{id: id, rpID: o.PublicKey.RP.ID, user: user, key: key, synced: a.Synced}
	if !a.FrozenCounter {
		c.count = 1
	}

	ecdh, err := key.PublicKey.ECDH()
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	point := ecdh.Bytes() // 0x04 || X || Y
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:65]})
	if err != nil {
		return nil, fmt.Errorf("encode key: %w", err)
	}
	rp := sha256.Sum256([]byte(c.rpID))
	var auth bytes.Buffer
	auth.Write(rp[:])
	auth.WriteByte(a.flags(true, c.synced))
	_ = binary.Write(&auth, binary.BigEndian, c.count)
	auth.Write(a.AAGUID[:])
	_ = binary.Write(&auth, binary.BigEndian, uint16(len(id))) //nolint:gosec // credential ids are 32 bytes.
	auth.Write(id)
	auth.Write(cose)
	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth.Bytes()})
	if err != nil {
		return nil, fmt.Errorf("encode attestation: %w", err)
	}
	a.creds = append(a.creds, c)
	return json.Marshal(map[string]any{ //nolint:wrapcheck // test helper.
		"id": b64.EncodeToString(id), "rawId": b64.EncodeToString(id), "type": "public-key",
		"authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(a.clientData("webauthn.create", o.PublicKey.Challenge)),
			"attestationObject": b64.EncodeToString(att),
			"transports":        []string{"internal", "hybrid"},
		},
		"clientExtensionResults": map[string]any{},
	})
}

// Get answers credential request options with the first passkey that
// fits (in the allow list, or any of the relying party).
func (a *Authenticator) Get(options []byte) ([]byte, error) {
	var o requestOptions
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, fmt.Errorf("decode request options: %w", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var c *credential
	for _, cand := range a.creds {
		if cand.rpID != o.PublicKey.RPID {
			continue
		}
		if len(o.PublicKey.Allow) == 0 {
			c = cand
			break
		}
		for _, al := range o.PublicKey.Allow {
			if id, _ := b64.DecodeString(al.ID); bytes.Equal(id, cand.id) {
				c = cand
			}
		}
		if c != nil {
			break
		}
	}
	if c == nil {
		return nil, ErrNoCredential
	}
	if !a.FrozenCounter {
		c.count++
	}
	rp := sha256.Sum256([]byte(c.rpID))
	var auth bytes.Buffer
	auth.Write(rp[:])
	auth.WriteByte(a.flags(false, c.synced))
	_ = binary.Write(&auth, binary.BigEndian, c.count)
	cd := a.clientData("webauthn.get", o.PublicKey.Challenge)
	h := sha256.Sum256(cd)
	msg := sha256.Sum256(append(auth.Bytes(), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, c.key, msg[:])
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return json.Marshal(map[string]any{ //nolint:wrapcheck // test helper.
		"id": b64.EncodeToString(c.id), "rawId": b64.EncodeToString(c.id), "type": "public-key",
		"authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(auth.Bytes()),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(c.user),
		},
		"clientExtensionResults": map[string]any{},
	})
}

// Rewind sets the signature counter of every passkey back (a copied key).
func (a *Authenticator) Rewind() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, c := range a.creds {
		c.count = 0
	}
}
