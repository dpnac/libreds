// Package auth implements administrator authentication: password hashing,
// TOTP, recovery codes and console sessions.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters (OWASP recommendation: m=19 MiB, t=2, p=1).
type argonParams struct {
	memory  uint32 // KiB
	time    uint32
	threads uint8
	keyLen  uint32
	saltLen int
}

var defaultArgon = argonParams{memory: 19 * 1024, time: 2, threads: 1, keyLen: 32, saltLen: 16}

// ErrInvalidHash is returned for a stored hash that cannot be parsed.
var ErrInvalidHash = errors.New("auth: invalid password hash")

// HashPassword returns a PHC-formatted argon2id hash.
func HashPassword(password string) (string, error) {
	return hashWith(password, defaultArgon)
}

func hashWith(password string, p argonParams) (string, error) {
	salt := make([]byte, p.saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, p.time, p.memory, p.threads, p.keyLen)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.memory, p.time, p.threads, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// VerifyPassword reports whether password matches the PHC hash.
func VerifyPassword(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, ErrInvalidHash
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false, ErrInvalidHash
	}
	var p argonParams
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memory, &p.time, &p.threads); err != nil {
		return false, ErrInvalidHash
	}
	enc := base64.RawStdEncoding
	salt, err := enc.DecodeString(parts[4])
	if err != nil {
		return false, ErrInvalidHash
	}
	want, err := enc.DecodeString(parts[5])
	if err != nil || len(want) == 0 || len(want) > 1024 {
		return false, ErrInvalidHash
	}
	got := argon2.IDKey([]byte(password), salt, p.time, p.memory, p.threads, uint32(len(want))) //nolint:gosec // bounded to 1024 above.
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// dummyHash is verified against when the account does not exist, so that
// response time does not reveal which usernames are valid.
var dummyHash = func() string {
	h, err := HashPassword("libreds-timing-equaliser")
	if err != nil {
		panic(err)
	}
	return h
}()

// PasswordProblem identifies why a password is refused. Values are stable
// API codes that the console translates.
type PasswordProblem string

// Password policy violations.
const (
	PasswordTooShort    PasswordProblem = "too_short"
	PasswordTooLong     PasswordProblem = "too_long"
	PasswordNoUpper     PasswordProblem = "no_upper"
	PasswordNoLower     PasswordProblem = "no_lower"
	PasswordNoDigit     PasswordProblem = "no_digit"
	PasswordNoSpecial   PasswordProblem = "no_special"
	PasswordHasUsername PasswordProblem = "contains_username"
)

// maxPasswordBytes bounds hashing cost for hostile input.
const maxPasswordBytes = 256

// CheckPassword returns the policy problems of password, or nil.
func CheckPassword(password, username string, minLength int) []PasswordProblem {
	var probs []PasswordProblem
	if utf8.RuneCountInString(password) < minLength {
		probs = append(probs, PasswordTooShort)
	}
	if len(password) > maxPasswordBytes {
		probs = append(probs, PasswordTooLong)
	}
	var upper, lower, digit, special bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsDigit(r):
			digit = true
		case !unicode.IsLetter(r):
			special = true
		}
	}
	if !upper {
		probs = append(probs, PasswordNoUpper)
	}
	if !lower {
		probs = append(probs, PasswordNoLower)
	}
	if !digit {
		probs = append(probs, PasswordNoDigit)
	}
	if !special {
		probs = append(probs, PasswordNoSpecial)
	}
	if username != "" && len(username) >= 3 && strings.Contains(strings.ToLower(password), strings.ToLower(username)) {
		probs = append(probs, PasswordHasUsername)
	}
	return probs
}

// RandomPassword returns a password that satisfies the default policy,
// for one-time initial passwords shown to an administrator.
func RandomPassword() string {
	for {
		// 26 base32 characters (128 bits of entropy), half lower-cased and
		// split by a dash so that every character class is present.
		t := rand.Text()
		s := t[:13] + "-" + strings.ToLower(t[13:])
		if len(CheckPassword(s, "", 12)) == 0 {
			return s
		}
	}
}
