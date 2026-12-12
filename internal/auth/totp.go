package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 default; what every authenticator app supports.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP parameters (RFC 6238 defaults understood by every authenticator).
const (
	totpPeriod = 30
	totpDigits = 6
	// totpSkew accepts codes one step before or after the current one.
	totpSkew = 1
	// totpSecretSize is 160 bits, as RFC 4226 recommends.
	totpSecretSize = 20
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a random shared secret.
func NewTOTPSecret() ([]byte, error) {
	s := make([]byte, totpSecretSize)
	if _, err := rand.Read(s); err != nil {
		return nil, fmt.Errorf("generate totp secret: %w", err)
	}
	return s, nil
}

// EncodeTOTPSecret returns the base32 text an administrator can type into
// an authenticator app.
func EncodeTOTPSecret(secret []byte) string {
	return b32.EncodeToString(secret)
}

// TOTPURI returns the otpauth:// URI rendered as a QR code.
func TOTPURI(issuer, account string, secret []byte) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", EncodeTOTPSecret(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func totpAt(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step)) //nolint:gosec // step is a positive Unix time step.
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, bin%1_000_000)
}

// VerifyTOTP checks code against secret at time now. lastStep is the last
// step accepted for this account: a step at or before it is refused, so a
// code cannot be replayed. It returns the matched step.
func VerifyTOTP(secret []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return 0, false
	}
	cur := now.Unix() / totpPeriod
	for d := int64(-totpSkew); d <= totpSkew; d++ {
		step := cur + d
		if step <= lastStep {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(totpAt(secret, step)), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// RecoveryCodeCount is the number of recovery codes issued at once.
const RecoveryCodeCount = 10

// NewRecoveryCodes returns fresh human-friendly codes (xxxx-xxxx-xxxx-xxxx).
func NewRecoveryCodes() ([]string, error) {
	codes := make([]string, RecoveryCodeCount)
	for i := range codes {
		b := make([]byte, 10) // 80 bits
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("generate recovery code: %w", err)
		}
		s := strings.ToLower(b32.EncodeToString(b)) // 16 characters
		codes[i] = s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
	}
	return codes, nil
}

// NormalizeRecoveryCode removes separators and case so that typing
// variations still match.
func NormalizeRecoveryCode(code string) string {
	code = strings.ToLower(strings.TrimSpace(code))
	return strings.NewReplacer("-", "", " ", "").Replace(code)
}

// HashRecoveryCode returns the digest stored for a code. Codes carry 80
// bits of randomness and are single-use, so a fast hash is sufficient.
func HashRecoveryCode(code string) []byte {
	sum := sha256.Sum256([]byte("libreds-recovery:" + NormalizeRecoveryCode(code)))
	return sum[:]
}

// GenerateTOTP returns the code for secret at time t (used by tests and
// tooling; the server only verifies).
func GenerateTOTP(secret []byte, t time.Time) string {
	return totpAt(secret, t.Unix()/totpPeriod)
}

// DecodeTOTPSecret parses the base32 text returned at enrollment.
func DecodeTOTPSecret(s string) ([]byte, error) {
	b, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(s)))
	if err != nil {
		return nil, fmt.Errorf("decode totp secret: %w", err)
	}
	return b, nil
}
