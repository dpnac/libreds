package auth

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	h, err := HashPassword("correct horse battery 9")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected hash format %q", h)
	}
	tests := []struct {
		password string
		want     bool
	}{
		{"correct horse battery 9", true},
		{"correct horse battery 8", false},
		{"", false},
	}
	for _, tt := range tests {
		got, err := VerifyPassword(tt.password, h)
		if err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Errorf("VerifyPassword(%q) = %v, want %v", tt.password, got, tt.want)
		}
	}
	h2, _ := HashPassword("correct horse battery 9")
	if h == h2 {
		t.Error("two hashes of the same password must differ (salt)")
	}
}

func TestVerifyPasswordInvalidHash(t *testing.T) {
	for _, h := range []string{"", "plain", "$argon2i$v=19$m=1,t=1,p=1$AA$AA", "$argon2id$v=19$m=x$AA$AA"} {
		if _, err := VerifyPassword("x", h); !errors.Is(err, ErrInvalidHash) {
			t.Errorf("VerifyPassword(%q) err = %v, want ErrInvalidHash", h, err)
		}
	}
}

func TestCheckPassword(t *testing.T) {
	tests := []struct {
		name, password, username string
		want                     []PasswordProblem
	}{
		{"ok", "Tr0ub4dor-and-more", "admin", nil},
		{"short", "Ab-123", "", []PasswordProblem{PasswordTooShort}},
		{"no upper", "tr0ub4dor-and-more", "", []PasswordProblem{PasswordNoUpper}},
		{"no lower", "TR0UB4DOR-AND-MORE", "", []PasswordProblem{PasswordNoLower}},
		{"no digit", "Only-letters-here", "", []PasswordProblem{PasswordNoDigit}},
		{"no special", "Tr0ub4dorAndMore", "", []PasswordProblem{PasswordNoSpecial}},
		{"only digits", "1234567890123", "", []PasswordProblem{PasswordNoUpper, PasswordNoLower, PasswordNoSpecial}},
		{"username", "Xx-jdoe-2024-yy", "jdoe", []PasswordProblem{PasswordHasUsername}},
		{"too long", strings.Repeat("Ab1-", 100), "", []PasswordProblem{PasswordTooLong}},
		{"unicode", "Éléphant rosé 1", "", nil},
		{"unicode length", "Éééééééééé1!", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CheckPassword(tt.password, tt.username, 12)
			if !slices.Equal(got, tt.want) {
				t.Errorf("CheckPassword = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRandomPasswordMeetsPolicy(t *testing.T) {
	for range 50 {
		p := RandomPassword()
		if probs := CheckPassword(p, "", 12); len(probs) > 0 {
			t.Fatalf("RandomPassword() = %q: %v", p, probs)
		}
	}
}

// RFC 6238 appendix B, SHA-1, truncated to 6 digits.
func TestTOTPVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	tests := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	}
	for _, tt := range tests {
		if got := totpAt(secret, tt.unix/30); got != tt.want {
			t.Errorf("totpAt(%d) = %s, want %s", tt.unix, got, tt.want)
		}
	}
}

func TestVerifyTOTP(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111111, 0)
	step := now.Unix() / 30
	tests := []struct {
		name     string
		code     string
		lastStep int64
		wantOK   bool
	}{
		{"current", totpAt(secret, step), 0, true},
		{"with space", totpAt(secret, step)[:3] + " " + totpAt(secret, step)[3:], 0, true},
		{"previous step", totpAt(secret, step-1), 0, true},
		{"next step", totpAt(secret, step+1), 0, true},
		{"too old", totpAt(secret, step-2), 0, false},
		{"replay", totpAt(secret, step), step, false},
		{"wrong", "000000", 0, false},
		{"short", "12345", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ok := VerifyTOTP(secret, tt.code, now, tt.lastStep)
			if ok != tt.wantOK {
				t.Errorf("VerifyTOTP(%q) = %v, want %v", tt.code, ok, tt.wantOK)
			}
		})
	}
}

func TestTOTPURI(t *testing.T) {
	uri := TOTPURI("LibreDS", "jdoe", []byte("12345678901234567890"))
	want := "otpauth://totp/LibreDS:jdoe?algorithm=SHA1&digits=6&issuer=LibreDS&period=30&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if uri != want {
		t.Errorf("TOTPURI = %s\nwant      %s", uri, want)
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, err := NewRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != RecoveryCodeCount {
		t.Fatalf("got %d codes", len(codes))
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 19 || strings.Count(c, "-") != 3 {
			t.Errorf("bad code format %q", c)
		}
		if seen[c] {
			t.Errorf("duplicate code %q", c)
		}
		seen[c] = true
	}
	c := codes[0]
	variants := []string{c, strings.ToUpper(c), strings.ReplaceAll(c, "-", ""), " " + c + " "}
	for _, v := range variants {
		if string(HashRecoveryCode(v)) != string(HashRecoveryCode(c)) {
			t.Errorf("variant %q does not hash like %q", v, c)
		}
	}
}

func TestStageAfterPassword(t *testing.T) {
	tests := []struct {
		requireTOTP, totpEnabled, mustChange bool
		want                                 Stage
	}{
		{true, true, false, StageMFA},
		{true, true, true, StageMFA},
		{true, false, false, StageEnroll},
		{false, false, true, StagePassword},
		{false, false, false, StageFull},
	}
	for _, tt := range tests {
		s := &Service{}
		s.cfg.RequireTOTP = tt.requireTOTP
		if got := s.stageAfterPassword(tt.totpEnabled, tt.mustChange); got != tt.want {
			t.Errorf("stageAfterPassword(require=%v, enabled=%v, mustChange=%v) = %s, want %s",
				tt.requireTOTP, tt.totpEnabled, tt.mustChange, got, tt.want)
		}
	}
}

func TestMFALockout(t *testing.T) {
	base := 15 * time.Minute
	for _, tc := range []struct {
		failures int
		want     time.Duration
	}{
		{0, 0}, {1, 0}, {9, 0}, {10, base}, {11, 0}, {19, 0}, {20, 2 * base}, {30, 4 * base},
		{60, 32 * base}, {70, 64 * base}, {80, 24 * time.Hour}, {1000, 24 * time.Hour},
	} {
		if got := MFALockout(tc.failures, 10, base); got != tc.want {
			t.Errorf("MFALockout(%d) = %v, want %v", tc.failures, got, tc.want)
		}
	}
	if MFALockout(10, 0, base) != 0 {
		t.Error("no lockout without a maximum")
	}
	for n, want := range map[int]bool{0: false, 4: false, 5: true, 6: false, 10: true} {
		if MFAEndsSession(n) != want {
			t.Errorf("MFAEndsSession(%d) != %v", n, want)
		}
	}
}
