package lapsclient

import (
	"strings"
	"testing"
	"unicode"
)

func TestGeneratePassword(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		pw, err := GeneratePassword()
		if err != nil {
			t.Fatal(err)
		}
		var lower, upper, digit, sym bool
		for _, r := range pw {
			switch {
			case unicode.IsLower(r):
				lower = true
			case unicode.IsUpper(r):
				upper = true
			case unicode.IsDigit(r):
				digit = true
			case strings.ContainsRune(pwSymbols, r):
				sym = true
			default:
				t.Fatalf("unexpected character %q in %q", r, pw)
			}
		}
		if len(pw) != pwLength || !lower || !upper || !digit || !sym || strings.ContainsAny(pw, "0O1lI:") || seen[pw] {
			t.Fatalf("password %q", pw)
		}
		seen[pw] = true
	}
}
