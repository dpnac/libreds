package dcproto

import "testing"

func TestCertificateSerial(t *testing.T) {
	for in, want := range map[string]string{"0A:1B:2C": "a1b2c", "00": "0", "0x7f": "7f", "": "", "12g4": "", "abc": "abc"} {
		if got := CertificateSerial(in); got != want {
			t.Errorf("CertificateSerial(%q) = %q, want %q", in, got, want)
		}
	}
}
