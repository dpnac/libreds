package replica

import "testing"

func TestNormalizeURL(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.10":                   "https://10.0.0.10",
		" dc1.entreprise.lan:8443 ":   "https://dc1.entreprise.lan:8443",
		"https://dc1.entreprise.lan/": "https://dc1.entreprise.lan",
		"[2001:db8::10]":              "https://[2001:db8::10]",
		"http://10.0.0.10":            "",
		"ftp://dc1":                   "",
		"https://dc1/console":         "",
		"https://user@dc1":            "",
		"":                            "",
	} {
		got, err := NormalizeURL(in)
		if (err != nil) != (want == "") || got != want {
			t.Errorf("NormalizeURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}
