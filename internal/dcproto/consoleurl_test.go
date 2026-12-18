package dcproto

import "testing"

func TestConsoleURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://console.entreprise.lan/": "https://console.entreprise.lan",
		" https://192.0.2.10:8443 ":       "https://192.0.2.10:8443",
		"http://127.0.0.1:8080":           "http://127.0.0.1:8080",
		"http://localhost":                "http://localhost",
		"http://[::1]:8080/":              "http://[::1]:8080",
		"http://console.entreprise.lan":   "",
		"http://192.0.2.10":               "",
		"ftp://console.entreprise.lan":    "",
		"console.entreprise.lan":          "",
		"https://user:pass@console.test":  "",
		"https://":                        "",
	} {
		got, err := ConsoleURL(in)
		if (err == nil) != (want != "") || got != want {
			t.Errorf("ConsoleURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}
