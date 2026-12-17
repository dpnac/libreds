package branding

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// png1x1 is a valid 1×1 PNG.
var png1x1, _ = base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")

func dataURL(typ string, b []byte) string {
	return "data:" + typ + ";base64," + base64.StdEncoding.EncodeToString(b)
}

func ptr[T any](v T) *T { return &v }

func TestContrast(t *testing.T) {
	if c := contrast("#000000", "#ffffff"); c < 20.9 || c > 21.1 {
		t.Errorf("black/white = %v", c)
	}
	if c := contrast("#3b5bdb", "#ffffff"); c < minContrast {
		t.Errorf("default primary = %v", c)
	}
	if c := contrast("#ffd43b", "#ffffff"); c >= minContrast {
		t.Errorf("yellow = %v", c)
	}
}

func TestApply(t *testing.T) {
	r := row{b: Branding{Links: []Link{}}}
	ok, err := apply(r, Input{
		DisplayName: ptr("  Entreprise  "), PrimaryColor: ptr("#1F6FEB"), BackgroundColor: ptr("#f5f6f8"),
		WelcomeText: ptr("Bienvenue\r\nsur le portail"), HelpText: ptr("Appelez le support."),
		Links: &[]Link{{Label: "Support", URL: "https://support.example.test"}, {Label: "Écrire", URL: "mailto:support@example.test"}},
		Logo:  ptr(dataURL("image/png", png1x1)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok.b.DisplayName != "Entreprise" || ok.b.PrimaryColor != "#1f6feb" || ok.b.WelcomeText != "Bienvenue\nsur le portail" ||
		len(ok.b.Links) != 2 || ok.logoType != "image/png" || len(ok.logo) != len(png1x1) {
		t.Errorf("applied = %+v", ok)
	}
	// Removing an image and resetting a colour.
	cleared, err := apply(ok, Input{Logo: ptr(""), PrimaryColor: ptr("")})
	if err != nil || cleared.logo != nil || cleared.b.PrimaryColor != "" || cleared.b.DisplayName != "Entreprise" {
		t.Errorf("cleared = %+v, %v", cleared, err)
	}

	tests := []struct {
		name  string
		in    Input
		field string
		code  string
	}{
		{"low contrast", Input{PrimaryColor: ptr("#ffd43b")}, "primary_color", "low_contrast"},
		{"not a colour", Input{BackgroundColor: ptr("red")}, "background_color", "invalid"},
		{"long name", Input{DisplayName: ptr(strings.Repeat("a", 61))}, "display_name", "too_long"},
		{"newline in name", Input{DisplayName: ptr("a\nb")}, "display_name", "invalid"},
		{"long welcome", Input{WelcomeText: ptr(strings.Repeat("é", 501))}, "welcome_text", "too_long"},
		{"http link", Input{Links: &[]Link{{Label: "Aide", URL: "http://aide.example.test"}}}, "links", "invalid_url"},
		{"javascript link", Input{Links: &[]Link{{Label: "Aide", URL: "javascript:alert(1)"}}}, "links", "invalid_url"},
		{"empty label", Input{Links: &[]Link{{Label: " ", URL: "https://aide.example.test"}}}, "links", "invalid"},
		{"too many links", Input{Links: &[]Link{{"a", "https://a.test"}, {"b", "https://b.test"}, {"c", "https://c.test"}, {"d", "https://d.test"}, {"e", "https://e.test"}}}, "links", "too_many"},
		{"not a data URL", Input{Logo: ptr("https://example.test/logo.png")}, "logo", "invalid"},
		{"type mismatch", Input{Logo: ptr(dataURL("image/jpeg", png1x1))}, "logo", "invalid"},
		{"gif", Input{Logo: ptr(dataURL("image/gif", []byte("GIF89a")))}, "logo", "unsupported_type"},
		{"svg background", Input{Background: ptr(dataURL("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`)))}, "background", "unsupported_type"},
		{"large logo", Input{Logo: ptr(dataURL("image/png", append(append([]byte{}, png1x1...), make([]byte, MaxLogoBytes)...)))}, "logo", "too_large"},
		{"svg script", Input{Logo: ptr(dataURL("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)))}, "logo", "unsafe_svg"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := apply(r, tt.in)
			var fe FieldErrors
			if !errors.As(err, &fe) || fe[tt.field] != tt.code {
				t.Errorf("err = %v, want %s=%s", err, tt.field, tt.code)
			}
		})
	}
}

func TestSafeSVG(t *testing.T) {
	ok := []string{
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#123456"/></svg>`,
		`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="g"/></defs><rect fill="url(#g)"/></svg>`,
	}
	bad := []string{
		`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`,
		`<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div/></foreignObject></svg>`,
		`<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href="https://x.test/a.svg#a"/></svg>`,
		`<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"><rect/></a></svg>`,
		`<svg xmlns="http://www.w3.org/2000/svg"><style>@import url(https://x.test/a.css);</style></svg>`,
		`<!DOCTYPE svg [<!ENTITY x "y">]><svg xmlns="http://www.w3.org/2000/svg"/>`,
		`<html><body/></html>`,
		`<svg xmlns="http://www.w3.org/2000/svg">`,
		`<svg xmlns="http://www.w3.org/2000/svg"><animate attributeName="href" to="javascript:alert(1)"/></svg>`,
	}
	for _, s := range ok {
		if !safeSVG([]byte(s)) {
			t.Errorf("refused: %s", s)
		}
	}
	for _, s := range bad {
		if safeSVG([]byte(s)) {
			t.Errorf("accepted: %s", s)
		}
	}
}
