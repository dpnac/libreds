package api

import (
	"context"
	"strings"
	"testing"
)

// TestJoinCommandPin: the join commands pin the internal CA unless the
// console is reached at a name only a public certificate covers.
func TestJoinCommandPin(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	s := env.server
	pin := strings.Repeat("ab", 32)
	s.caSHA256 = pin
	s.covers = func(h string) bool { return h == "dc1.entreprise.lan" || h == "localhost" }
	if _, err := env.pool.Exec(ctx, `
INSERT INTO endpoints (hostname, service, issuer, status, staging, not_after) VALUES
    ('portail.entreprise.fr', 'console', 'acme', 'valid', false, now() + interval '60 days'),
    ('essai.entreprise.fr', 'console', 'acme', 'valid', true, now() + interval '60 days'),
    ('interne.entreprise.fr', 'console', 'internal', 'valid', false, now() + interval '60 days'),
    ('expire.entreprise.fr', 'console', 'acme', 'valid', false, now() - interval '1 day'),
    ('attente.entreprise.fr', 'console', 'acme', 'pending', false, NULL)`); err != nil {
		t.Fatal(err)
	}
	for base, want := range map[string]string{
		"https://dc1.entreprise.lan":         pin,
		"https://portail.entreprise.fr":      "",
		"https://PORTAIL.Entreprise.fr.":     "",
		"https://portail.entreprise.fr:8443": "",
		"https://essai.entreprise.fr":        pin, // Let's Encrypt staging: not trusted
		"https://interne.entreprise.fr":      pin,
		"https://expire.entreprise.fr":       pin,
		"https://attente.entreprise.fr":      pin,
		"https://autre.entreprise.fr":        pin,
		"":                                   pin,
	} {
		if got := s.pinFor(ctx, base); got != want {
			t.Errorf("pinFor(%q) = %q, want %q", base, got, want)
		}
	}

	// Through the API: the console opened at its public name.
	admin := env.setupAdmin()
	admin.must(200, "POST", "/auth/login", map[string]string{"username": adminUser, "password": adminPass})
	admin.enroll()
	s.cfg.HTTP.PublicURL = "https://portail.entreprise.fr"
	if tr := admin.must(201, "POST", "/devices/tokens", map[string]any{"name": "Serveurs distants"}); tr["url"] != "https://portail.entreprise.fr" || tr["ca_sha256"] != nil {
		t.Errorf("public name: %v", tr)
	}
	s.cfg.HTTP.PublicURL = "https://dc1.entreprise.lan"
	if tr := admin.must(201, "POST", "/devices/tokens", map[string]any{"name": "Serveurs internes"}); tr["ca_sha256"] != pin {
		t.Errorf("internal name: %v", tr)
	}
	s.covers = nil
	s.cfg.HTTP.PublicURL = "https://portail.entreprise.fr"
	if tr := admin.must(201, "POST", "/devices/tokens", map[string]any{"name": "Sans certificat connu"}); tr["ca_sha256"] != pin {
		t.Errorf("without covers: %v", tr)
	}
}
