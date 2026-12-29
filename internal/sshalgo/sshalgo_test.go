package sshalgo

import "testing"

func TestPostQuantum(t *testing.T) {
	for line, want := range map[string]bool{
		"ssh-mldsa87-p384@openssh.com AAAAB3Nz… emma@pc":    true,
		"ssh-mldsa65 AAAAB3Nz…":                             true,
		"  SSH-SLH-DSA-SHA2-128S AAAAB3Nz…":                 true,
		`from="mldsa.example.test" ssh-ed25519 AAAAC3Nz… x`: false,
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI… emma@pc":    false,
		"ecdsa-sha2-nistp384 AAAAE2Vj… emma@pc":             false,
		"ssh-rsa AAAAB3NzaC1yc2E… mldsa-comment":            false,
		"":          false,
		"AAAAC3Nz…": false,
	} {
		if got := PostQuantum(line); got != want {
			t.Errorf("PostQuantum(%q) = %v, want %v", line, got, want)
		}
	}
}
