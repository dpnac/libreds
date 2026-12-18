// Package p11test makes software tokens (SoftHSM) for tests.
package p11test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Module is SoftHSM's PKCS#11 library (Debian, Ubuntu).
const Module = "/usr/lib/softhsm/libsofthsm2.so"

// SOPIN is the administration code of the tokens made here.
const SOPIN = "87654321"

// Token makes an empty token labelled label, with pin as its user PIN,
// in a directory of its own (SOFTHSM2_CONF is set for the test). The
// test is skipped without SoftHSM.
func Token(t testing.TB, label, pin string) {
	t.Helper()
	util, err := exec.LookPath("softhsm2-util")
	if err != nil {
		t.Skip("softhsm2-util absent")
	}
	if _, err := os.Stat(Module); err != nil {
		t.Skip("SoftHSM absent")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.MkdirAll(filepath.Join(dir, "tokens"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+filepath.Join(dir, "tokens")+"\nobjectstore.backend = file\nlog.level = ERROR\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOFTHSM2_CONF", conf)
	out, err := exec.Command(util, "--init-token", "--free", "--label", label, "--pin", pin, "--so-pin", SOPIN).CombinedOutput() //nolint:gosec // test tool.
	if err != nil {
		t.Fatalf("softhsm2-util: %v %s", err, out)
	}
}
