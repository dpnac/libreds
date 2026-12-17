//go:build !windows

package main

import (
	"os"
	"testing"
)

func TestCheckUserSudo(t *testing.T) {
	t.Setenv("SUDO_USER", "emma.moreau")
	err := checkUser()
	if (os.Geteuid() == 0) != (err != nil) {
		t.Fatalf("euid %d, err %v", os.Geteuid(), err)
	}
	t.Setenv("SUDO_USER", "")
	if err := checkUser(); err != nil {
		t.Fatal(err)
	}
}
