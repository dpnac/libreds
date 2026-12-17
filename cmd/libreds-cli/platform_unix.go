//go:build !windows

package main

import (
	"fmt"
	"os"
)

// checkUser refuses sudo: the certificate is for the user, and the files
// would go to root's home.
func checkUser() error {
	if os.Geteuid() == 0 && os.Getenv("SUDO_USER") != "" {
		return fmt.Errorf("lancez libreds-cli sans sudo : le certificat est pour votre compte (%s), pas pour root", os.Getenv("SUDO_USER"))
	}
	return nil
}
