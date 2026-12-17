package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// checkUser: an elevated window keeps the user's profile on Windows.
func checkUser() error { return nil }

func openBrowser(url string) error {
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start() //nolint:gosec,noctx,wrapcheck // G204: the console's page.
}

const autostartName = "libreds-ssh.cmd"

func startupDir() (string, error) {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		return "", fmt.Errorf("dossier APPDATA inconnu")
	}
	return filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"), nil
}

// autostartScript runs the login at the start of the session; the window
// stays open on failure.
func autostartScript(exe string) string {
	lines := []string{
		"@echo off",
		"rem Managed by libreds-cli: SSH certificate at sign-in (libreds-cli ssh autostart --remove).",
		`"` + exe + `" ssh login --if-needed`,
		"if errorlevel 1 pause",
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

func installAutostart(exe string) (string, error) {
	dir, err := startupDir()
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, autostartName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("créer %s : %w", dir, err)
	}
	if err := os.WriteFile(path, []byte(autostartScript(exe)), 0o600); err != nil {
		return "", fmt.Errorf("écrire %s : %w", path, err)
	}
	return path, nil
}

func removeAutostart() (string, error) {
	dir, err := startupDir()
	if err != nil {
		return "", err
	}
	return removeIfThere(filepath.Join(dir, autostartName))
}
