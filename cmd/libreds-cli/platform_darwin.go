package main

import (
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
)

func openBrowser(url string) error {
	return exec.Command("open", url).Start() //nolint:gosec,noctx,wrapcheck // G204: the console's page.
}

const launchLabel = "fr.dpnac.libreds-ssh"

func autostartPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("dossier personnel : %w", err)
	}
	return filepath.Join(home, "Library", "LaunchAgents", launchLabel+".plist"), nil
}

// launchAgent runs the login when the user signs in.
func launchAgent(exe string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Managed by libreds-cli (libreds-cli ssh autostart --remove) -->
<plist version="1.0">
<dict>
	<key>Label</key><string>` + launchLabel + `</string>
	<key>ProgramArguments</key>
	<array><string>` + html.EscapeString(exe) + `</string><string>ssh</string><string>login</string><string>--if-needed</string></array>
	<key>RunAtLoad</key><true/>
</dict>
</plist>
`
}

func installAutostart(exe string) (string, error) {
	path, err := autostartPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("créer %s : %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(launchAgent(exe)), 0o600); err != nil {
		return "", fmt.Errorf("écrire %s : %w", path, err)
	}
	return path, nil
}

func removeAutostart() (string, error) {
	path, err := autostartPath()
	if err != nil {
		return "", err
	}
	return removeIfThere(path)
}
