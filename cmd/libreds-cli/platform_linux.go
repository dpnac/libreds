package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// openBrowser opens the page in a graphical session only.
func openBrowser(url string) error {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return errors.New("pas de session graphique")
	}
	return exec.Command("xdg-open", url).Start() //nolint:gosec,noctx,wrapcheck // G204: the console's page.
}

func autostartPath() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("dossier personnel : %w", err)
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "autostart", "libreds-ssh.desktop"), nil
}

// desktopEntry is the XDG autostart entry; a terminal shows the code.
func desktopEntry(exe string) string {
	return strings.Join([]string{
		"[Desktop Entry]",
		"# Managed by libreds-cli (libreds-cli ssh autostart --remove)",
		"Type=Application",
		"Name=LibreDS SSH",
		"Comment=Certificat SSH à l'ouverture de session",
		`Exec="` + exe + `" ssh login --if-needed`,
		"Terminal=true",
		"X-GNOME-Autostart-enabled=true",
	}, "\n") + "\n"
}

func installAutostart(exe string) (string, error) {
	path, err := autostartPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("créer %s : %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(desktopEntry(exe)), 0o600); err != nil {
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
