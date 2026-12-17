package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDesktopEntry(t *testing.T) {
	got := desktopEntry("/usr/bin/libreds-cli")
	for _, want := range []string{"[Desktop Entry]\n", "Type=Application\n", `Exec="/usr/bin/libreds-cli" ssh login --if-needed` + "\n", "Terminal=true\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

func TestAutostartInstallRemove(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	path, err := installAutostart("/usr/bin/libreds-cli")
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(dir, "autostart", "libreds-ssh.desktop") {
		t.Fatalf("path %s", path)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if got, err := removeAutostart(); err != nil || got != path {
		t.Fatalf("remove: %q %v", got, err)
	}
	if got, err := removeAutostart(); err != nil || got != "" {
		t.Fatalf("second remove: %q %v", got, err)
	}
}

func TestOpenBrowserNeedsDisplay(t *testing.T) {
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	if err := openBrowser("https://console.example.test/compte/ssh?code=ABCD-EFGH"); err == nil {
		t.Fatal("browser opened without a graphical session")
	}
}
