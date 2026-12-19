package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dpnac/libreds/internal/backup"
)

func TestBackupVerifyCommand(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "var", "lib", "libreds")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "master.key"), []byte("fictive key 0123456789abcdef0123"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "copie.tar")
	if err := backup.SafetyCopy(archive, backup.Paths{DataDir: data}, func(f string) error {
		return os.WriteFile(f, []byte("dump"), 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	if err := runBackup(context.Background(), []string{"verify", "-work-dir", root, archive}); err != nil {
		t.Fatal(err)
	}
	// An altered archive is refused.
	b, _ := os.ReadFile(archive)
	for i := range b {
		if string(b[i:i+4]) == "dump" {
			b[i] = 'D'
			break
		}
	}
	bad := filepath.Join(root, "alteree.tar")
	if err := os.WriteFile(bad, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runBackup(context.Background(), []string{"verify", "-work-dir", root, bad}); err == nil {
		t.Fatal("altered archive accepted")
	}
	entries, _ := filepath.Glob(filepath.Join(root, "libreds-verify-*"))
	if len(entries) != 0 {
		t.Fatalf("work directories left: %v", entries)
	}
}
