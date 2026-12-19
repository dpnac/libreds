package main

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"testing"
)

// TestPostgresDump checks that the postgres user can read the copy of a
// dump kept under a directory it cannot enter, and nobody else can.
func TestPostgresDump(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := user.Lookup("postgres"); err != nil {
		t.Skip("no postgres user")
	}
	closed := t.TempDir()
	if err := os.Chmod(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(closed, "database.dump")
	if err := os.WriteFile(src, []byte("PGDMP fictif"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("runuser", "-u", "postgres", "--", "cat", src).Run(); err == nil { //nolint:gosec // test.
		t.Fatal("postgres reads the closed directory: the test proves nothing")
	}
	dump, done, err := postgresDump(src)
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("runuser", "-u", "postgres", "--", "cat", dump).CombinedOutput() //nolint:gosec // test.
	if err != nil || string(out) != "PGDMP fictif" {
		t.Fatalf("postgres cannot read the copy: %v %s", err, out)
	}
	if err := exec.Command("runuser", "-u", "nobody", "--", "cat", dump).Run(); err == nil { //nolint:gosec // test.
		t.Fatal("nobody reads the copy")
	}
	if err := exec.Command("runuser", "-u", "postgres", "--", "ls", filepath.Dir(dump)).Run(); err == nil { //nolint:gosec // test.
		t.Fatal("the copy's directory is listable")
	}
	done()
	if _, err := os.Stat(filepath.Dir(dump)); !os.IsNotExist(err) {
		t.Fatalf("copy left behind: %v", err)
	}
}
