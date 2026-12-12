package db

import (
	"testing"
	"testing/fstest"
)

func TestEmbeddedMigrations(t *testing.T) {
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	for i, m := range ms {
		if m.Version != i+1 {
			t.Errorf("migration %d has version %d: versions must be contiguous from 1", i, m.Version)
		}
	}
}

func TestLoadMigrationsRejectsBadNames(t *testing.T) {
	tests := map[string]fstest.MapFS{
		"bad name":  {"m/1_init.sql": {Data: []byte("")}},
		"duplicate": {"m/0001_a.sql": {}, "m/0001_b.sql": {}},
	}
	for name, fsys := range tests {
		if _, err := loadMigrations(fsys, "m"); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestDiffRefusesUnknownApplied(t *testing.T) {
	all := []Migration{{Version: 1}, {Version: 2}}
	st, err := diff(all, []int{1})
	if err != nil || len(st.Pending) != 1 || st.Pending[0].Version != 2 {
		t.Fatalf("diff = %+v, %v", st, err)
	}
	if _, err := diff(all, []int{1, 2, 3}); err == nil {
		t.Error("a database newer than the binary must be refused")
	}
}
