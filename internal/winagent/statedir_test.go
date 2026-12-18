package winagent

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeDirs is a file system for prepareStateDir: path → trusted.
type fakeDirs struct {
	dirs  map[string]bool
	calls []string
	// race makes create fail once with errExists (another process made
	// the folder, untrusted).
	race string
}

func (f *fakeDirs) inspect(p string) (bool, bool, error) {
	trusted, ok := f.dirs[p]
	return ok, trusted, nil
}

func (f *fakeDirs) quarantine(p, to string) error {
	f.calls = append(f.calls, "move "+p)
	for k, v := range f.dirs {
		if k == p || filepath.Dir(k) == p {
			delete(f.dirs, k)
			f.dirs[to+k[len(p):]] = v
		}
	}
	return nil
}

func (f *fakeDirs) create(p, sddl string) error {
	if p == f.race {
		f.race = ""
		f.dirs[p] = false
		return errExists
	}
	f.calls = append(f.calls, "create "+p+" "+sddl)
	f.dirs[p] = true
	return nil
}

func (f *fakeDirs) secure(p, sddl string) error {
	f.calls = append(f.calls, "secure "+p+" "+sddl)
	return nil
}

func TestPrepareStateDir(t *testing.T) {
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	parent := filepath.Join("pd", "LibreDS")
	dir := filepath.Join(parent, "agent")
	for _, tc := range []struct {
		name  string
		dirs  map[string]bool
		race  string
		calls []string
		moved int
	}{
		{"fresh", map[string]bool{}, "", []string{"create " + parent + " " + sddlParent, "create " + dir + " " + sddlState}, 0},
		{"existing, made by the agent", map[string]bool{parent: true, dir: true}, "",
			[]string{"secure " + parent + " " + sddlParent, "secure " + dir + " " + sddlState}, 0},
		{"made by a user before the installation", map[string]bool{parent: false, dir: false}, "",
			[]string{"move " + parent, "create " + parent + " " + sddlParent, "create " + dir + " " + sddlState}, 1},
		{"state folder made by a user", map[string]bool{parent: true, dir: false}, "",
			[]string{"secure " + parent + " " + sddlParent, "move " + dir, "create " + dir + " " + sddlState}, 1},
		{"made by a user meanwhile", map[string]bool{parent: true}, dir,
			[]string{"secure " + parent + " " + sddlParent, "move " + dir, "create " + dir + " " + sddlState}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeDirs{dirs: tc.dirs, race: tc.race}
			moved, err := prepareStateDir(f, dir, now)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(f.calls, tc.calls) || len(moved) != tc.moved {
				t.Fatalf("calls = %q, moved %v", f.calls, moved)
			}
			for _, m := range moved {
				if !strings.HasSuffix(m, ".untrusted-20260110-120000") {
					t.Errorf("moved to %s", m)
				}
			}
			if !f.dirs[dir] || !f.dirs[parent] {
				t.Errorf("folders = %v", f.dirs)
			}
		})
	}
}

func TestPrepareStateDirStops(t *testing.T) {
	f := &stubbornDirs{}
	if _, err := prepareStateDir(f, filepath.Join("pd", "LibreDS", "agent"), time.Now()); err == nil {
		t.Fatal("no error when the folder keeps appearing")
	}
}

// stubbornDirs: the folder is always created by someone else first, and
// trusted when looked at (an administrator's process).
type stubbornDirs struct{}

func (stubbornDirs) inspect(string) (bool, bool, error) { return false, false, nil }
func (stubbornDirs) quarantine(string, string) error    { return errors.New("unexpected") }
func (stubbornDirs) create(string, string) error        { return errExists }
func (stubbornDirs) secure(string, string) error        { return nil }
