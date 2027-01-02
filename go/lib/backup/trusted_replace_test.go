// SPDX-License-Identifier: Apache-2.0

//go:build unix

package backup

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func openTrustedT(t *testing.T, dir string) *Dir {
	t.Helper()
	d, err := OpenTrusted(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// Replace writes only while the name still leads to the file read (or still
// to nothing); a file replaced, rewritten in place, or created meanwhile is
// kept and nothing is written.
func TestReplaceRefusesAFileChangedSinceItsRead(t *testing.T) {
	dir := t.TempDir()
	d := openTrustedT(t, dir)
	path := filepath.Join(dir, "f.json")
	for name, change := range map[string]func(){
		"renamed over": func() {
			os.WriteFile(filepath.Join(dir, "other"), []byte("theirs"), 0o600)
			os.Rename(filepath.Join(dir, "other"), path)
		},
		"rewritten in place": func() { os.WriteFile(path, []byte("theirs, longer"), 0o600) },
		"touched": func() {
			later := time.Now().Add(time.Hour)
			os.Chtimes(path, later, later)
		},
	} {
		if err := os.WriteFile(path, []byte("mine"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, info, err := d.Read("f.json", 1<<10)
		if err != nil {
			t.Fatal(err)
		}
		change()
		before, _ := os.ReadFile(path)
		if err := d.Replace("f.json", []byte("new"), 0o600, -1, -1, info); !errors.Is(err, ErrChanged) {
			t.Fatalf("%s: %v", name, err)
		}
		if after, _ := os.ReadFile(path); string(after) != string(before) {
			t.Fatalf("%s: the file was written: %q", name, after)
		}
	}
	// None at the read, one created since.
	os.Remove(path)
	_, info, _ := d.Read("f.json", 1<<10)
	os.WriteFile(path, []byte("theirs"), 0o600)
	if err := d.Replace("f.json", []byte("new"), 0o600, -1, -1, info); !errors.Is(err, ErrChanged) {
		t.Fatalf("created since: %v", err)
	}
	// Unchanged: written.
	_, info, _ = d.Read("f.json", 1<<10)
	if err := d.Replace("f.json", []byte("new"), 0o600, -1, -1, info); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Fatalf("not written: %q", b)
	}
	if temps, _ := filepath.Glob(filepath.Join(dir, ".*.tmp")); len(temps) != 0 {
		t.Fatalf("temporary files left: %v", temps)
	}
}

// Resolves fails once the path leads to another directory.
func TestResolvesFollowsThePath(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "etc")
	os.Mkdir(dir, 0o700)
	d := openTrustedT(t, dir)
	if err := d.Resolves(); err != nil {
		t.Fatal(err)
	}
	os.Rename(dir, filepath.Join(base, "old"))
	if err := d.Resolves(); err == nil {
		t.Fatal("a missing path resolved")
	}
	os.Mkdir(dir, 0o700)
	if err := d.Resolves(); err == nil {
		t.Fatal("another directory at the path resolved")
	}
}

// Where the system keeps a birth time, the recorded identity holds it,
// and a file at the same device and inode with another birth time (an
// inode reused) is not removed.
func TestRemoveSameComparesTheBirthTime(t *testing.T) {
	dir := t.TempDir()
	d := openTrustedT(t, dir)
	name, f, err := d.CreateExclusive(".x.")
	if err != nil {
		t.Fatal(err)
	}
	id, err := IDOf(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if id.Birth == 0 {
		t.Skip("no birth time on this system or file system")
	}
	if got, ok := d.ID(name); !ok || got != id {
		t.Fatalf("ID %+v, IDOf %+v", got, id)
	}
	reused := id
	reused.Birth++
	if removed, err := d.RemoveSame(name, reused, 1<<10); removed || err != nil {
		t.Fatalf("another birth time removed: %v %v", removed, err)
	}
	// A record without a birth time (an older one) still matches.
	old := id
	old.Birth = 0
	if removed, err := d.RemoveSame(name, old, 1<<10); !removed || err != nil {
		t.Fatalf("the same file was not removed: %v %v", removed, err)
	}
}
