// SPDX-License-Identifier: Apache-2.0

package pathguard

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResolveEmpty(t *testing.T) {
	for _, input := range []string{"", "   ", "\t\n"} {
		if _, err := Resolve(input); !errors.Is(err, ErrEmptyPath) {
			t.Fatalf("Resolve(%q) error = %v, want ErrEmptyPath", input, err)
		}
	}
}

func TestWithinDirBoundaries(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	siblingDir := filepath.Join(base, "data-backup")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(siblingDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		candidate string
		want      bool
	}{
		{"same directory", dataDir, true},
		{"nested missing leaf", filepath.Join(dataDir, "new", "sub", "recovery.log"), true},
		{"prefix collision sibling", filepath.Join(siblingDir, "recovery.log"), false},
		{"parent directory", base, false},
		{"dotdot escape", filepath.Join(dataDir, "..", "data-backup", "recovery.log"), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := WithinDir(dataDir, tc.candidate)
			if err != nil {
				t.Fatalf("WithinDir(%q, %q) unexpected error: %v", dataDir, tc.candidate, err)
			}
			if got != tc.want {
				t.Fatalf("WithinDir(%q, %q) = %v, want %v", dataDir, tc.candidate, got, tc.want)
			}
		})
	}
}

func TestDisjointFromFileDirHandlesSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}

	base := t.TempDir()
	realData := filepath.Join(base, "real-data")
	aliasParent := filepath.Join(base, "alias-parent")
	otherDir := filepath.Join(base, "other")
	for _, d := range []string{realData, otherDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	realDB := filepath.Join(realData, "cloud.db")
	if err := os.WriteFile(realDB, []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Alias symlink pointing to the real data directory.
	if err := os.Symlink(realData, aliasParent); err != nil {
		t.Fatal(err)
	}

	// Symlinked DB file living in otherDir but targeting realData/cloud.db.
	symlinkDB := filepath.Join(otherDir, "db-link.sqlite")
	if err := os.Symlink(realDB, symlinkDB); err != nil {
		t.Fatal(err)
	}

	// Dangling symlink inside otherDir pointing into realData/missing/recovery.log.
	danglingLink := filepath.Join(otherDir, "dangling-recovery")
	if err := os.Symlink(filepath.Join(realData, "missing", "recovery.log"), danglingLink); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		dbPath    string
		candidate string
		wantSafe  bool
	}{
		{
			name:      "direct sibling rejected",
			dbPath:    realDB,
			candidate: filepath.Join(realData, "recovery.log"),
			wantSafe:  false,
		},
		{
			name:      "candidate through symlinked parent rejected",
			dbPath:    realDB,
			candidate: filepath.Join(aliasParent, "nested", "recovery.log"),
			wantSafe:  false,
		},
		{
			name:      "symlinked db file rejects record beside real db",
			dbPath:    symlinkDB,
			candidate: filepath.Join(realData, "recovery.log"),
			wantSafe:  false,
		},
		{
			name:      "dangling symlink candidate pointing into db dir rejected",
			dbPath:    realDB,
			candidate: danglingLink,
			wantSafe:  false,
		},
		{
			name:      "genuinely separate directory accepted",
			dbPath:    symlinkDB,
			candidate: filepath.Join(otherDir, "recovery.log"),
			wantSafe:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DisjointFromFileDir(tc.dbPath, tc.candidate)
			if err != nil {
				t.Fatalf("DisjointFromFileDir(%q, %q) unexpected error: %v", tc.dbPath, tc.candidate, err)
			}
			if got != tc.wantSafe {
				t.Fatalf("DisjointFromFileDir(%q, %q) = %v, want %v", tc.dbPath, tc.candidate, got, tc.wantSafe)
			}
		})
	}
}

func TestResolveSymlinkLoopFailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}

	base := t.TempDir()
	linkA := filepath.Join(base, "a")
	linkB := filepath.Join(base, "b")
	if err := os.Symlink(linkB, linkA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linkA, linkB); err != nil {
		t.Fatal(err)
	}

	_, err := Resolve(filepath.Join(linkA, "leaf.log"))
	if !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("Resolve(loop) error = %v, want ErrSymlinkLoop", err)
	}
}

func TestSamePathAndDisjointDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}

	base := t.TempDir()
	dirA := filepath.Join(base, "a")
	dirB := filepath.Join(base, "b")
	if err := os.MkdirAll(dirA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirB, 0o755); err != nil {
		t.Fatal(err)
	}
	aliasA := filepath.Join(base, "a-link")
	if err := os.Symlink(dirA, aliasA); err != nil {
		t.Fatal(err)
	}

	same, err := SamePath(filepath.Join(dirA, "missing.txt"), filepath.Join(aliasA, "missing.txt"))
	if err != nil || !same {
		t.Fatalf("SamePath(missing under alias) = %v, %v; want true, nil", same, err)
	}

	disjoint, err := DisjointDirs(dirA, dirB)
	if err != nil || !disjoint {
		t.Fatalf("DisjointDirs(a, b) = %v, %v; want true, nil", disjoint, err)
	}

	disjoint, err = DisjointDirs(dirA, filepath.Join(aliasA, "sub"))
	if err != nil || disjoint {
		t.Fatalf("DisjointDirs(a, aliasA/sub) = %v, %v; want false, nil", disjoint, err)
	}
}
