// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hosted

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// within fails the test when f does not return in time (a read that
// waits on a pipe's writer).
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s blocked", what)
	}
}

// A progress record is read as a trusted record: never through a link,
// never waiting on a pipe, never past its bound; ListProgress returns
// anything under a record's name that is not a regular file in bad, so
// retention holds its archive.
func TestProgressReadsAreBoundedAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	key := strings.Repeat("a", 16)
	id := func(n int) string { return strings.Repeat(string(rune('0'+n)), 8) + "-1111-4111-8111-111111111111" }
	good := &Progress{ArchiveID: id(1), Endpoint: "https://h.example", InstallationRef: "hbi_x", State: StateQueued, Priority: Routine}
	key = good.Identity()
	if err := SaveProgress(dir, good); err != nil {
		t.Fatal(err)
	}
	linked := ProgressPath(dir, id(2), key)
	os.Symlink(ProgressPath(dir, id(1), key), linked)
	piped := ProgressPath(dir, id(3), key)
	if err := syscall.Mkfifo(piped, 0o600); err != nil {
		t.Fatal(err)
	}
	os.Mkdir(ProgressPath(dir, id(4), key), 0o700)
	large := ProgressPath(dir, id(5), key)
	os.WriteFile(large, []byte(strings.Repeat(" ", maxProgressBytes+1)), 0o600)

	for _, path := range []string{linked, piped, large} {
		within(t, "ReadProgress of "+filepath.Base(path), func() {
			if p, err := ReadProgress(path); err == nil || p != nil {
				t.Errorf("%s read: %+v %v", filepath.Base(path), p, err)
			}
		})
	}
	within(t, "ListProgress", func() {
		records, bad, err := ListProgress(dir, "")
		if err != nil || len(records) != 1 || records[0].ArchiveID != id(1) {
			t.Fatalf("records %v %v", records, err)
		}
		for _, n := range []int{2, 3, 4, 5} {
			if !slices.Contains(bad, filepath.Base(ProgressPath(dir, id(n), key))) {
				t.Errorf("%s is not in bad: %v", id(n), bad)
			}
		}
	})
}
