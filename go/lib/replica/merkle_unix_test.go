// SPDX-License-Identifier: Apache-2.0

//go:build unix

package replica

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestMerkleBuildTreeFromFileRejectsFIFOAndSymlink checks that a FIFO with no
// writer is rejected without blocking, and a symlink to a regular file is rejected.
func TestMerkleBuildTreeFromFileRejectsFIFOAndSymlink(t *testing.T) {
	dir := t.TempDir()

	fifo := filepath.Join(dir, "pipe.db")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	if _, err := BuildTreeFromFile(fifo, 4096, 16); !errors.Is(err, ErrSize) {
		t.Errorf("BuildTreeFromFile(fifo) err = %v, want ErrSize", err)
	}

	target := filepath.Join(dir, "real.db")
	if err := os.WriteFile(target, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.db")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := BuildTreeFromFile(link, 4096, 16); !errors.Is(err, ErrSize) {
		t.Errorf("BuildTreeFromFile(symlink) err = %v, want ErrSize", err)
	}
}
