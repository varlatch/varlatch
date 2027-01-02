// SPDX-License-Identifier: Apache-2.0

//go:build unix

package preread

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// OpenRegular refuses a FIFO at once, rather than waiting for a writer, and
// anything else that is not a regular file; a symbolic link is followed to
// its target, which must be a regular file.
func TestOpenRegular(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	file := filepath.Join(dir, "file")
	os.WriteFile(file, []byte("content"), 0o600)
	toFile, toFifo := filepath.Join(dir, "to-file"), filepath.Join(dir, "to-fifo")
	os.Symlink(file, toFile)
	os.Symlink(fifo, toFifo)
	for _, path := range []string{fifo, toFifo, dir} {
		done := make(chan error, 1)
		go func() {
			f, err := OpenRegular(path)
			if f != nil {
				f.Close()
			}
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: opened", path)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the open waited", path)
		}
	}
	for _, path := range []string{file, toFile} {
		f, err := OpenRegular(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
		if err != nil || flags&unix.O_NONBLOCK != 0 {
			t.Errorf("%s: still nonblocking (%#x, %v)", path, flags, err)
		}
		b := make([]byte, 16)
		n, _ := f.Read(b)
		f.Close()
		if string(b[:n]) != "content" {
			t.Errorf("%s: read %q", path, b[:n])
		}
	}
	// Kept: the refusal is kept, and given where the file is used.
	Keep(fifo, OpenRegular)
	if _, err, ok := Kept(fifo); !ok || err == nil {
		t.Fatalf("kept FIFO: %v %v", ok, err)
	}
}
