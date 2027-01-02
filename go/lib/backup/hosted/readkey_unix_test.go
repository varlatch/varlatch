// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hosted

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A read credential's file is a regular file: a FIFO is refused at once,
// never waited on; a symbolic link to a regular file is read.
func TestReadSecretFileRegularOnly(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadSecretFile(fifo); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("a FIFO: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the FIFO was waited on")
	}
	file := filepath.Join(dir, "token")
	os.WriteFile(file, []byte("secret\n"), 0o600)
	link := filepath.Join(dir, "link")
	os.Symlink(file, link)
	if raw, err := ReadSecretFile(link); err != nil || string(raw) != "secret\n" {
		t.Fatalf("through a link: %q %v", raw, err)
	}
	if _, err := ReadSecretFile(dir); err == nil {
		t.Fatal("a directory was read")
	}
}
