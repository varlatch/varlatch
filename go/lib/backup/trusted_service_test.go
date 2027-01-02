// SPDX-License-Identifier: Apache-2.0

//go:build unix

package backup

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup/internal/owner"
)

// ReadServiceFile, as root, takes a file the
// service account (DirOwner) owns, still never through a link, never waiting
// on a pipe, never writable by others; ReadTrustedFile, as root, does not.
func TestReadServiceFileAsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("runs as a user other than root")
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	path := filepath.Join(dir, "r.json")
	os.WriteFile(path, []byte("{}"), 0o600)
	prev := owner.EffectiveUID
	owner.EffectiveUID = func() int { return 0 }
	t.Cleanup(func() { owner.EffectiveUID = prev })

	if _, err := ReadTrustedFile(path, 1<<10); err == nil {
		t.Fatal("setup: as root, ReadTrustedFile took another user's file")
	}
	if _, err := ReadServiceFile(path, 1<<10, -1); err == nil {
		t.Fatal("no service account: another user's file was taken")
	}
	service := DirOwner(dir)
	if service != os.Geteuid() {
		t.Fatalf("DirOwner %d, want %d", service, os.Geteuid())
	}
	if b, err := ReadServiceFile(path, 1<<10, service); err != nil || string(b) != "{}" {
		t.Fatalf("the service account's file: %q %v", b, err)
	}
	if b, err := ReadServiceFile(filepath.Join(dir, "none"), 1<<10, service); err != nil || b != nil {
		t.Fatalf("no file: %q %v", b, err)
	}
	os.Chmod(path, 0o620)
	if _, err := ReadServiceFile(path, 1<<10, service); err == nil {
		t.Fatal("a file its group may write was taken")
	}
	os.Chmod(path, 0o600)
	link := filepath.Join(dir, "l.json")
	os.Symlink(path, link)
	if _, err := ReadServiceFile(link, 1<<10, service); err == nil {
		t.Fatal("read through a link")
	}
	pipe := filepath.Join(dir, "p.json")
	syscall.Mkfifo(pipe, 0o600)
	done := make(chan error, 1)
	go func() { _, err := ReadServiceFile(pipe, 1<<10, service); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a pipe was read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waited on a pipe")
	}
	if _, err := ReadServiceFile(path, 1, service); err == nil {
		t.Fatal("read past its bound")
	}
	// A directory others may write, a link to one, and a file name no
	// owner.
	os.Chmod(dir, 0o770)
	if DirOwner(dir) != -1 {
		t.Fatal("a group-writable directory named an owner")
	}
	os.Chmod(dir, 0o700)
	linked := filepath.Join(t.TempDir(), "d")
	os.Symlink(dir, linked)
	if DirOwner(linked) != -1 || DirOwner(path) != -1 {
		t.Fatal("a link or a file named an owner")
	}
}
