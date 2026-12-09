// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/managedbackup"
)

// P1-3: the launcher's regular-file reader refuses a named pipe with no
// writer at once; before, the blocking open stalled it (and so the offline
// snapshot, with varlatchd already stopped).
func TestReadRegularFileBoundedRefusesANamedPipeWithoutBlocking(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "backup-destinations.json")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readRegularFileBounded(fifo, 1<<10)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("readRegularFileBounded on a named pipe = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("readRegularFileBounded blocked on a named pipe with no writer")
	}
}

// P1-1: the launcher's production mounts are the shared container mounts
// varlatchd's pre-flight uses, so both judge the same keys mount.
func TestLauncherMountsAreTheSharedContainerMounts(t *testing.T) {
	p := defaultPaths()
	if got := managedMounts(p); got != managedbackup.ContainerMounts {
		t.Fatalf("launcher mounts %+v, shared %+v", got, managedbackup.ContainerMounts)
	}
}
