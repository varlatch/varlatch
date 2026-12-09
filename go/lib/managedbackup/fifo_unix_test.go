// SPDX-License-Identifier: Apache-2.0

//go:build unix

package managedbackup

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// P1-3: a named pipe on /keys, with no writer, is refused at once instead of
// stalling the check (and, in the launcher, the offline snapshot).
func TestNamedPipeIsRefusedWithoutBlocking(t *testing.T) {
	for _, which := range []string{"destinations", "credentials"} {
		t.Run(which, func(t *testing.T) {
			l := newLayout(t)
			fifo := filepath.Join(l.Mount.KeysDir, "pipe.json")
			if err := unix.Mkfifo(fifo, 0o600); err != nil {
				t.Fatal(err)
			}
			dests := fifo
			if which == "credentials" {
				dests = write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), s3Dest(fifo))
			}
			done := make(chan error, 1)
			go func() {
				_, err := Classify(l.Mount, dests, "offsite", ContainerFiles)
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "not a regular file") {
					t.Fatalf("Classify on a named pipe = %v; want not a regular file", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("Classify blocked on a named pipe with no writer")
			}
		})
	}
}
