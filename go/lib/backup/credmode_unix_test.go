// SPDX-License-Identifier: Apache-2.0

//go:build unix

package backup

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO with no writer must be refused immediately without blocking
// (openCredentialsNoBlock uses O_NONBLOCK + fstat).
func TestReadCredentialsRefusesFIFOWithoutBlocking(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "creds.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		fn   func(string) (any, error)
	}{
		{"ReadPrivateCredentials", func(p string) (any, error) { return ReadPrivateCredentials(p) }},
		{"ReadCredentials", func(p string) (any, error) { return ReadCredentials(p) }},
	} {
		done := make(chan error, 1)
		go func() {
			_, err := c.fn(fifo)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("%s on FIFO: %v", c.name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s blocked on FIFO", c.name)
		}
	}
}
