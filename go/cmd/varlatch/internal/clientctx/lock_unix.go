// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package clientctx

import (
	"os"

	"golang.org/x/sys/unix"
)

// lockFile takes an exclusive flock on f, waiting for it. The lock goes
// with the open file: closing f releases it, and so does the process
// ending.
func lockFile(f *os.File) error {
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if err != unix.EINTR {
			return err
		}
	}
}
