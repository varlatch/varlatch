// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package kek

import (
	"os"

	"golang.org/x/sys/unix"
)

// openNoFollowNonblock opens path read-only without following a symlink at
// its last component and without blocking (on a FIFO with no writer, for
// one).
func openNoFollowNonblock(path string) (*os.File, error) {
	for {
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		return os.NewFile(uintptr(fd), path), nil
	}
}
