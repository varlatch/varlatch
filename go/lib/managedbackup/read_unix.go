// SPDX-License-Identifier: Apache-2.0

//go:build unix

package managedbackup

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// readRegularBounded opens path with O_NOFOLLOW and O_NONBLOCK (a named pipe
// with no writer returns at once instead of blocking), checks on the open
// descriptor that it is a regular file, and reads at most maxBytes.
func readRegularBounded(path string, maxBytes int64) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxBytes)
	}
	return data, nil
}
