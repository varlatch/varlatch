// SPDX-License-Identifier: Apache-2.0

//go:build unix

package preread

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// OpenRegular opens path for reading only when it is a regular file: it
// opens without blocking (a FIFO's open never waits for a writer), checks
// the file it opened (a symbolic link is followed; its target must be a
// regular file), and then makes reads block again. Anything else is
// refused at once. It suits Keep.
func OpenRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	raw, err := f.SyscallConn()
	if err == nil {
		cerr := raw.Control(func(fd uintptr) { err = unix.SetNonblock(int(fd), false) })
		if cerr != nil {
			err = cerr
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
