// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cli

import (
	"errors"
	"os"
	"syscall"
)

// keepOwner gives f old's owner and group, as root (a file root replaces
// for its service keeps the service's ownership).
func keepOwner(f *os.File, old os.FileInfo) {
	if st, ok := old.Sys().(*syscall.Stat_t); ok && asRoot() {
		_ = f.Chown(int(st.Uid), int(st.Gid))
	}
}

// moveLock takes an exclusive lock on path (made 0600 when missing) without
// waiting, for one `varlatch move` run: held is false when another run
// holds it. release ends it (and the process's end does).
func moveLock(path string) (release func(), held bool, err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return func() { f.Close() }, true, nil
}
