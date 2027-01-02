// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hosted

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// lockIn takes the exclusive pairing lock in a trusted directory: pair and
// unpair take the same one, so no pairing and no unpairing overlap. It does
// not wait: a second command is refused.
func lockIn(d *backup.Dir) (func(), error) {
	path := filepath.Join(d.Path(), backup.PairingLockFile)
	fd, err := unix.Openat(d.Fd(), backup.PairingLockFile, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("cannot open the pairing lock %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another pair or unpair holds %s; wait for it to finish", path)
	}
	return func() {
		_ = unix.Flock(fd, unix.LOCK_UN)
		f.Close()
	}, nil
}

// noFollow refuses a final symbolic link on open.
const noFollow = unix.O_NOFOLLOW
