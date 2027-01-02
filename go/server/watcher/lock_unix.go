// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package watcher

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// LockPairing takes the pairing lock: an exclusive flock on LockFileName in
// the trusted configuration directory, which pair and unpair hold from
// reading varlatchd.conf again through the pending records, the credential
// file, varlatchd.conf and the running varlatchd's reload. Another holder is
// waited for up to wait, then ErrBusy. The kernel releases it when the
// process ends, however it ends.
func LockPairing(configDir string, wait time.Duration) (func(), error) {
	return LockFile(configDir, LockFileName, wait)
}

// LockFile is LockPairing with a file of another name.
func LockFile(configDir, name string, wait time.Duration) (func(), error) {
	d, err := backup.OpenTrusted(configDir)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Openat(d.Fd(), name, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	d.Close()
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: filepath.Join(configDir, name), Err: err}
	}
	// An existing lock file another account can open could be locked by it:
	// root's regular file, no group or other access.
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, &os.PathError{Op: "stat", Path: filepath.Join(configDir, name), Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || !rootOwned(int(st.Uid)) || st.Mode&0o077 != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("%s is not root's own file (it must be a regular file owned by root with mode 0600; it is mode %04o, uid %d): remove it, then run this again", filepath.Join(configDir, name), st.Mode&0o7777, st.Uid)
	}
	deadline := time.Now().Add(wait)
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { unix.Close(fd) }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			unix.Close(fd)
			return nil, &os.PathError{Op: "lock", Path: filepath.Join(configDir, name), Err: err}
		}
		if !time.Now().Before(deadline) {
			unix.Close(fd)
			return nil, ErrBusy
		}
		time.Sleep(lockPoll)
	}
}

// lockPoll is how often a waiting pair or unpair tries the lock again.
const lockPoll = 50 * time.Millisecond
