// SPDX-License-Identifier: Apache-2.0

//go:build linux

package hosted

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// linkNew puts b at name in d as a file that never had a name before it was
// complete: an unnamed file (O_TMPFILE) in d, written, given its mode and
// group, synced, then linked to name, which fails when the name exists. A
// crash leaves nothing. Without O_TMPFILE or /proc, ok is false and the
// caller uses a recorded temporary name.
func linkNew(d *backup.Dir, name string, b []byte, mode fs.FileMode, gid int) (ok bool, err error) {
	if !useTmpfile {
		return false, nil
	}
	fd, err := unix.Openat(d.Fd(), ".", unix.O_TMPFILE|unix.O_WRONLY|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return false, nil
	}
	f := os.NewFile(uintptr(fd), "tmpfile")
	defer f.Close()
	if err := fillOpen(f, b, mode, gid); err != nil {
		return true, err
	}
	err = unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd), d.Fd(), name, unix.AT_SYMLINK_FOLLOW)
	switch {
	case errors.Is(err, unix.EEXIST):
		return true, ErrNameTaken
	case errors.Is(err, unix.ENOENT):
		return false, nil
	}
	return true, err
}

// linkFd links the open file f to name in d by its descriptor
// (/proc/self/fd, AT_SYMLINK_FOLLOW): the file linked is f, whatever its
// own name leads to now. backup.ErrExist when name exists; linked is false
// without /proc, when access to it is denied, or when f has no name left,
// and the caller links by name.
func linkFd(d *backup.Dir, f *os.File, name string) (linked bool, err error) {
	if !useFdLink {
		return false, nil
	}
	c, err := f.SyscallConn()
	if err != nil {
		return false, nil
	}
	cerr := c.Control(func(fd uintptr) {
		err = unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd), d.Fd(), name, unix.AT_SYMLINK_FOLLOW)
	})
	switch {
	case cerr != nil, errors.Is(err, unix.ENOENT), errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		// No /proc, no name left, or a policy that denies /proc/self/fd:
		// the caller links by name, with its identity checks.
		return false, nil
	case errors.Is(err, unix.EEXIST):
		return true, backup.ErrExist
	}
	return true, err
}
