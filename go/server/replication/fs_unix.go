// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package replication

import (
	"fmt"
	"os"
	"syscall"
)

const noFollowFileFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func checkPrivateDirOwnerPerm(dir string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: cannot inspect ownership of %s", ErrUnsafeDir, dir)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: %s owned by uid %d, want %d", ErrUnsafeDir, dir, st.Uid, os.Geteuid())
	}
	if fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("%w: %s mode is %04o, want 0700", ErrUnsafeDir, dir, fi.Mode().Perm())
	}
	return nil
}
