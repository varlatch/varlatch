// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hosted

import "golang.org/x/sys/unix"

// freeBytes is the space left on dir's file system for this process;
// known false when it cannot be read.
func freeBytes(dir string) (uint64, bool) {
	var st unix.Statfs_t
	if unix.Statfs(dir, &st) != nil {
		return 0, false
	}
	return uint64(st.Bavail) * uint64(st.Bsize), true
}
