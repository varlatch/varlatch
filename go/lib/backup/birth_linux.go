// SPDX-License-Identifier: Apache-2.0

//go:build linux

package backup

import "golang.org/x/sys/unix"

// birthAt is the birth time (nanoseconds since the epoch) of name in the
// directory dirfd (statx; flags as fstatat's), 0 when the system or file
// system does not record one.
func birthAt(dirfd int, name string, flags int) int64 {
	var st unix.Statx_t
	if unix.Statx(dirfd, name, flags, unix.STATX_BTIME, &st) != nil || st.Mask&unix.STATX_BTIME == 0 {
		return 0
	}
	return st.Btime.Sec*1e9 + int64(st.Btime.Nsec)
}

// birthOfFd is birthAt for the open file fd.
func birthOfFd(fd int) int64 { return birthAt(fd, "", unix.AT_EMPTY_PATH) }
