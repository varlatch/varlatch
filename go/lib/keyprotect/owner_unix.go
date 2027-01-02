// SPDX-License-Identifier: Apache-2.0

//go:build unix

package keyprotect

import (
	"io/fs"
	"syscall"
)

// OwnerUID returns the numeric file owner, or -1 if unavailable.
func OwnerUID(info fs.FileInfo) int {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}
