// SPDX-License-Identifier: Apache-2.0

//go:build unix && !linux

package backup

// birthAt: no statx here; a FileID keeps no birth time.
func birthAt(int, string, int) int64 { return 0 }

// birthOfFd: no statx here.
func birthOfFd(int) int64 { return 0 }
