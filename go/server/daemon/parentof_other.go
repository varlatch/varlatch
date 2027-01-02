// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package daemon

import "os"

// parentOf is this process's parent; another process's is not known here
// (varlatchd runs on Linux only).
func parentOf(pid int) (int, bool) {
	if pid == os.Getpid() {
		return os.Getppid(), true
	}
	return 0, false
}
