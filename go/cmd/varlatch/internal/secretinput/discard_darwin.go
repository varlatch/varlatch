// SPDX-License-Identifier: Apache-2.0

package secretinput

import "golang.org/x/sys/unix"

// discardInput drops what was typed but not yet read (TIOCFLUSH with
// FREAD, which is 1 like TCIFLUSH), so restoring echo never shows a
// half-typed secret.
func discardInput(fd int) { _ = unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, unix.TCIFLUSH) }
