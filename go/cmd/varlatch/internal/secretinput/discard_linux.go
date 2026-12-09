// SPDX-License-Identifier: Apache-2.0

package secretinput

import "golang.org/x/sys/unix"

// discardInput drops what was typed but not yet read (tcflush TCIFLUSH),
// including bytes the terminal has not processed yet, so restoring echo
// never shows a half-typed secret.
func discardInput(fd int) { _ = unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH) }
