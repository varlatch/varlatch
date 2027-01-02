// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build darwin || freebsd || openbsd || netbsd

package daemon

import "golang.org/x/sys/unix"

const (
	ioctlGetTermios = unix.TIOCGETA
	ioctlSetTermios = unix.TIOCSETA
)

// flushInput discards what was typed on the terminal fd and not read yet.
func flushInput(fd int) error { return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, fread) }

// fread is <sys/fcntl.h>'s FREAD: TIOCFLUSH's input queue.
const fread = 0x1
