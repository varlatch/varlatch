// SPDX-License-Identifier: Apache-2.0

//go:build unix && !linux

package backup

import "golang.org/x/sys/unix"

// WalkDirFlags opens a directory on the way to a file (walk_linux.go).
const WalkDirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
