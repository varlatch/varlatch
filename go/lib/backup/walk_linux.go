// SPDX-License-Identifier: Apache-2.0

package backup

import "golang.org/x/sys/unix"

// WalkDirFlags opens a directory on the way to a file, to check it and to
// open the next one in it: O_PATH, since a managed container's sandbox
// lets varlatchd read only the volumes, not "/" above them.
const WalkDirFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
