// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package hosted

import (
	"io/fs"
	"os"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// linkNew: no O_TMPFILE here; the caller uses a recorded temporary name.
func linkNew(*backup.Dir, string, []byte, fs.FileMode, int) (bool, error) { return false, nil }

// linkFd: no /proc here; the caller links by name.
func linkFd(*backup.Dir, *os.File, string) (bool, error) { return false, nil }
