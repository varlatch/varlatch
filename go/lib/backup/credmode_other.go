// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package backup

import (
	"io/fs"
	"os"
)

// FileGID: no Unix modes here; nothing is judged.
func FileGID(fs.FileInfo) (int, bool) { return 0, false }

// openCredentialsNoBlock opens path read-only.
func openCredentialsNoBlock(path string) (*os.File, error) { return os.Open(path) }
