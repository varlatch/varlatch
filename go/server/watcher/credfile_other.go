// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package watcher

import (
	"errors"
	"io/fs"
)

// readRootFile: varlatchd serves on Linux only (its release builds Linux
// binaries); elsewhere the Watcher Credential's file is never read.
func readRootFile(string, int64) ([]byte, fs.FileInfo, error) {
	return nil, nil, errors.New("the Watcher Credential's file is read on a Unix system only")
}
