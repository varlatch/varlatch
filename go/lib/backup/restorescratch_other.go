// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package backup

import (
	"os"
	"path/filepath"
)

// LockRestoreCheck makes a check's scratch directory; release removes it.
// varlatchd does not serve here: nothing else uses the data directory.
func LockRestoreCheck(dir string) (release func(), err error) {
	path := filepath.Join(dir, RestoreCheckWork)
	return func() { _ = os.RemoveAll(path) }, os.MkdirAll(path, 0o700)
}

func removeStaleCheck(path string) error { return os.RemoveAll(path) }
