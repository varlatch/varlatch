// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package clientctx

import "os"

// SyncDir flushes a directory's entries (a rename or a removal in it) to
// the disk.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
