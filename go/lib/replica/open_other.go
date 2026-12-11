// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package replica

import (
	"fmt"
	"os"
)

// openRegularFile opens path only if it is a regular file and matches Lstat.
func openRegularFile(path string) (*os.File, os.FileInfo, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %s is not a regular file", ErrSize, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	ffi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		f.Close()
		return nil, nil, fmt.Errorf("%w: %s changed during open", ErrSize, path)
	}
	return f, ffi, nil
}

// checkOutputDir verifies dir is an existing real directory. On Windows, ACL
// ownership and write-permission restrictions are the caller's responsibility.
func checkOutputDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%w: output directory %s is not a real directory", ErrUnsafeOutputDir, dir)
	}
	return nil
}
