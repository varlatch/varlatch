// SPDX-License-Identifier: Apache-2.0

//go:build unix

package replica

import (
	"fmt"
	"os"
	"syscall"
)

// openRegularFile opens path only if it is a regular file, avoiding blocking on
// FIFOs and refusing symlinks or concurrent path swaps between Lstat and Open.
func openRegularFile(path string) (*os.File, os.FileInfo, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %s is not a regular file", ErrSize, path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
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

// checkOutputDir enforces the private output-directory precondition on Unix:
// dir must be a real directory (not a symlink), owned by the effective UID,
// with no group or other write bits set.
func checkOutputDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%w: output directory %s is not a real directory", ErrUnsafeOutputDir, dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: cannot inspect ownership of %s", ErrUnsafeOutputDir, dir)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: output directory %s owned by uid %d, want %d", ErrUnsafeOutputDir, dir, st.Uid, os.Geteuid())
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: output directory %s has group/other write bits (%04o)", ErrUnsafeOutputDir, dir, fi.Mode().Perm())
	}
	return nil
}
