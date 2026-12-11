// SPDX-License-Identifier: Apache-2.0

//go:build unix

package backup

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// LockRestoreCheck makes a check's scratch directory, or takes the one a
// killed check left, and locks it (flock on the directory itself, gone with
// the process). release removes it.
func LockRestoreCheck(dir string) (release func(), err error) {
	path := filepath.Join(dir, RestoreCheckWork)
	for range 10 {
		if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		f, err := lockDir(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue // another removed it meanwhile
		case errors.Is(err, unix.EWOULDBLOCK):
			return nil, ErrRestoreCheckRunning
		case errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ELOOP):
			// A link, or a file: none of a check's.
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
			continue
		case err != nil:
			return nil, err
		}
		// What is locked is what has the name, not one removed meanwhile.
		locked, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		if named, err := os.Lstat(path); err != nil || !os.SameFile(locked, named) {
			_ = f.Close()
			continue
		}
		return func() { _ = os.RemoveAll(path); _ = f.Close() }, nil
	}
	return nil, ErrRestoreCheckRunning
}

// removeStaleCheck removes a check's scratch that no check holds, holding
// it meanwhile: a check that starts then makes its own.
func removeStaleCheck(path string) error {
	f, err := lockDir(path)
	switch {
	case errors.Is(err, unix.EWOULDBLOCK), errors.Is(err, fs.ErrNotExist):
		return nil // a check has it, or may be making it now
	case errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ELOOP):
		return os.Remove(path) // a link, or a file
	case err != nil:
		return err
	}
	defer f.Close()
	locked, err := f.Stat()
	if err != nil {
		return err
	}
	if named, err := os.Lstat(path); err != nil || !os.SameFile(locked, named) {
		return nil // removed meanwhile: what has the name is another check's
	}
	return os.RemoveAll(path)
}

func lockDir(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
