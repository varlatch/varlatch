// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package backup

import (
	"errors"
	"io"
	"io/fs"
	"os"
)

// Root's pairing files are kept on Linux and macOS hosts only.
var errNotUnix = errors.New("pairing a hosted backup destination runs on a Linux or macOS host")

// TrustedDir refuses: see trusted_unix.go.
func TrustedDir(string) error { return errNotUnix }

// Dir is a trusted directory; none can be opened here.
type Dir struct{}

// OpenTrusted refuses.
func OpenTrusted(string) (*Dir, error) { return nil, errNotUnix }

// OpenCloud: a managed container is Linux.
func OpenCloud() (*Dir, error) { return nil, errNotUnix }

func (*Dir) Lock() error                                       { return errNotUnix }
func (*Dir) Path() string                                      { return "" }
func (*Dir) Close() error                                      { return nil }
func (*Dir) Sync() error                                       { return errNotUnix }
func (*Dir) Read(string, int64) ([]byte, fs.FileInfo, error)   { return nil, nil, errNotUnix }
func (*Dir) Exists(string) bool                                { return false }
func (*Dir) Write(string, []byte, fs.FileMode, int, int) error { return errNotUnix }
func (*Dir) Resolves() error                                   { return errNotUnix }
func (*Dir) Replace(string, []byte, fs.FileMode, int, int, fs.FileInfo) error {
	return errNotUnix
}
func (*Dir) CreateExclusive(string) (string, *os.File, error) { return "", nil, errNotUnix }
func (*Dir) Link(string, string) error                        { return errNotUnix }
func (*Dir) Unlink(string) error                              { return errNotUnix }
func (*Dir) Fd() int                                          { return -1 }
func (*Dir) RemoveIf(string, int64, func(fs.FileInfo, []byte) bool) (bool, error) {
	return false, errNotUnix
}
func (*Dir) ID(string) (FileID, bool)                       { return FileID{}, false }
func (*Dir) RemoveSame(string, FileID, int64) (bool, error) { return false, errNotUnix }

// IDOf refuses.
func IDOf(*os.File) (FileID, error) { return FileID{}, errNotUnix }

// ErrChanged is a file replaced or changed since it was read.
var ErrChanged = errors.New("changed since it was read")

// ErrExist is a link to a name that exists.
var ErrExist = fs.ErrExist

// ReadTrustedFile reads a small file (no owner checks here).
func ReadTrustedFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(raw)) > max {
		return nil, errors.New("larger than its limit")
	}
	return raw, err
}

// ReadServiceFile is ReadTrustedFile here (see trusted_unix.go).
func ReadServiceFile(path string, max int64, _ int) ([]byte, error) {
	return ReadTrustedFile(path, max)
}

// DirOwner is -1 here: no owner is taken (see trusted_unix.go).
func DirOwner(string) int { return -1 }

// ReadBoundedFile reads a small regular file (see trusted_unix.go).
func ReadBoundedFile(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New(path + " is not a regular file")
	}
	return ReadTrustedFile(path, max)
}

// WriteFileIn refuses: see trusted_unix.go.
func WriteFileIn(string, []byte, fs.FileMode, int, int) error { return errNotUnix }
