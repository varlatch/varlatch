// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package daemon

import (
	"errors"
	"io/fs"
)

// keyDir is unix-only: Root KEK rotation changes key files only where
// openat, renameat and O_NOFOLLOW are.
type keyDir struct{ path string }

type keyFileRead struct {
	present  bool
	raw      []byte
	mode     uint32
	uid, gid int
	id       fileID
}

type fileID struct{ dev, ino uint64 }

func (r *keyFileRead) clear() { clear(r.raw) }

var errKeyDirUnsupported = errors.New("changing Root KEK files is not supported on this platform")

func openKeyDir(string, func(string)) (*keyDir, error) { return nil, errKeyDirUnsupported }
func (d *keyDir) close()                               {}
func (d *keyDir) lock() error                          { return errKeyDirUnsupported }
func (d *keyDir) id(string) (fileID, bool, error)      { return fileID{}, false, errKeyDirUnsupported }
func lockDaemonStopped(string) (func(), error)         { return nil, errKeyDirUnsupported }
func (d *keyDir) full(name string) string              { return d.path + "/" + name }
func (d *keyDir) kind(string) (fs.FileMode, bool, error) {
	return 0, false, errKeyDirUnsupported
}
func (d *keyDir) read(string) (keyFileRead, error) { return keyFileRead{}, errKeyDirUnsupported }
func (d *keyDir) names(string) ([]string, error)   { return nil, errKeyDirUnsupported }
func (d *keyDir) rename(string, string) error      { return errKeyDirUnsupported }
func (d *keyDir) unlink(string) error              { return errKeyDirUnsupported }
func (d *keyDir) sync() error                      { return errKeyDirUnsupported }
func currentOwner() (uid, gid int)                 { return -1, -1 }
func dirWritable(string) bool                      { return true }
func (d *keyDir) stage(string, []byte, uint32, bool, int, int) (string, error) {
	return "", errKeyDirUnsupported
}
