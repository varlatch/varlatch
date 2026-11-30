// SPDX-License-Identifier: AGPL-3.0-or-later

package kek

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/varlatch/varlatch/go/lib/envelope"
)

// MaxKeyFileSize caps what a read of a leftover or staged key file takes: a
// Root KEK file is one line of 64 hex digits (or 44 base64 characters), so
// anything larger is not a key file.
const MaxKeyFileSize = 4096

// ReadKeyFileNoFollow reads a key file that varlatchd never loads, such as a
// root-kek.new or a staged copy left by an interrupted finish, without ever
// blocking or following a link: it opens path with O_NOFOLLOW and
// O_NONBLOCK, checks on the open descriptor that it is a regular file of at
// most MaxKeyFileSize bytes, and only then reads it. A symlink, a FIFO, a
// directory or a device is reported in ReadErr (Present: true) and never
// read, so a FIFO planted under a leftover's name cannot hang `rotate
// status` or a start.
func ReadKeyFileNoFollow(path string) KeyFile {
	if path == "" {
		return KeyFile{}
	}
	f, err := openNoFollowNonblock(path)
	if errors.Is(err, fs.ErrNotExist) {
		return KeyFile{Path: path}
	}
	if err != nil {
		if info, lerr := os.Lstat(path); lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
			err = errors.New("is a symlink, not a key file (not followed)")
		}
		return KeyFile{Path: path, Present: true, ReadErr: err}
	}
	defer f.Close()
	raw, err := ReadRegularCapped(f)
	if err != nil {
		return KeyFile{Path: path, Present: true, ReadErr: err}
	}
	k, parseErr := envelope.ParseRootKEK(string(raw))
	clear(raw)
	if parseErr != nil {
		return KeyFile{Path: path, Present: true, ParseErr: parseErr}
	}
	return KeyFile{Path: path, Present: true, Key: k}
}

// ReadRegularCapped reads f only if, checked on the open descriptor, it is
// a regular file of at most MaxKeyFileSize bytes.
func ReadRegularCapped(f *os.File) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("is %s, not a regular key file", DescribeMode(info.Mode()))
	}
	if info.Size() > MaxKeyFileSize {
		return nil, fmt.Errorf("is %d bytes, larger than any key file (%d)", info.Size(), MaxKeyFileSize)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxKeyFileSize+1))
	if err != nil {
		clear(raw)
		return nil, err
	}
	if len(raw) > MaxKeyFileSize {
		clear(raw)
		return nil, fmt.Errorf("grew past %d bytes while it was read", MaxKeyFileSize)
	}
	return raw, nil
}

// DescribeMode names a file type for a refusal: "a symlink", "a directory",
// "a named pipe (FIFO)", "a socket", "a device", or "a special file".
func DescribeMode(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return "a symlink"
	case m.IsDir():
		return "a directory"
	case m&fs.ModeNamedPipe != 0:
		return "a named pipe (FIFO)"
	case m&fs.ModeSocket != 0:
		return "a socket"
	case m&fs.ModeDevice != 0 || m&fs.ModeCharDevice != 0:
		return "a device"
	case m.IsRegular():
		return "a regular file"
	default:
		return "a special file"
	}
}
