// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package watcher

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// readRootFile reads the Watcher Credential's file at path as varlatchd reads
// it: from "/" down, each directory opened by its descriptor without
// following a link, owned by root (rootOwned) and writable by no group or
// others (a root-owned sticky directory, such as /tmp, may be on the way,
// never the file's own directory); then the file itself, without following a
// link, a regular file owned by root and writable by no one else, at most max
// bytes. The service account therefore cannot replace it or anything on its
// way. nil, nil, nil when there is no file.
func readRootFile(path string, max int64) ([]byte, fs.FileInfo, error) {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) || clean == "/" {
		return nil, nil, fmt.Errorf("%s is not an absolute file path", path)
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	fd, err := unix.Open("/", backup.WalkDirFlags, 0)
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	cur := "/"
	for i, name := range parts {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			unix.Close(fd)
			return nil, nil, &os.PathError{Op: "stat", Path: cur, Err: err}
		}
		own := i == len(parts)-1 // the file's own directory
		if why := dirProblem(st, own); why != "" {
			unix.Close(fd)
			return nil, nil, fmt.Errorf("%s %s", cur, why)
		}
		next := filepath.Join(cur, name)
		if own {
			f, info, err := openLeaf(fd, name, next, max)
			unix.Close(fd)
			if err != nil || f == nil {
				return nil, nil, err
			}
			defer f.Close()
			raw, err := io.ReadAll(io.LimitReader(f, max+1))
			if err != nil {
				clear(raw)
				return nil, nil, err
			}
			if int64(len(raw)) > max {
				clear(raw)
				return nil, nil, fmt.Errorf("%s is larger than %d bytes", next, max)
			}
			return raw, info, nil
		}
		nfd, err := unix.Openat(fd, name, backup.WalkDirFlags, 0)
		unix.Close(fd)
		switch {
		case errors.Is(err, unix.ENOENT):
			return nil, nil, nil
		case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
			return nil, nil, fmt.Errorf("%s is a symbolic link or not a directory: the Watcher Credential's path follows no link", next)
		case err != nil:
			return nil, nil, &os.PathError{Op: "open", Path: next, Err: err}
		}
		fd, cur = nfd, next
	}
	unix.Close(fd)
	return nil, nil, fmt.Errorf("%s is not a file path", path)
}

// dirProblem is what keeps a directory on the credential's way from being
// trusted, "" when nothing does.
func dirProblem(st unix.Stat_t, own bool) string {
	perm := st.Mode & 0o777
	switch {
	case !rootOwned(int(st.Uid)):
		return fmt.Sprintf("is owned by uid %d, not root: the Watcher Credential's file and every directory on its way must be root's", st.Uid)
	case perm&0o022 == 0:
		return ""
	case !own && st.Mode&unix.S_ISVTX != 0 && st.Uid == 0:
		return ""
	}
	return fmt.Sprintf("may be written by its group or others (mode %04o): the Watcher Credential's file and every directory on its way must be root's alone", perm)
}

// openLeaf opens the file name in the directory dirfd: no link followed,
// never waiting on a pipe, a regular file owned by root and writable by
// no one else.
func openLeaf(dirfd int, name, path string, max int64) (*os.File, fs.FileInfo, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, unix.ENOENT):
		return nil, nil, nil
	case errors.Is(err, unix.ELOOP):
		return nil, nil, fmt.Errorf("%s is a symbolic link: the Watcher Credential's file is read without following one", path)
	case err != nil:
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, nil, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	switch {
	case !info.Mode().IsRegular():
		f.Close()
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	case !rootOwned(int(st.Uid)):
		f.Close()
		return nil, nil, fmt.Errorf("%s is not owned by root: the Watcher Credential's file is root's (varlatch admin watcher pair writes it so)", path)
	case info.Mode().Perm()&0o022 != 0:
		f.Close()
		return nil, nil, fmt.Errorf("%s may be written by its group or others (mode %04o)", path, info.Mode().Perm())
	case info.Size() > max:
		f.Close()
		return nil, nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return f, info, nil
}
