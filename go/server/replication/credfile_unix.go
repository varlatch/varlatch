// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package replication

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// LockConfigDir takes an exclusive lock on backup.PairingLockFile inside
// configDir (the same lock backup pair uses), serializing enrol, credential
// installation, and replication.json writes across concurrent admin commands.
func LockConfigDir(configDir string) (func(), error) {
	d, err := backup.OpenTrusted(configDir)
	if err != nil {
		return nil, fmt.Errorf("replication: config directory is not trusted: %w", err)
	}
	path := filepath.Join(d.Path(), backup.PairingLockFile)
	fd, err := unix.Openat(d.Fd(), backup.PairingLockFile, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		_ = d.Close()
		return nil, fmt.Errorf("replication: cannot open lock %s: %w", path, err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		_ = unix.Close(fd)
		_ = d.Close()
		return nil, fmt.Errorf("replication: cannot lock %s: %w", path, err)
	}
	return func() {
		_ = unix.Flock(fd, unix.LOCK_UN)
		_ = unix.Close(fd)
		_ = d.Close()
	}, nil
}

func readRootFile(path string, maxBytes int64) ([]byte, fs.FileInfo, error) {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) || clean == "/" {
		return nil, nil, fmt.Errorf("%s is not an absolute file path", path)
	}
	fd, err := unix.Open("/", backup.WalkDirFlags, 0)
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	parts, cur := strings.Split(strings.TrimPrefix(clean, "/"), "/"), "/"
	for i, name := range parts {
		var st unix.Stat_t
		own := i == len(parts)-1
		if unix.Fstat(fd, &st) != nil || !rootOwned(int(st.Uid)) || (st.Mode&0o022 != 0 && (own || st.Mode&unix.S_ISVTX == 0 || st.Uid != 0)) {
			unix.Close(fd)
			return nil, nil, fmt.Errorf("%s has untrusted owner (%d) or mode (%04o)", cur, st.Uid, st.Mode&0o777)
		}
		flags := backup.WalkDirFlags
		if own {
			flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
		}
		next := filepath.Join(cur, name)
		nfd, oerr := unix.Openat(fd, name, flags, 0)
		unix.Close(fd)
		if errors.Is(oerr, unix.ENOENT) {
			return nil, nil, nil
		} else if oerr != nil {
			return nil, nil, fmt.Errorf("%s cannot be opened safely (symlink or untrusted path): %w", next, oerr)
		} else if !own {
			fd, cur = nfd, next
			continue
		}
		f := os.NewFile(uintptr(nfd), next)
		defer f.Close()
		if info, serr := f.Stat(); serr != nil {
			return nil, nil, serr
		} else if sys, ok := info.Sys().(*syscall.Stat_t); !ok || !info.Mode().IsRegular() || !rootOwned(int(sys.Uid)) || info.Size() > maxBytes {
			return nil, nil, fmt.Errorf("%s is not a root-owned regular file within %d bytes", next, maxBytes)
		} else if info.Mode().Perm()&0o022 != 0 {
			return nil, nil, fmt.Errorf("%w: %s has mode %04o", ErrCredentialMode, next, info.Mode().Perm())
		} else if raw, rerr := io.ReadAll(io.LimitReader(f, maxBytes+1)); rerr != nil || int64(len(raw)) > maxBytes {
			clear(raw)
			return nil, nil, fmt.Errorf("%s could not be read within %d bytes", next, maxBytes)
		} else {
			return raw, info, nil
		}
	}
	unix.Close(fd)
	return nil, nil, fmt.Errorf("%s is not a file path", path)
}
