// SPDX-License-Identifier: Apache-2.0

//go:build linux

package upgrade

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// readRecord reads the record name in dataDir's backup directory as untrusted
// input ("The gate, re-checked by root"): the directories opened with no
// symbolic link followed in any component (openat2 with RESOLVE_NO_SYMLINKS,
// or component by component with O_NOFOLLOW where the kernel lacks it), the
// record opened relative to the backup directory with
// O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC (a FIFO cannot block the open),
// its type, owner (the data directory's), link count and size checked on the
// descriptor, and read on it into a buffer one byte past the cap, which
// refuses when filled (a file that grows after fstat is still bounded).
func readRecord(dataDir, name string) ([]byte, error) {
	if strings.ContainsRune(name, '/') || name == "." || name == ".." {
		return nil, errors.New("not a record's name")
	}
	data, err := openNoLinks(dataDir)
	if err != nil {
		return nil, fmt.Errorf("the data directory: %w", err)
	}
	defer unix.Close(data)
	var st unix.Stat_t
	if err := unix.Fstat(data, &st); err != nil {
		return nil, err
	}
	owner := st.Uid
	dir, err := unix.Openat(data, "backups", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("the backup directory: %w", err)
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != owner || st.Nlink != 1 || st.Size > hosted.MaxProgressBytes {
		return nil, errRecord
	}
	buf := make([]byte, hosted.MaxProgressBytes+1)
	n := 0
	for n < len(buf) {
		m, err := unix.Read(fd, buf[n:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if m == 0 {
			break
		}
		n += m
	}
	if n > hosted.MaxProgressBytes {
		return nil, errRecord
	}
	return buf[:n], nil
}

// openNoLinks opens the absolute directory path following no symbolic
// link in any of its components.
func openNoLinks(path string) (int, error) {
	if !filepath.IsAbs(path) {
		return -1, errors.New("not an absolute path")
	}
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: uint64(flags), Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err == nil {
		return fd, nil
	}
	if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EINVAL) {
		return -1, err
	}
	// Component by component.
	at, err := unix.Open("/", flags|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	for _, c := range strings.Split(filepath.Clean(path), "/") {
		if c == "" {
			continue
		}
		next, err := unix.Openat(at, c, flags|unix.O_NOFOLLOW, 0)
		unix.Close(at)
		if err != nil {
			return -1, err
		}
		at = next
	}
	return at, nil
}
