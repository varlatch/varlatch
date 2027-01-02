// SPDX-License-Identifier: Apache-2.0

//go:build unix

package backup

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/backup/internal/owner"
	"github.com/varlatch/varlatch/go/lib/clouddir"
)

// Root's files beside varlatchd.conf (the hosted destination's pairing
// state, the destinations file, credential files): a directory is checked
// (TrustedDir), opened, and the opened descriptor checked to be the
// directory that was checked; every read, write, link and removal is then
// relative to that descriptor, never to a path that could change between
// the check and the act.

// TrustedDir checks a directory root keeps state in, writes in or removes
// from: no component of its path is a symbolic link; every component is
// owned by root or this user; the directory itself is writable by no one
// else, and no directory above it is writable by others unless it is
// sticky (as /tmp).
func TrustedDir(dir string) error {
	_, err := trustedDir(dir)
	return err
}

func trustedDir(dir string) (unix.Stat_t, error) {
	var last unix.Stat_t
	abs, err := filepath.Abs(dir)
	if err != nil {
		return last, err
	}
	abs = filepath.Clean(abs)
	parts := strings.Split(strings.TrimPrefix(abs, "/"), "/")
	cur := "/"
	for i := -1; i < len(parts); i++ {
		if i >= 0 {
			if parts[i] == "" {
				continue
			}
			cur = filepath.Join(cur, parts[i])
		}
		var st unix.Stat_t
		if err := unix.Lstat(cur, &st); err != nil {
			return last, &os.PathError{Op: "lstat", Path: cur, Err: err}
		}
		switch {
		case st.Mode&unix.S_IFMT == unix.S_IFLNK:
			return last, fmt.Errorf("%s is not a trusted directory: %s is a symbolic link", abs, cur)
		case st.Mode&unix.S_IFMT != unix.S_IFDIR:
			return last, fmt.Errorf("%s is not a trusted directory: %s is not a directory", abs, cur)
		case !trustedOwner(int(st.Uid)):
			return last, fmt.Errorf("%s is not a trusted directory: %s is owned by another user", abs, cur)
		}
		perm := st.Mode & 0o777
		final := i == len(parts)-1 || abs == "/"
		if final && perm&0o022 != 0 {
			return last, fmt.Errorf("%s is not a trusted directory: it may be written by its group or others (mode %04o)", abs, perm)
		}
		if !final && perm&0o022 != 0 && st.Mode&unix.S_ISVTX == 0 {
			return last, fmt.Errorf("%s is not a trusted directory: %s may be written by its group or others (mode %04o)", abs, cur, perm)
		}
		last = st
	}
	return last, nil
}

// trustedOwner is root or this process's effective user (owner.EffectiveUID,
// which a test replaces to read as root would).
func trustedOwner(uid int) bool { return uid == 0 || uid == owner.EffectiveUID() }

// Dir is a trusted directory, open.
type Dir struct {
	path string
	fd   int
}

// OpenTrusted checks dir (TrustedDir) and opens it, without following a
// link; the opened directory must be the one checked (device and inode),
// with the same owner and mode rules.
func OpenTrusted(dir string) (*Dir, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	checked, err := trustedDir(abs)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open(abs, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: abs, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Dev != checked.Dev || st.Ino != checked.Ino || !trustedOwner(int(st.Uid)) || st.Mode&0o022 != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("%s changed while it was checked", abs)
	}
	return &Dir{path: filepath.Clean(abs), fd: fd}, nil
}

// Lock takes the directory's exclusive lock, waiting for its holder; Close
// releases it.
func (d *Dir) Lock() error {
	for {
		if err := unix.Flock(d.fd, unix.LOCK_EX); !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// OpenCloud opens the managed container's cloud directory (lib/clouddir),
// nil when there is none. It must be a real directory, this user's own and
// 0700: the server's sandbox cannot replace it, but can change its mode.
func OpenCloud() (*Dir, error) {
	path := filepath.Join(clouddir.RuntimeDir, clouddir.Name)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	d, err := OpenTrusted(path)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(d.fd, &st); err != nil || int(st.Uid) != owner.EffectiveUID() || st.Mode&0o7777 != 0o700 {
		d.Close()
		return nil, fmt.Errorf("%s is not the container user's own directory with mode 0700 (it is mode %04o, uid %d)", path, st.Mode&0o7777, st.Uid)
	}
	return d, nil
}

// Resolves checks that the directory's path, checked again as trusted
// (TrustedDir), still leads to this open directory (device and inode): a
// step that writes through d what others will read at the path calls it
// first.
func (d *Dir) Resolves() error {
	checked, err := trustedDir(d.path)
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstat(d.fd, &st); err != nil {
		return err
	}
	if st.Dev != checked.Dev || st.Ino != checked.Ino {
		return fmt.Errorf("%s is no longer the directory that was checked", d.path)
	}
	return nil
}

// Path is the directory's path, as it was checked.
func (d *Dir) Path() string { return d.path }

// Close closes it.
func (d *Dir) Close() error { return unix.Close(d.fd) }

// Sync syncs the directory.
func (d *Dir) Sync() error { return unix.Fsync(d.fd) }

func plainName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return fmt.Errorf("%q is not a file name in the directory", name)
	}
	return nil
}

// openRegular opens name for reading without following a link and
// without blocking, and checks the opened file: regular, owned by root or
// this user, writable by no one else, at most max bytes.
func openRegular(open func() (int, error), name string, max int64) (*os.File, fs.FileInfo, error) {
	return openRegularFor(open, name, max, trustedOwner)
}

func openRegularFor(open func() (int, error), name string, max int64, trusted func(int) bool) (*os.File, fs.FileInfo, error) {
	fd, err := open()
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if why := untrustedFile(info, max, trusted); why != "" {
		f.Close()
		return nil, nil, fmt.Errorf("%s is not trusted: %s", name, why)
	}
	return f, info, nil
}

func untrustedFile(info fs.FileInfo, max int64, trusted func(int) bool) string {
	if !info.Mode().IsRegular() {
		return "not a regular file"
	}
	st, ok := info.Sys().(*unixStat)
	if !ok || !trusted(int(st.Uid)) {
		return "owned by another user"
	}
	if info.Mode().Perm()&0o022 != 0 {
		return "writable by its group or others"
	}
	if info.Size() > max {
		return "too large"
	}
	return ""
}

func readBounded(f *os.File, max int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, errors.New("larger than its limit")
	}
	return raw, nil
}

// Read reads the file name in the directory as a trusted record: nil when
// there is none.
func (d *Dir) Read(name string, max int64) ([]byte, fs.FileInfo, error) {
	if err := plainName(name); err != nil {
		return nil, nil, err
	}
	f, info, err := openRegular(func() (int, error) {
		return unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	}, filepath.Join(d.path, name), max)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	raw, err := readBounded(f, max)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", filepath.Join(d.path, name), err)
	}
	return raw, info, nil
}

// ReadTrustedFile reads the file at path as a trusted record (opened
// without following a link or blocking; regular, owned by root or this
// user, writable by no one else, at most max bytes): nil when there is
// none.
func ReadTrustedFile(path string, max int64) ([]byte, error) {
	f, _, err := openRegular(func() (int, error) {
		return unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	}, path, max)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBounded(f, max)
}

// ReadServiceFile is ReadTrustedFile that also takes a file owned by service,
// the varlatchd service account's user ID (-1: none; DirOwner finds it):
// root's doctor reads the service account's records so (ADR-0040), still
// never through a link, never waiting on a pipe, bounded, and writable by no
// one else.
func ReadServiceFile(path string, max int64, service int) ([]byte, error) {
	trusted := func(uid int) bool { return trustedOwner(uid) || service >= 0 && uid == service }
	f, _, err := openRegularFor(func() (int, error) {
		return unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	}, path, max, trusted)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBounded(f, max)
}

// DirOwner is the user ID that owns dir (varlatchd's data directory's
// backups: the service account's), when dir is a directory, not a link,
// writable by no group or others; -1 otherwise.
func DirOwner(dir string) int {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o022 != 0 {
		return -1
	}
	return int(st.Uid)
}

// ReadBoundedFile reads the file at path without following a link or
// waiting on a pipe: a regular file of at most max bytes, whoever owns it
// (root reads the service user's records): nil when there is none.
func ReadBoundedFile(path string, max int64) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() > max {
		return nil, fmt.Errorf("%s is larger than its limit", path)
	}
	return readBounded(f, max)
}

// Exists is whether anything (a link included) is at name.
func (d *Dir) Exists(name string) bool {
	var st unix.Stat_t
	return plainName(name) == nil && unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil
}

// Write writes b at name through a temporary file in the directory:
// created exclusively, written, given its owner (uid, gid; -1 keeps one)
// and mode, synced, renamed into place, and the directory synced.
func (d *Dir) Write(name string, b []byte, mode fs.FileMode, uid, gid int) error {
	return d.write(name, b, mode, uid, gid, nil)
}

// ErrChanged is a file replaced or changed since it was read.
var ErrChanged = errors.New("changed since it was read")

// Replace is Write over the file a Read of name returned (read; nil when
// there was none): immediately before the rename, name, no link followed,
// must still be that file (the same device, inode, owner, size and
// modification time), or still be nothing; otherwise nothing is written (ErrChanged).
// It narrows, and does not close, a replacement's window: one made
// between that check and the rename is lost. Pairing assumes no one
// replaces the destinations file while it runs.
func (d *Dir) Replace(name string, b []byte, mode fs.FileMode, uid, gid int, read fs.FileInfo) error {
	return d.write(name, b, mode, uid, gid, func() error {
		var st unix.Stat_t
		err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		switch {
		case read == nil && errors.Is(err, unix.ENOENT):
			return nil
		case read == nil || err != nil:
			return fmt.Errorf("%s %w; nothing was written", filepath.Join(d.path, name), ErrChanged)
		}
		was, ok := idOfInfo(read)
		mtime := time.Unix(int64(st.Mtim.Sec), int64(st.Mtim.Nsec))
		if !ok || uint64(st.Dev) != was.Dev || uint64(st.Ino) != was.Ino || int(st.Uid) != was.UID || st.Size != read.Size() || !mtime.Equal(read.ModTime()) {
			return fmt.Errorf("%s %w; nothing was written", filepath.Join(d.path, name), ErrChanged)
		}
		return nil
	})
}

// write is Write, with check (when not nil) run just before the rename:
// an error leaves name alone.
func (d *Dir) write(name string, b []byte, mode fs.FileMode, uid, gid int, check func() error) error {
	if err := plainName(name); err != nil {
		return err
	}
	temp, f, err := d.CreateExclusive("." + name + ".")
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			unix.Unlinkat(d.fd, temp, 0)
		}
	}()
	if err := fill(f, b, mode, uid, gid); err != nil {
		return err
	}
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}
	if err := unix.Renameat(d.fd, temp, d.fd, name); err != nil {
		return &os.PathError{Op: "rename", Path: filepath.Join(d.path, name), Err: err}
	}
	ok = true
	return d.Sync()
}

// fill writes b to the new file f, gives it its owner and mode, syncs and
// closes it; every error is returned.
func fill(f *os.File, b []byte, mode fs.FileMode, uid, gid int) error {
	err := func() error {
		if _, err := f.Write(b); err != nil {
			return err
		}
		if uid >= 0 || gid >= 0 {
			if err := f.Chown(uid, gid); err != nil {
				return err
			}
		}
		if err := f.Chmod(mode); err != nil {
			return err
		}
		return f.Sync()
	}()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// CreateExclusive creates a new empty file (0600) under prefix and an
// unpredictable suffix, never over anything.
func (d *Dir) CreateExclusive(prefix string) (string, *os.File, error) {
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return "", nil, err
	}
	name := fmt.Sprintf("%s%x.tmp", prefix, suffix)
	if err := plainName(name); err != nil {
		return "", nil, err
	}
	fd, err := unix.Openat(d.fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", nil, &os.PathError{Op: "create", Path: filepath.Join(d.path, name), Err: err}
	}
	return name, os.NewFile(uintptr(fd), filepath.Join(d.path, name)), nil
}

// ErrExist is a link to a name that exists.
var ErrExist = fs.ErrExist

// Link links oldname to newname in the directory; ErrExist when newname
// exists (it is never replaced).
func (d *Dir) Link(oldname, newname string) error {
	if err := plainName(oldname); err != nil {
		return err
	}
	if err := plainName(newname); err != nil {
		return err
	}
	err := unix.Linkat(d.fd, oldname, d.fd, newname, 0)
	if errors.Is(err, unix.EEXIST) {
		return ErrExist
	}
	return err
}

// Unlink removes name (whatever it is); a missing one is not an error.
func (d *Dir) Unlink(name string) error {
	if err := plainName(name); err != nil {
		return err
	}
	if err := unix.Unlinkat(d.fd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// RemoveIf removes name only when it is a trusted regular file (as Read)
// and check accepts what it holds; anything else is left. It reports
// whether it removed it.
func (d *Dir) RemoveIf(name string, max int64, check func(fs.FileInfo, []byte) bool) (bool, error) {
	if err := plainName(name); err != nil {
		return false, err
	}
	raw, info, err := d.Read(name, max)
	if err != nil || raw == nil && info == nil {
		return false, nil
	}
	defer clear(raw)
	if !check(info, raw) {
		return false, nil
	}
	// The name still leads to the file that was read.
	var st unix.Stat_t
	read, ok := info.Sys().(*unixStat)
	if unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !ok || uint64(st.Ino) != uint64(read.Ino) || uint64(st.Dev) != uint64(read.Dev) {
		return false, nil
	}
	if err := unix.Unlinkat(d.fd, name, 0); err != nil {
		return false, err
	}
	return true, d.Sync()
}

// unixStat is what FileInfo.Sys holds on Unix.
type unixStat = syscall.Stat_t

func idOfInfo(info fs.FileInfo) (FileID, bool) {
	st, ok := info.Sys().(*unixStat)
	if !ok {
		return FileID{}, false
	}
	return FileID{Dev: uint64(st.Dev), Ino: uint64(st.Ino), UID: int(st.Uid)}, true
}

// IDOf is the identity of the open file f, its birth time included where
// the system has one.
func IDOf(f *os.File) (FileID, error) {
	info, err := f.Stat()
	if err != nil {
		return FileID{}, err
	}
	id, ok := idOfInfo(info)
	if !ok || !id.Valid() {
		return FileID{}, fmt.Errorf("%s has no file identity", f.Name())
	}
	if c, err := f.SyscallConn(); err == nil {
		c.Control(func(fd uintptr) { id.Birth = birthOfFd(int(fd)) })
	}
	return id, nil
}

// ID is the identity of what is at name in the directory, no link
// followed; ok is false when nothing is there.
func (d *Dir) ID(name string) (FileID, bool) {
	var st unix.Stat_t
	if plainName(name) != nil || unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return FileID{}, false
	}
	return FileID{Dev: uint64(st.Dev), Ino: uint64(st.Ino), UID: int(st.Uid), Birth: birthAt(d.fd, name, unix.AT_SYMLINK_NOFOLLOW)}, true
}

// RemoveSame removes name only when it is still the file id names (the
// same device, inode and owner, and birth time where both know one:
// FileID.Same) and a trusted regular file (as Read); a name that leads
// anywhere else is left. It reports whether it removed it. The name is
// checked, then opened and checked again, then removed: a replacement
// between the last check and the removal is the residual window, as is an
// inode reused, after a crash, by a file with the same owner where no
// birth time is kept.
func (d *Dir) RemoveSame(name string, id FileID, max int64) (bool, error) {
	if !id.Valid() {
		return false, nil
	}
	if got, ok := d.ID(name); !ok || !got.Same(id) {
		return false, nil
	}
	return d.RemoveIf(name, max, func(info fs.FileInfo, _ []byte) bool {
		got, ok := idOfInfo(info)
		return ok && got.Same(id)
	})
}

// Fd is the directory's descriptor (for linkat from an unnamed file).
func (d *Dir) Fd() int { return d.fd }

// WriteFileIn writes b at path through its directory, checked and opened
// as trusted (OpenTrusted, Dir.Write).
func WriteFileIn(path string, b []byte, mode fs.FileMode, uid, gid int) error {
	d, err := OpenTrusted(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Write(filepath.Base(path), b, mode, uid, gid)
}
