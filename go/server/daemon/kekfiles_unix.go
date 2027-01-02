// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package daemon

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/server/kek"
)

// keyDir is root-kek's directory, opened once: every key file operation of
// a promotion (keyPromotion) is relative to this descriptor (openat,
// renameat, unlinkat), never follows a symlink at a file's name, and never
// blocks on a FIFO.
type keyDir struct {
	path string
	fd   int
	// trace, when set, is told each step that changes the directory or a
	// file's durability, in order: "write <name>", "sync <name>", "rename
	// <from> <to>", "unlink <name>", "sync-dir".
	trace func(step string)
}

func openKeyDir(path string, trace func(string)) (*keyDir, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open key directory %s: %w", path, err)
	}
	return &keyDir{path: path, fd: fd, trace: trace}, nil
}

func (d *keyDir) close() { _ = unix.Close(d.fd) }

// errKeyDirBusy: another `admin kek promote`, `rotate finish` or `rotate
// abort` holds the key directory's lock.
var errKeyDirBusy = errors.New("another `varlatchd admin kek` command (protect, promote, or rotate begin, finish or abort) is changing the key files (it holds the lock on the key directory); nothing was changed: wait for it to end, then run this command again")

// lock takes an exclusive lock (flock) on the key directory itself without
// waiting, held until close: every promotion (`admin kek promote`, and the
// key file steps of `rotate finish` and `rotate abort` on a host) takes it
// before it reads anything, so two never interleave their checks and their
// changes. flock needs no write access, so it works on a read-only mount
// too, and the kernel drops it when the process ends, however it ends.
func (d *keyDir) lock() error {
	for {
		err := unix.Flock(d.fd, unix.LOCK_EX|unix.LOCK_NB)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EWOULDBLOCK):
			return errKeyDirBusy
		}
		return fmt.Errorf("lock key directory %s: %w", d.path, err)
	}
}

// fileID is a file's device and inode: two names with the same fileID are
// one file.
type fileID struct{ dev, ino uint64 }

// id is what is at name, not following a symlink (present false: absent).
func (d *keyDir) id(name string) (fileID, bool, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return fileID{}, false, nil
		}
		return fileID{}, false, fmt.Errorf("stat %s: %w", d.full(name), err)
	}
	return fileID{dev: uint64(st.Dev), ino: st.Ino}, true, nil
}

func (d *keyDir) step(s string) {
	if d.trace != nil {
		d.trace(s)
	}
}

func (d *keyDir) full(name string) string { return d.path + "/" + name }

// kind is what is at name, not following a symlink: absent (present
// false), or its mode.
func (d *keyDir) kind(name string) (mode fs.FileMode, present bool, err error) {
	var st unix.Stat_t
	if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("stat %s: %w", d.full(name), err)
	}
	return statMode(uint32(st.Mode)), true, nil
}

func statMode(m uint32) fs.FileMode {
	switch m & unix.S_IFMT {
	case unix.S_IFREG:
		return 0
	case unix.S_IFDIR:
		return fs.ModeDir
	case unix.S_IFLNK:
		return fs.ModeSymlink
	case unix.S_IFIFO:
		return fs.ModeNamedPipe
	case unix.S_IFSOCK:
		return fs.ModeSocket
	case unix.S_IFCHR:
		return fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFBLK:
		return fs.ModeDevice
	}
	return fs.ModeIrregular
}

// keyFileRead is what read found at a name.
type keyFileRead struct {
	present  bool
	raw      []byte
	mode     uint32
	uid, gid int
	id       fileID
}

func (r *keyFileRead) clear() { clear(r.raw) }

// read opens name with O_NOFOLLOW and O_NONBLOCK and reads it only if the
// open descriptor is a regular file of at most kek.MaxKeyFileSize bytes: a
// symlink, a FIFO, a directory or a device is refused (notRegularError),
// never followed, read or waited on.
func (d *keyDir) read(name string) (keyFileRead, error) {
	fd, err := openatRetry(d.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return keyFileRead{}, nil
	}
	if err != nil {
		if mode, present, kerr := d.kind(name); kerr == nil && present && !mode.IsRegular() {
			return keyFileRead{}, &notRegularError{path: d.full(name), mode: mode}
		}
		return keyFileRead{}, fmt.Errorf("open %s: %w", d.full(name), err)
	}
	f := os.NewFile(uintptr(fd), d.full(name))
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return keyFileRead{}, fmt.Errorf("stat %s: %w", d.full(name), err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return keyFileRead{}, &notRegularError{path: d.full(name), mode: statMode(uint32(st.Mode))}
	}
	raw, err := kek.ReadRegularCapped(f)
	if err != nil {
		return keyFileRead{}, fmt.Errorf("%s %v", d.full(name), err)
	}
	return keyFileRead{present: true, raw: raw, mode: uint32(st.Mode) & 0o7777, uid: int(st.Uid), gid: int(st.Gid),
		id: fileID{dev: uint64(st.Dev), ino: st.Ino}}, nil
}

func openatRetry(dirfd int, name string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Openat(dirfd, name, flags, mode)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

// names lists the directory's entries whose names start with prefix.
func (d *keyDir) names(prefix string) ([]string, error) {
	fd, err := unix.Dup(d.fd)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), d.path)
	defer f.Close()
	// The duplicate shares its offset with every earlier one.
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("list %s: %w", d.path, err)
	}
	all, err := f.Readdirnames(-1)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", d.path, err)
	}
	var out []string
	for _, n := range all {
		if strings.HasPrefix(n, prefix) {
			out = append(out, n)
		}
	}
	return out, nil
}

// stage writes data to a new file named prefix plus a random suffix,
// created with O_EXCL and O_NOFOLLOW, with mode perm and (when chown) owner
// uid:gid, and fsyncs it. On an error it removes the file it created.
func (d *keyDir) stage(prefix string, data []byte, perm uint32, chown bool, uid, gid int) (string, error) {
	var name string
	var fd int
	for attempt := 0; ; attempt++ {
		name = prefix + strings.ToLower(rand.Text()[:12])
		var err error
		fd, err = openatRetry(d.fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if errors.Is(err, unix.EEXIST) && attempt < 8 {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("create %s: %w", d.full(name), err)
		}
		break
	}
	f := os.NewFile(uintptr(fd), d.full(name))
	fail := func(err error) (string, error) {
		_ = f.Close()
		_ = unix.Unlinkat(d.fd, name, 0)
		return "", fmt.Errorf("write %s: %w", d.full(name), err)
	}
	if chown {
		if err := unix.Fchown(fd, uid, gid); err != nil {
			return fail(err)
		}
	}
	if err := unix.Fchmod(fd, perm); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	d.step("write " + name)
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	d.step("sync " + name)
	if err := f.Close(); err != nil {
		_ = unix.Unlinkat(d.fd, name, 0)
		return "", fmt.Errorf("write %s: %w", d.full(name), err)
	}
	return name, nil
}

// rename renames from over to within the directory (renameat: one atomic
// step that replaces to itself, never what a symlink at to points to).
func (d *keyDir) rename(from, to string) error {
	if err := unix.Renameat(d.fd, from, d.fd, to); err != nil {
		return fmt.Errorf("rename %s over %s: %w", d.full(from), d.full(to), err)
	}
	d.step("rename " + from + " " + to)
	return nil
}

// unlink removes the name itself (never a symlink's target).
func (d *keyDir) unlink(name string) error {
	if err := unix.Unlinkat(d.fd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove %s: %w", d.full(name), err)
	}
	d.step("unlink " + name)
	return nil
}

// sync fsyncs the directory, so a rename or an unlink before it is on disk.
func (d *keyDir) sync() error {
	if err := unix.Fsync(d.fd); err != nil {
		return fmt.Errorf("fsync %s: %w", d.path, err)
	}
	d.step("sync-dir")
	return nil
}

func currentOwner() (uid, gid int) { return unix.Geteuid(), unix.Getegid() }

// lockDaemonStopped proves varlatchd is not running on the data directory
// dir and keeps it from starting until release is called: varlatchd holds
// an exclusive lock (flock) on dir's varlatchd.lock for its whole life
// (lockDataDir), so a shared lock taken without waiting is refused while it
// runs. flock needs no write access: it works on the read-only mount of
// promote's one-off container. A missing lock file is refused too: every
// varlatchd that served this data directory made it, so its absence means
// this is not the data directory varlatchd uses.
func lockDaemonStopped(dir string) (release func(), err error) {
	path := dir + "/" + LockFile
	fd, err := openatRetry(unix.AT_FDCWD, path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, fmt.Errorf("%s is missing, so this command cannot prove varlatchd is stopped: check that the data directory mounted here is the one varlatchd uses (start the container once and stop it, so it makes the file), then run this command again; nothing was changed", path)
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w; nothing was changed", path, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%s is not a regular file; nothing was changed", path)
	}
	for {
		err = unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("varlatchd is running on %s (it holds %s), or another admin command is: stop the container (in Coolify: Stop; with Docker: docker stop <container>) and wait for it to exit, then run this command again; nothing was changed", dir, path)
		}
		return nil, fmt.Errorf("lock %s: %w; nothing was changed", path, err)
	}
	return func() { _ = unix.Close(fd) }, nil
}

// dirWritable reports whether this process may create files in dir (false
// on a read-only mount).
func dirWritable(dir string) bool { return unix.Access(dir, unix.W_OK) == nil }
