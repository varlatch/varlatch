// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

// dataDirHandle performs hostile-path I/O inside the data volume relative to
// a single open directory descriptor (ADR-0076 Decision 3). Every read uses
// openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS), accepts
// regular files only, and enforces a size bound. Writes are limited to
// launcher-status.json and breaking shared hard links on live database files
// after undo put-back, each created O_CREAT|O_EXCL under a random name and
// renamed into place with renameat.
type dataDirHandle struct {
	fd   int
	path string
}

func openDataDir(path string) (*dataDirHandle, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("opening data directory %s: %w", path, err)
	}
	return &dataDirHandle{fd: fd, path: path}, nil
}

// openSubDirBeneath opens relPath strictly beneath rootPath using openat2 with
// RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS, returning a
// pinned directory handle that never re-resolves pathnames.
func openSubDirBeneath(rootPath, relPath string) (*dataDirHandle, error) {
	if relPath == "" || strings.HasPrefix(relPath, "/") || strings.ContainsRune(relPath, 0) {
		return nil, fmt.Errorf("invalid relative path %q", relPath)
	}
	rootFD, err := unix.Open(rootPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("opening root directory %s: %w", rootPath, err)
	}
	defer unix.Close(rootFD)
	if relPath == "." {
		dupFD, err := unix.FcntlInt(uintptr(rootFD), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("duplicating directory fd for %s: %w", rootPath, err)
		}
		return &dataDirHandle{fd: dupFD, path: rootPath}, nil
	}
	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	subFD, err := unix.Openat2(rootFD, relPath, how)
	if err != nil {
		return nil, fmt.Errorf("openat2 directory %s beneath %s: %w", relPath, rootPath, err)
	}
	return &dataDirHandle{fd: subFD, path: rootPath + "/" + relPath}, nil
}

func (d *dataDirHandle) Close() error {
	if d == nil || d.fd < 0 {
		return nil
	}
	fd := d.fd
	d.fd = -1
	return unix.Close(fd)
}

func (d *dataDirHandle) openRegular(relPath string) (*os.File, error) {
	if relPath == "" || strings.HasPrefix(relPath, "/") || strings.ContainsRune(relPath, 0) {
		return nil, fmt.Errorf("invalid relative data path %q", relPath)
	}
	// O_NONBLOCK ensures a hostile FIFO cannot block openat2 waiting for a writer.
	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(d.fd, relPath, how)
	if err != nil {
		return nil, fmt.Errorf("openat2 %s in %s: %w", relPath, d.path, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("fstat %s in %s: %w", relPath, d.path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%s in %s is not a regular file", relPath, d.path)
	}
	return os.NewFile(uintptr(fd), relPath), nil
}

// openSubDir opens relPath beneath d using openat2 with RESOLVE_BENEATH |
// RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS, rejecting symlinks, non-dirs,
// and traversal outside d.
func (d *dataDirHandle) openSubDir(relPath string) (*dataDirHandle, error) {
	if relPath == "" || strings.HasPrefix(relPath, "/") || strings.ContainsRune(relPath, 0) {
		return nil, fmt.Errorf("invalid relative directory path %q", relPath)
	}
	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(d.fd, relPath, how)
	if err != nil {
		return nil, fmt.Errorf("openat2 directory %s in %s: %w", relPath, d.path, err)
	}
	return &dataDirHandle{fd: fd, path: d.path + "/" + relPath}, nil
}

// readDirNames returns all entry names in d without re-resolving pathnames.
func (d *dataDirHandle) readDirNames() ([]string, error) {
	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH,
	}
	scanFD, err := unix.Openat2(d.fd, ".", how)
	if err != nil {
		return nil, fmt.Errorf("scanning directory %s: %w", d.path, err)
	}
	f := os.NewFile(uintptr(scanFD), d.path)
	defer f.Close()
	return f.Readdirnames(-1)
}

// copyRegularBounded copies a regular file at relPath beneath d into a fresh
// dstPath (O_CREAT|O_EXCL), enforcing maxBytes via both fstat and streaming
// LimitReader, fsyncing dstPath before closing, and returning the byte count
// and lowercase hex SHA-256 digest.
func (d *dataDirHandle) copyRegularBounded(relPath, dstPath string, maxBytes int64, mode os.FileMode) (int64, string, error) {
	in, err := d.openRegular(relPath)
	if err != nil {
		return 0, "", err
	}
	defer in.Close()

	var st unix.Stat_t
	if err := unix.Fstat(int(in.Fd()), &st); err != nil {
		return 0, "", fmt.Errorf("fstat %s in %s: %w", relPath, d.path, err)
	}
	if st.Size > maxBytes {
		return 0, "", fmt.Errorf("%s in %s exceeds %d bytes", relPath, d.path, maxBytes)
	}

	out, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return 0, "", fmt.Errorf("creating %s: %w", dstPath, err)
	}
	cleanup := func() { _ = os.Remove(dstPath) }

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, maxBytes+1))
	if err != nil {
		_ = out.Close()
		cleanup()
		return 0, "", fmt.Errorf("copying %s: %w", relPath, err)
	}
	if n > maxBytes {
		_ = out.Close()
		cleanup()
		return 0, "", fmt.Errorf("%s in %s exceeds %d bytes", relPath, d.path, maxBytes)
	}
	if err := out.Chmod(mode); err != nil {
		_ = out.Close()
		cleanup()
		return 0, "", fmt.Errorf("chmod %s: %w", dstPath, err)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		cleanup()
		return 0, "", fmt.Errorf("syncing %s: %w", dstPath, err)
	}
	if err := out.Close(); err != nil {
		cleanup()
		return 0, "", fmt.Errorf("closing %s: %w", dstPath, err)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func (d *dataDirHandle) readRegular(relPath string, maxBytes int64) ([]byte, error) {
	f, err := d.openRegular(relPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, fmt.Errorf("fstat %s in %s: %w", relPath, d.path, err)
	}
	if st.Size > maxBytes {
		return nil, fmt.Errorf("%s in %s exceeds %d bytes", relPath, d.path, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s in %s: %w", relPath, d.path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s in %s exceeds %d bytes", relPath, d.path, maxBytes)
	}
	return data, nil
}

// readOptionalRegular reads relPath relative to the data directory using
// hostile-path openat2. It returns (nil, false, nil) ONLY when the entry does
// not exist (ENOENT); symlinks, non-regular files, and unreadable files fail
// closed with an error.
func (d *dataDirHandle) readOptionalRegular(relPath string, maxBytes int64) ([]byte, bool, error) {
	data, err := d.readRegular(relPath, maxBytes)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return data, true, nil
}

// hashOptionalRegular computes the lowercase hex SHA-256 of relPath relative
// to the data directory via hostile-path openat2. Returns ("", false, nil)
// when relPath does not exist.
func (d *dataDirHandle) hashOptionalRegular(relPath string) (string, bool, error) {
	f, err := d.openRegular(relPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", true, fmt.Errorf("hashing %s in %s: %w", relPath, d.path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), true, nil
}

// checkDataLockFree takes varlatchd.lock in the data directory once,
// non-blocking, to prove no process still holds it, and releases it
// immediately (ADR-0076 Decision 6 step 7). If varlatchd.lock does not exist,
// no varlatchd holds it and nil is returned.
func (d *dataDirHandle) checkDataLockFree() error {
	how := &unix.OpenHow{
		Flags:   unix.O_RDWR | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(d.fd, "varlatchd.lock", how)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("opening varlatchd.lock in %s: %w", d.path, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat varlatchd.lock in %s: %w", d.path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("varlatchd.lock in %s is not a regular file", d.path)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return fmt.Errorf("varlatchd.lock in %s is still held by another process", d.path)
		}
		return fmt.Errorf("locking varlatchd.lock in %s: %w", d.path, err)
	}
	_ = unix.Flock(fd, unix.LOCK_UN)
	return nil
}

// freeSpaceBytes returns available bytes for unprivileged users on the
// filesystem containing path.
func freeSpaceBytes(path string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, fmt.Errorf("invalid statfs block size %d on %s", st.Bsize, path)
	}
	return st.Bavail * uint64(st.Bsize), nil
}

const (
	statusTempPrefix = ".launcher-status."
	statusTempSuffix = ".tmp"
	statusTempHexLen = 32 // 16 random bytes hex-encoded
)

// isLauncherStatusTempName reports whether name matches the exact random
// temporary filename pattern written by writeStatusAtomic:
// ".launcher-status.<32 lowercase hex chars>.tmp".
func isLauncherStatusTempName(name string) bool {
	if !strings.HasPrefix(name, statusTempPrefix) || !strings.HasSuffix(name, statusTempSuffix) {
		return false
	}
	mid := name[len(statusTempPrefix) : len(name)-len(statusTempSuffix)]
	if len(mid) != statusTempHexLen {
		return false
	}
	for i := 0; i < len(mid); i++ {
		c := mid[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// isEmpty reports whether the data directory holds no installation state.
// Regular launcher-status.json (and any interrupted launcher status temp file
// matching writeStatusAtomic's exact name pattern) left by a prior refused
// start of the launcher itself are tolerated so an operator can set
// VARLATCH_RELEASES_ADOPT=new after seeing a refusal; any other entry
// (including symlinks or directories at those names) makes the directory
// non-empty.
func (d *dataDirHandle) isEmpty() (bool, error) {
	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH,
	}
	scanFD, err := unix.Openat2(d.fd, ".", how)
	if err != nil {
		return false, fmt.Errorf("scanning data directory %s: %w", d.path, err)
	}
	f := os.NewFile(uintptr(scanFD), d.path)
	defer f.Close()

	names, err := f.Readdirnames(-1)
	if err != nil {
		return false, fmt.Errorf("reading data directory %s: %w", d.path, err)
	}
	for _, name := range names {
		if name == launcherchan.StatusFile || isLauncherStatusTempName(name) {
			var st unix.Stat_t
			if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return false, fmt.Errorf("stat %s in %s: %w", name, d.path, err)
			}
			if st.Mode&unix.S_IFMT == unix.S_IFREG {
				continue
			}
		}
		return false, nil
	}
	return true, nil
}

// writeStatusAtomic writes launcher-status.json into the data directory using
// O_CREAT|O_EXCL under a random name followed by renameat so a planted symlink
// is replaced and never followed.
func (d *dataDirHandle) writeStatusAtomic(data []byte) error {
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("generating random status filename: %w", err)
	}
	tmpName := statusTempPrefix + hex.EncodeToString(rnd[:]) + statusTempSuffix
	how := &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC,
		Mode:    0o644,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(d.fd, tmpName, how)
	if err != nil {
		return fmt.Errorf("creating temp status file in %s: %w", d.path, err)
	}
	f := os.NewFile(uintptr(fd), tmpName)
	cleanup := func() {
		_ = unix.Unlinkat(d.fd, tmpName, 0)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("writing temp status file: %w", err)
	}
	if err := f.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("syncing temp status file: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return fmt.Errorf("closing temp status file: %w", err)
	}
	if err := unix.Renameat(d.fd, tmpName, d.fd, launcherchan.StatusFile); err != nil {
		cleanup()
		return fmt.Errorf("renaming %s in %s: %w", launcherchan.StatusFile, d.path, err)
	}
	_ = unix.Fsync(d.fd)
	return nil
}

// breakHardLinkIfShared ensures liveName in the data directory does not share
// an inode with origRelPath (or carry extra hard links) after undo put-back.
// An older installed `varlatch` helper that ignores copyPutBack hard-links
// original/ into the live directory; breaking those links here via hostile-path
// openat2 + copy + fsync + renameat + dir fsync guarantees original/ stays
// immutable even if SQLite later checkpoints the live DB before undo completes.
func (d *dataDirHandle) breakHardLinkIfShared(liveName, origRelPath string) error {
	if liveName == "" || liveName == "." || liveName == ".." || strings.ContainsRune(liveName, '/') || strings.ContainsRune(liveName, 0) {
		return fmt.Errorf("invalid live filename %q", liveName)
	}
	liveFile, err := d.openRegular(liveName)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer liveFile.Close()

	origFile, err := d.openRegular(origRelPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer origFile.Close()

	var liveSt, origSt unix.Stat_t
	if err := unix.Fstat(int(liveFile.Fd()), &liveSt); err != nil {
		return fmt.Errorf("fstat %s in %s: %w", liveName, d.path, err)
	}
	if err := unix.Fstat(int(origFile.Fd()), &origSt); err != nil {
		return fmt.Errorf("fstat %s in %s: %w", origRelPath, d.path, err)
	}
	// Fast path: already an independent inode with no extra hard links.
	if (liveSt.Dev != origSt.Dev || liveSt.Ino != origSt.Ino) && liveSt.Nlink <= 1 {
		return nil
	}

	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("generating random temp filename: %w", err)
	}
	tmpName := ".launcher-unlink." + hex.EncodeToString(rnd[:]) + ".tmp"
	mode := uint64(liveSt.Mode & 0o777)
	if mode == 0 {
		mode = 0o600
	}
	how := &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC,
		Mode:    mode,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(d.fd, tmpName, how)
	if err != nil {
		return fmt.Errorf("creating temp copy %s in %s: %w", tmpName, d.path, err)
	}
	tmpFile := os.NewFile(uintptr(fd), tmpName)
	cleanup := func() {
		_ = unix.Unlinkat(d.fd, tmpName, 0)
	}
	if _, err := io.Copy(tmpFile, liveFile); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return fmt.Errorf("copying %s to independent inode: %w", liveName, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return fmt.Errorf("syncing independent copy of %s: %w", liveName, err)
	}
	if err := tmpFile.Close(); err != nil {
		cleanup()
		return fmt.Errorf("closing independent copy of %s: %w", liveName, err)
	}
	if err := unix.Renameat(d.fd, tmpName, d.fd, liveName); err != nil {
		cleanup()
		return fmt.Errorf("replacing %s with independent copy: %w", liveName, err)
	}
	if err := unix.Fsync(d.fd); err != nil {
		return fmt.Errorf("syncing data directory %s after breaking hard link for %s: %w", d.path, liveName, err)
	}
	return nil
}
