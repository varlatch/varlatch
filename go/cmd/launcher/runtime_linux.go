// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

type mountEntry struct {
	mountID    int
	parentID   int
	majorMinor string
	root       string
	mountPoint string
	mountOpts  []string
	superOpts  []string
}

// parseMountInfo parses /proc/self/mountinfo lines.
func parseMountInfo(r io.Reader) ([]mountEntry, error) {
	var out []mountEntry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 256*1024)
	for sc.Scan() {
		line := sc.Text()
		sep := strings.Index(line, " - ")
		if sep < 0 {
			continue
		}
		left := strings.Fields(line[:sep])
		right := strings.Fields(line[sep+3:])
		if len(left) < 6 || len(right) < 3 {
			continue
		}
		mid, err1 := strconv.Atoi(left[0])
		pid, err2 := strconv.Atoi(left[1])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, mountEntry{
			mountID:    mid,
			parentID:   pid,
			majorMinor: left[2],
			root:       unescapeMountPath(left[3]),
			mountPoint: unescapeMountPath(left[4]),
			mountOpts:  strings.Split(left[5], ","),
			superOpts:  strings.Split(right[2], ","),
		})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func unescapeMountPath(s string) string {
	// mountinfo escapes space, tab, newline, backslash as octal (\040, \011, \012, \134).
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func findMountForPath(mounts []mountEntry, path string) (mountEntry, bool) {
	clean := filepath.Clean(path)
	var best mountEntry
	bestLen := -1
	for _, m := range mounts {
		mp := filepath.Clean(m.mountPoint)
		if mp == clean || mp == "/" || strings.HasPrefix(clean, mp+"/") {
			// Later entries with the same mountpoint shadow earlier ones.
			if len(mp) >= bestLen {
				best = m
				bestLen = len(mp)
			}
		}
	}
	return best, bestLen >= 0
}

func hasMountOption(m mountEntry, opt string) bool {
	for _, o := range m.mountOpts {
		if o == opt {
			return true
		}
	}
	for _, o := range m.superOpts {
		if o == opt {
			return true
		}
	}
	return false
}

func pathNested(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if ca == cb {
		return true
	}
	if ca == "/" || cb == "/" {
		return true
	}
	return strings.HasPrefix(ca, cb+"/") || strings.HasPrefix(cb, ca+"/")
}

// checkRuntimeVolume verifies that runtimeDir is a separate mount from
// dataDir, writable by the launcher, and not mounted noexec (ADR-0076 Decision 2).
func checkRuntimeVolume(runtimeDir, dataDir string) launcherchan.RuntimeStatus {
	var st launcherchan.RuntimeStatus
	rfi, err := os.Lstat(runtimeDir)
	if err != nil {
		st.Reason = fmt.Sprintf("runtime directory %s: %v", runtimeDir, err)
		return st
	}
	if !rfi.IsDir() {
		st.Reason = fmt.Sprintf("runtime path %s is not a directory", runtimeDir)
		return st
	}
	dfi, err := os.Lstat(dataDir)
	if err != nil {
		st.Reason = fmt.Sprintf("data directory %s: %v", dataDir, err)
		return st
	}
	if !dfi.IsDir() {
		st.Reason = fmt.Sprintf("data path %s is not a directory", dataDir)
		return st
	}

	absRuntime, err := filepath.EvalSymlinks(runtimeDir)
	if err != nil {
		st.Reason = fmt.Sprintf("resolving %s: %v", runtimeDir, err)
		return st
	}
	absData, err := filepath.EvalSymlinks(dataDir)
	if err != nil {
		st.Reason = fmt.Sprintf("resolving %s: %v", dataDir, err)
		return st
	}

	mf, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		st.Reason = fmt.Sprintf("reading /proc/self/mountinfo: %v", err)
		return st
	}
	mounts, err := parseMountInfo(mf)
	_ = mf.Close()
	if err != nil {
		st.Reason = fmt.Sprintf("parsing /proc/self/mountinfo: %v", err)
		return st
	}

	rtMount, ok := findMountForPath(mounts, absRuntime)
	if !ok {
		st.Reason = fmt.Sprintf("could not locate mount entry for %s", absRuntime)
		return st
	}
	dataMount, ok := findMountForPath(mounts, absData)
	if !ok {
		st.Reason = fmt.Sprintf("could not locate mount entry for %s", absData)
		return st
	}
	rootMount, _ := findMountForPath(mounts, "/")

	// Separate mount from the data volume (and not nested inside it on the same device).
	separate := rtMount.mountID != dataMount.mountID
	if separate && rtMount.majorMinor == dataMount.majorMinor && pathNested(rtMount.root, dataMount.root) {
		separate = false
	}
	st.Separate = separate
	// Mounted means runtimeDir is not simply sitting on the container rootfs
	// (or has its own mount entry distinct from / and data).
	st.Mounted = separate && (rtMount.mountID != rootMount.mountID || filepath.Clean(rtMount.mountPoint) == filepath.Clean(absRuntime))

	var sfs unix.Statfs_t
	if err := unix.Statfs(absRuntime, &sfs); err != nil {
		st.Reason = fmt.Sprintf("statfs %s: %v", absRuntime, err)
		return st
	}
	free := sfs.Bavail * uint64(sfs.Bsize)
	st.FreeBytes = &free
	noexec := (sfs.Flags&unix.ST_NOEXEC != 0) || hasMountOption(rtMount, "noexec")
	st.Executable = !noexec

	ro := (sfs.Flags&unix.ST_RDONLY != 0) || hasMountOption(rtMount, "ro")
	var syncErr error
	if !ro {
		st.Writable = probeWritableDir(absRuntime) == nil
		if st.Writable {
			syncErr = fsyncDir(absRuntime)
		}
	}

	switch {
	case !st.Separate:
		st.Reason = fmt.Sprintf("%s must be mounted on a separate volume from data directory %s", runtimeDir, dataDir)
	case !st.Mounted:
		st.Reason = fmt.Sprintf("%s is not a mounted runtime volume", runtimeDir)
	case !st.Writable:
		st.Reason = fmt.Sprintf("%s is not writable by uid %d", runtimeDir, os.Getuid())
	case !st.Executable:
		st.Reason = fmt.Sprintf("%s is mounted noexec; managed releases must be executable from the runtime volume", runtimeDir)
	case syncErr != nil:
		st.Reason = fmt.Sprintf("%s does not support directory fsync (required for durable release records): %v", runtimeDir, syncErr)
	}
	return st
}

func runtimeFreeBytes(runtimeDir string) *uint64 {
	if runtimeDir == "" {
		return nil
	}
	var sfs unix.Statfs_t
	if err := unix.Statfs(runtimeDir, &sfs); err != nil {
		return nil
	}
	free := sfs.Bavail * uint64(sfs.Bsize)
	return &free
}

func probeWritableDir(dir string) error {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	probe := filepath.Join(dir, ".launcher-probe-"+hex.EncodeToString(rnd[:]))
	fd, err := unix.Open(probe, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_ = unix.Close(fd)
	_ = os.Remove(probe)
	return nil
}
