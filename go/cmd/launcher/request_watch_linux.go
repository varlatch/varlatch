// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

const defaultRequestRescanInterval = 30 * time.Second

// startRequestWatcher watches <dataDir>/upgrade-request/ with inotify (plus a
// watch on dataDir so a later directory creation is picked up immediately) and
// triggers a periodic rescan every rescanInterval (default 30 s per ADR-0076
// Decision 6 step 4).
func startRequestWatcher(dataDir string, rescanInterval time.Duration, log *slog.Logger) (<-chan struct{}, func(), error) {
	if rescanInterval <= 0 {
		rescanInterval = defaultRequestRescanInterval
	}
	if log == nil {
		log = newLogger(nil)
	}
	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, func() {}, err
	}
	stopR, stopW, err := os.Pipe()
	if err != nil {
		_ = unix.Close(ifd)
		return nil, func() {}, err
	}

	reqDirPath := filepath.Join(dataDir, upgraderequest.Dir)
	const dataMask uint32 = unix.IN_CREATE | unix.IN_MOVED_TO | unix.IN_ONLYDIR | unix.IN_DONT_FOLLOW
	const reqMask uint32 = unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_CREATE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_ONLYDIR | unix.IN_DONT_FOLLOW

	dataWD, werr := unix.InotifyAddWatch(ifd, dataDir, dataMask)
	if werr != nil {
		dataWD = -1
		log.Warn("inotify watch on data directory failed; relying on periodic rescan", "dir", dataDir, "error", werr)
	}
	tryWatchReqDir := func() int {
		fi, serr := os.Lstat(reqDirPath)
		if serr != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return -1
		}
		wd, werr := unix.InotifyAddWatch(ifd, reqDirPath, reqMask)
		if werr != nil {
			return -1
		}
		return wd
	}
	reqWD := tryWatchReqDir()

	triggerCh := make(chan struct{}, 1)
	notify := func() {
		select {
		case triggerCh <- struct{}{}:
		default:
		}
	}
	// Trigger an immediate initial scan for any request already on disk.
	notify()

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		defer unix.Close(ifd)
		defer stopR.Close()

		buf := make([]byte, 4096)
		nextRescan := time.Now().Add(rescanInterval)
		pollFDs := []unix.PollFd{
			{Fd: int32(ifd), Events: unix.POLLIN},
			{Fd: int32(stopR.Fd()), Events: unix.POLLIN},
		}

		for {
			wait := time.Until(nextRescan)
			if wait <= 0 {
				if reqWD < 0 {
					reqWD = tryWatchReqDir()
				}
				notify()
				nextRescan = time.Now().Add(rescanInterval)
				wait = rescanInterval
			}
			timeoutMs := int(wait / time.Millisecond)
			if timeoutMs < 1 {
				timeoutMs = 1
			}
			pollFDs[0].Revents = 0
			pollFDs[1].Revents = 0
			n, perr := unix.Poll(pollFDs, timeoutMs)
			if perr != nil {
				if errors.Is(perr, syscall.EINTR) {
					continue
				}
				return
			}
			if pollFDs[1].Revents != 0 {
				return
			}
			if n == 0 {
				if reqWD < 0 {
					reqWD = tryWatchReqDir()
				}
				notify()
				nextRescan = time.Now().Add(rescanInterval)
				continue
			}
			if pollFDs[0].Revents&unix.POLLIN != 0 {
				shouldNotify := false
				reattachReq := false
				for {
					rn, rerr := unix.Read(ifd, buf)
					if rn <= 0 {
						if rerr == nil || errors.Is(rerr, syscall.EAGAIN) || errors.Is(rerr, syscall.EWOULDBLOCK) {
							break
						}
						if errors.Is(rerr, syscall.EINTR) {
							continue
						}
						break
					}
					evNotify, evReattach := parseInotifyEvents(buf[:rn], dataWD, reqWD)
					shouldNotify = shouldNotify || evNotify
					reattachReq = reattachReq || evReattach
				}
				if reattachReq {
					oldWD := reqWD
					reqWD = tryWatchReqDir()
					if oldWD >= 0 && oldWD != reqWD {
						_, _ = unix.InotifyRmWatch(ifd, uint32(oldWD))
					}
				}
				if shouldNotify {
					notify()
				}
			}
		}
	}()

	var stopOnce sync.Once
	cleanup := func() {
		stopOnce.Do(func() {
			_ = stopW.Close()
			<-stopped
		})
	}
	return triggerCh, cleanup, nil
}

// parseInotifyEvents inspects a batch of Linux inotify_event structs and
// reports whether the upgrade-request loop should wake up (shouldNotify) and
// whether the watch on <dataDir>/upgrade-request/ should be re-attached
// (reattachReq). Unrelated entries in dataDir (such as periodic
// launcher-status.json atomic writes) are ignored.
func parseInotifyEvents(buf []byte, dataWD, reqWD int) (shouldNotify, reattachReq bool) {
	const hdrSize = unix.SizeofInotifyEvent
	offset := 0
	for offset+hdrSize <= len(buf) {
		wd := int(int32(binary.NativeEndian.Uint32(buf[offset : offset+4])))
		mask := binary.NativeEndian.Uint32(buf[offset+4 : offset+8])
		nameLen := int(binary.NativeEndian.Uint32(buf[offset+12 : offset+16]))
		next := offset + hdrSize + nameLen
		if nameLen < 0 || next > len(buf) || next <= offset {
			return true, true
		}
		var name string
		if nameLen > 0 {
			rawName := buf[offset+hdrSize : next]
			if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
				rawName = rawName[:nul]
			}
			name = string(rawName)
		}
		offset = next

		if mask&unix.IN_Q_OVERFLOW != 0 {
			shouldNotify = true
			reattachReq = true
			continue
		}
		if reqWD >= 0 && wd == reqWD {
			if mask&(unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_IGNORED) != 0 {
				reattachReq = true
			}
			if mask&(unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO|unix.IN_CREATE) != 0 &&
				(name == "" || name == upgraderequest.RequestFile) {
				shouldNotify = true
			}
			continue
		}
		if dataWD >= 0 && wd == dataWD {
			if name == upgraderequest.Dir {
				reattachReq = true
				shouldNotify = true
			}
		}
	}
	if offset != len(buf) {
		return true, true
	}
	return shouldNotify, reattachReq
}
