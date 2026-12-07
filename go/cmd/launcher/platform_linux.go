// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func disableDumps() error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}

func openRegularNoFollow(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return os.NewFile(uintptr(fd), path), nil
}

// acquireSharedOpLock takes a non-blocking shared flock on
// <runtimeDir>/operation.lock when the runtime volume is mounted (or when
// operation.lock exists). When runtimeDir is absent or on a read-only
// filesystem with no operation.lock (typical in L1 without a runtime volume),
// it returns (nil, nil).
func acquireSharedOpLock(runtimeDir string) (*os.File, error) {
	fi, err := os.Lstat(runtimeDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("checking runtime directory %s: %w", runtimeDir, err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("runtime path %s is not a directory", runtimeDir)
	}

	lockPath := filepath.Join(runtimeDir, "operation.lock")
	fd, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EACCES) {
			// Read-only rootfs (unmounted runtime dir) or read-only mount:
			// only lock if operation.lock already exists.
			fd, err = unix.Open(lockPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil
			}
		}
		if err != nil {
			return nil, fmt.Errorf("opening %s: %w", lockPath, err)
		}
	}

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("stat %s: %w", lockPath, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%s is not a regular file", lockPath)
	}

	if err := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("an operation holds %s; retry after it finishes", lockPath)
		}
		return nil, fmt.Errorf("locking %s: %w", lockPath, err)
	}
	return os.NewFile(uintptr(fd), lockPath), nil
}

func clearCloexec(fd int) error {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0)
	return err
}

func execVerifiedFD(fd int, argv, envv []string) error {
	if len(argv) == 0 {
		return errors.New("empty argv")
	}
	// Clear FD_CLOEXEC right before execveat so Linux binfmt_misc / QEMU
	// user-mode emulation can reopen /proc/self/fd/<fd> (arm64 on amd64).
	if err := clearCloexec(fd); err != nil {
		return fmt.Errorf("clearing close-on-exec on verified binary fd: %w", err)
	}
	empty, err := unix.BytePtrFromString("")
	if err != nil {
		return err
	}
	argvp, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		return err
	}
	envvp, err := syscall.SlicePtrFromStrings(envv)
	if err != nil {
		return err
	}
	_, _, errno := unix.RawSyscall6(
		unix.SYS_EXECVEAT,
		uintptr(fd),
		uintptr(unsafe.Pointer(empty)),
		uintptr(unsafe.Pointer(&argvp[0])),
		uintptr(unsafe.Pointer(&envvp[0])),
		uintptr(unix.AT_EMPTY_PATH),
		0,
	)
	return errno
}

// abstractHealthSocket returns the Linux abstract unix socket address scoped
// to this container's PID namespace (shared by PID 1 and docker exec inside
// the same container, isolated between containers even with --network host).
func abstractHealthSocket() string {
	if ns, err := os.Readlink("/proc/self/ns/pid"); err == nil && ns != "" && len(ns) < 64 {
		return "\x00varlatch-launcher-health-" + ns
	}
	return "\x00varlatch-launcher-health"
}

func listenHealthSocket(paths Paths) (net.Listener, string, error) {
	if paths.HealthSocketOverride != "" {
		addr := paths.HealthSocketOverride
		if len(addr) > 0 && addr[0] != 0 {
			if fi, err := os.Lstat(addr); err == nil && fi.Mode()&fs.ModeSocket != 0 {
				_ = os.Remove(addr)
			}
			ln, err := net.Listen("unix", addr)
			if err != nil {
				return nil, "", err
			}
			_ = os.Chmod(addr, 0o600)
			return ln, addr, nil
		}
		ln, err := net.Listen("unix", addr)
		return ln, "", err
	}

	// Prefer the runtime volume when it is mounted writable.
	if fi, err := os.Lstat(paths.RuntimeDir); err == nil && fi.IsDir() {
		fsSock := filepath.Join(paths.RuntimeDir, healthSocketName)
		if sfi, err := os.Lstat(fsSock); err == nil && sfi.Mode()&fs.ModeSocket != 0 {
			_ = os.Remove(fsSock)
		}
		ln, err := net.Listen("unix", fsSock)
		if err == nil {
			_ = os.Chmod(fsSock, 0o600)
			return ln, fsSock, nil
		}
		if !errors.Is(err, syscall.EROFS) && !errors.Is(err, syscall.EACCES) {
			return nil, "", fmt.Errorf("binding %s: %w", fsSock, err)
		}
	}

	// Fall back to a Linux abstract unix socket when no writable runtime
	// volume is mounted (read-only rootfs in slice L1).
	abs := abstractHealthSocket()
	ln, err := net.Listen("unix", abs)
	if err != nil {
		return nil, "", fmt.Errorf("binding abstract health socket: %w", err)
	}
	return ln, "", nil
}

func superviseChild(
	binaryFile *os.File,
	argv, env []string,
	stdio [3]*os.File,
	stopGrace time.Duration,
	log *slog.Logger,
	onStarted func(pid int),
	onStopping func(),
) (int, error) {
	files := [3]uintptr{os.Stdin.Fd(), os.Stdout.Fd(), os.Stderr.Fd()}
	for i, f := range stdio {
		if f != nil {
			files[i] = f.Fd()
		}
	}

	sigCh := make(chan os.Signal, 32)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGCHLD)
	defer signal.Stop(sigCh)

	// Clear FD_CLOEXEC on the verified executable descriptor right before
	// ForkExec so binfmt_misc / QEMU user-mode emulation can reopen
	// /proc/self/fd/<N>. We close binaryFile in the parent immediately after.
	if err := clearCloexec(int(binaryFile.Fd())); err != nil {
		return exitFail, fmt.Errorf("clearing close-on-exec on verified binary fd: %w", err)
	}
	execPath := "/proc/self/fd/" + strconv.Itoa(int(binaryFile.Fd()))
	childPID, err := syscall.ForkExec(execPath, argv, &syscall.ProcAttr{
		Env:   env,
		Files: files[:],
	})
	if err != nil {
		runtime.KeepAlive(binaryFile)
		return exitFail, err
	}
	// Close our handle to the binary now that the child has been exec'd.
	runtime.KeepAlive(binaryFile)
	_ = binaryFile.Close()

	if onStarted != nil {
		onStarted(childPID)
	}

	var (
		childStatus unix.WaitStatus
		childExited bool
	)
	reap := func() {
		for {
			var ws unix.WaitStatus
			wpid, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil)
			if err == syscall.EINTR {
				continue
			}
			if wpid <= 0 || err != nil {
				return
			}
			if wpid == childPID {
				childStatus = ws
				childExited = true
			}
		}
	}

	// Reap immediately in case the child exited before we entered the loop.
	reap()

	var (
		graceTimer *time.Timer
		graceCh    <-chan time.Time
		stopping   bool
	)
	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
	}()

	for !childExited {
		select {
		case sig := <-sigCh:
			switch sig {
			case syscall.SIGCHLD:
				reap()
			case syscall.SIGTERM, syscall.SIGINT:
				if !stopping {
					stopping = true
					if onStopping != nil {
						onStopping()
					}
					log.Info("forwarding signal to child", "signal", sig.String(), "pid", childPID, "grace", stopGrace.String())
					graceTimer = time.NewTimer(stopGrace)
					graceCh = graceTimer.C
				}
				_ = syscall.Kill(childPID, sig.(syscall.Signal))
			}
		case <-graceCh:
			graceCh = nil
			log.Warn("child did not exit within stop grace period; sending SIGKILL", "pid", childPID, "grace", stopGrace.String())
			_ = syscall.Kill(childPID, syscall.SIGKILL)
		}
	}

	// Drain any remaining already-exited zombies before exiting.
	reap()

	if childStatus.Exited() {
		return childStatus.ExitStatus(), nil
	}
	if childStatus.Signaled() {
		return 128 + int(childStatus.Signal()), nil
	}
	return exitFail, nil
}
