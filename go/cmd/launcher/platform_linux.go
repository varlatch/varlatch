// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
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
// filesystem with no operation.lock, it returns (nil, nil).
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

// acquireExclusiveOpLock takes a non-blocking exclusive flock on
// <runtimeDir>/operation.lock for launcher state mutations (e.g. adoption).
func acquireExclusiveOpLock(runtimeDir string) (*os.File, error) {
	lockPath := filepath.Join(runtimeDir, "operation.lock")
	fd, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", lockPath, err)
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
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another process holds %s; retry after it finishes", lockPath)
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
	// volume is mounted.
	abs := abstractHealthSocket()
	ln, err := net.Listen("unix", abs)
	if err != nil {
		return nil, "", fmt.Errorf("binding abstract health socket: %w", err)
	}
	return ln, "", nil
}

// newSocketpair creates a connected AF_UNIX SOCK_STREAM pair with CLOEXEC set.
func newSocketpair() (parentConn net.Conn, childFile *os.File, err error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("socketpair: %w", err)
	}
	pf := os.NewFile(uintptr(fds[0]), "launcher-chan-parent")
	cf := os.NewFile(uintptr(fds[1]), "launcher-chan-child")
	pc, err := net.FileConn(pf)
	_ = pf.Close()
	if err != nil {
		_ = cf.Close()
		return nil, nil, fmt.Errorf("wrapping parent socketpair fd: %w", err)
	}
	return pc, cf, nil
}

// superviseOpts configures sandboxed child supervision with optional private
// channel handshake and periodic health polling.
type superviseOpts struct {
	Paths               Paths
	BinaryFile          *os.File
	Argv                []string
	Env                 []string
	Sandbox             sandboxPolicy
	UseSandboxStub      bool
	UseChannel          bool
	RequireChannel      bool
	ExpectedVersion     string
	ChannelStartTimeout time.Duration
	HealthPollInterval  time.Duration
	StopGrace           time.Duration
	Log                 *slog.Logger
	OnStarted           func(pid int)
	OnChannelReady      func(rep launcherchan.ReadyReport)
	OnChannelHealth     func(hc launcherchan.HealthCheck, err error)
	OnChannelFallback   func(reason string)
	OnStopping          func()
}

// errChannelFailed is returned when a child in managed (or record-backed) mode
// fails to speak launcher protocol v1.
type channelFailureError struct {
	reason string
}

func (e *channelFailureError) Error() string { return e.reason }

func superviseChild(opts superviseOpts) (int, error) {
	files := []uintptr{os.Stdin.Fd(), os.Stdout.Fd(), os.Stderr.Fd()}
	for i, f := range opts.Paths.Stdio {
		if f != nil {
			files[i] = f.Fd()
		}
	}

	var (
		parentConn net.Conn
		childChan  *os.File
	)
	if opts.UseChannel {
		var err error
		parentConn, childChan, err = newSocketpair()
		if err != nil {
			return exitFail, err
		}
		defer func() {
			if parentConn != nil {
				_ = parentConn.Close()
			}
			if childChan != nil {
				_ = childChan.Close()
			}
		}()
	}

	var (
		execPath string
		execArgv []string
		execEnv  = opts.Env
	)
	if opts.UseSandboxStub {
		stubExe, prefixArgs, err := stubExecutablePath(opts.Paths)
		if err != nil {
			return exitFail, fmt.Errorf("resolving launcher executable for sandbox stub: %w", err)
		}
		// fd 3 = verified binary, optional fd 4 = private channel socketpair end.
		files = append(files, opts.BinaryFile.Fd())
		var keepFDs []int
		if childChan != nil {
			files = append(files, childChan.Fd())
			keepFDs = append(keepFDs, 4)
			execEnv = childEnvWithFD(execEnv, "4")
		} else {
			execEnv = childEnvWithFD(execEnv, "")
		}
		stubArgs, err := buildStubArgs(opts.Sandbox, 3, keepFDs, opts.Argv)
		if err != nil {
			return exitFail, fmt.Errorf("encoding sandbox stub arguments: %w", err)
		}
		execPath = stubExe
		if len(prefixArgs) > 0 {
			execArgv = append([]string{stubArgs[0]}, prefixArgs...)
			execArgv = append(execArgv, stubArgs[1:]...)
		} else {
			execArgv = stubArgs
		}
	} else {
		// Direct exec (operator one-offs without sandbox).
		if err := clearCloexec(int(opts.BinaryFile.Fd())); err != nil {
			return exitFail, fmt.Errorf("clearing close-on-exec on verified binary fd: %w", err)
		}
		execPath = "/proc/self/fd/" + strconv.Itoa(int(opts.BinaryFile.Fd()))
		execArgv = opts.Argv
		execEnv = childEnvWithFD(execEnv, "")
	}

	sigCh := make(chan os.Signal, 32)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGCHLD)
	defer signal.Stop(sigCh)

	childPID, err := syscall.ForkExec(execPath, execArgv, &syscall.ProcAttr{
		Env:   execEnv,
		Files: files,
	})
	if err != nil {
		runtime.KeepAlive(opts.BinaryFile)
		runtime.KeepAlive(childChan)
		return exitFail, err
	}
	// Close parent copies of the verified binary and child channel end now that
	// the child has inherited them.
	runtime.KeepAlive(opts.BinaryFile)
	_ = opts.BinaryFile.Close()
	if childChan != nil {
		runtime.KeepAlive(childChan)
		_ = childChan.Close()
		childChan = nil
	}

	if opts.OnStarted != nil {
		opts.OnStarted(childPID)
	}

	// Channel lifecycle goroutine: handles held-start ready -> open handshake
	// and periodic health polling; communicates fatal protocol failures back
	// to the supervision loop.
	var (
		chanFailCh   chan error
		chanStopReq  chan struct{}
		chanStopOnce sync.Once
		chanDone     chan struct{}
		chanWriteMu  sync.Mutex
	)
	if parentConn != nil {
		chanFailCh = make(chan error, 1)
		chanStopReq = make(chan struct{})
		chanDone = make(chan struct{})
		go drivePrivateChannel(parentConn, &chanWriteMu, opts, chanStopReq, chanFailCh, chanDone)
		defer func() {
			chanStopOnce.Do(func() { close(chanStopReq) })
			_ = parentConn.Close()
			<-chanDone
		}()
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

	reap()

	var (
		graceTimer *time.Timer
		graceCh    <-chan time.Time
		stopping   bool
		chanErr    error
	)
	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
	}()

	beginStop := func(sig syscall.Signal, reason string) {
		if !stopping {
			stopping = true
			if opts.OnStopping != nil {
				opts.OnStopping()
			}
			// Decision 6 / L2a: send stop over the private channel first,
			// then SIGTERM, with the existing 20 s grace.
			if parentConn != nil {
				chanStopOnce.Do(func() { close(chanStopReq) })
				chanWriteMu.Lock()
				_ = parentConn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
				_ = launcherchan.WriteMessage(parentConn, launcherchan.Message{
					ProtocolVersion: launcherchan.ProtocolVersion,
					Type:            launcherchan.TypeStop,
				})
				_ = parentConn.SetWriteDeadline(time.Time{})
				chanWriteMu.Unlock()
			}
			opts.Log.Info("stopping child", "reason", reason, "signal", sig.String(), "pid", childPID, "grace", opts.StopGrace.String())
			graceTimer = time.NewTimer(opts.StopGrace)
			graceCh = graceTimer.C
		}
		_ = syscall.Kill(childPID, sig)
	}

	for !childExited {
		select {
		case sig := <-sigCh:
			switch sig {
			case syscall.SIGCHLD:
				reap()
			case syscall.SIGTERM, syscall.SIGINT:
				beginStop(sig.(syscall.Signal), "signal "+sig.String())
			}
		case err := <-chanFailCh:
			chanFailCh = nil
			if err != nil {
				chanErr = err
				beginStop(syscall.SIGTERM, "private channel failure: "+err.Error())
			}
		case <-graceCh:
			graceCh = nil
			opts.Log.Warn("child did not exit within stop grace period; sending SIGKILL", "pid", childPID, "grace", opts.StopGrace.String())
			_ = syscall.Kill(childPID, syscall.SIGKILL)
		}
	}

	reap()

	if chanErr != nil {
		return exitConfig, chanErr
	}
	if childStatus.Exited() {
		return childStatus.ExitStatus(), nil
	}
	if childStatus.Signaled() {
		return 128 + int(childStatus.Signal()), nil
	}
	return exitFail, nil
}

func drivePrivateChannel(conn net.Conn, writeMu *sync.Mutex, opts superviseOpts, stopReq <-chan struct{}, failCh chan<- error, done chan<- struct{}) {
	defer close(done)

	writeMsg := func(msg launcherchan.Message, timeout time.Duration) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		err := launcherchan.WriteMessage(conn, msg)
		_ = conn.SetWriteDeadline(time.Time{})
		return err
	}

	startTimeout := opts.ChannelStartTimeout
	if startTimeout <= 0 {
		startTimeout = 30 * time.Second
	}
	pollEvery := opts.HealthPollInterval
	if pollEvery <= 0 {
		pollEvery = 5 * time.Second
	}

	// Unblock any pending read if stopReq closes.
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-stopReq:
			_ = conn.SetReadDeadline(time.Now())
		case <-watchDone:
		}
	}()

	// 1. Wait for initial TypeReady from the held child.
	_ = conn.SetReadDeadline(time.Now().Add(startTimeout))
	msg, err := launcherchan.ReadMessage(conn)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		select {
		case <-stopReq:
			return
		default:
		}
		if !opts.RequireChannel {
			if opts.OnChannelFallback != nil {
				opts.OnChannelFallback(err.Error())
			}
			return
		}
		failCh <- &channelFailureError{
			reason: fmt.Sprintf("server did not speak launcher protocol v%d during held start: %v", launcherchan.ProtocolVersion, err),
		}
		return
	}
	if msg.Type != launcherchan.TypeReady || msg.Ready == nil {
		if !opts.RequireChannel {
			if opts.OnChannelFallback != nil {
				opts.OnChannelFallback(fmt.Sprintf("unexpected initial message %q", msg.Type))
			}
			return
		}
		failCh <- &channelFailureError{
			reason: fmt.Sprintf("server sent %q instead of ready over launcher channel", msg.Type),
		}
		return
	}

	rep := *msg.Ready
	if opts.RequireChannel {
		if !rep.Serving || !rep.Healthy {
			failCh <- &channelFailureError{
				reason: fmt.Sprintf("server ready check failed (serving=%v healthy=%v error=%q)", rep.Serving, rep.Healthy, rep.Error),
			}
			return
		}
		if opts.ExpectedVersion != "" && rep.Version != opts.ExpectedVersion {
			failCh <- &channelFailureError{
				reason: fmt.Sprintf("server reported version %q, expected %q", rep.Version, opts.ExpectedVersion),
			}
			return
		}
	}

	// Normal (non-operation) start: send open as soon as the report is good.
	err = writeMsg(launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeOpen,
	}, 5*time.Second)
	if err != nil {
		if opts.RequireChannel {
			failCh <- &channelFailureError{reason: fmt.Sprintf("sending open over launcher channel: %v", err)}
		}
		return
	}
	if opts.OnChannelReady != nil {
		opts.OnChannelReady(rep)
	}

	// 2. Periodically ask for health over the private channel.
	ticker := time.NewTicker(pollEvery)
	defer ticker.Stop()
	for {
		select {
		case <-stopReq:
			return
		case <-ticker.C:
			err := writeMsg(launcherchan.Message{
				ProtocolVersion: launcherchan.ProtocolVersion,
				Type:            launcherchan.TypeHealthReq,
			}, 3*time.Second)
			if err != nil {
				select {
				case <-stopReq:
					return
				default:
				}
				if opts.OnChannelHealth != nil {
					opts.OnChannelHealth(launcherchan.HealthCheck{Healthy: false, Detail: err.Error()}, err)
				}
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			resp, err := launcherchan.ReadMessage(conn)
			_ = conn.SetReadDeadline(time.Time{})
			if err != nil {
				select {
				case <-stopReq:
					return
				default:
				}
				if opts.OnChannelHealth != nil {
					opts.OnChannelHealth(launcherchan.HealthCheck{Healthy: false, Detail: err.Error()}, err)
				}
				return
			}
			if resp.Type == launcherchan.TypeHealthResp && resp.Health != nil {
				if opts.OnChannelHealth != nil {
					opts.OnChannelHealth(*resp.Health, nil)
				}
			}
		}
	}
}

// runSandboxedCommand executes a verified binary fd through the sandbox stub
// with bounded stdout/stderr capture and a timeout (used for e.g. ADOPT=seed's
// `admin schema status --json`).
func runSandboxedCommand(ctx context.Context, paths Paths, binaryFile *os.File, argv, env []string, policy sandboxPolicy, maxOutput int64) (stdout, stderr []byte, exitCode int, err error) {
	stubExe, prefixArgs, err := stubExecutablePath(paths)
	if err != nil {
		return nil, nil, exitFail, fmt.Errorf("resolving launcher executable: %w", err)
	}
	stubArgs, err := buildStubArgs(policy, 3, nil, argv)
	if err != nil {
		return nil, nil, exitFail, err
	}
	var execArgv []string
	if len(prefixArgs) > 0 {
		execArgv = append([]string{stubArgs[0]}, prefixArgs...)
		execArgv = append(execArgv, stubArgs[1:]...)
	} else {
		execArgv = stubArgs
	}

	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, nil, exitFail, err
	}
	defer outR.Close()
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = outW.Close()
		return nil, nil, exitFail, err
	}
	defer errR.Close()

	devNull, err := os.Open(os.DevNull)
	stdinFD := os.Stdin.Fd()
	if err == nil {
		defer devNull.Close()
		stdinFD = devNull.Fd()
	}

	files := []uintptr{stdinFD, outW.Fd(), errW.Fd(), binaryFile.Fd()}
	pid, err := syscall.ForkExec(stubExe, execArgv, &syscall.ProcAttr{
		Env:   childEnvWithFD(env, ""),
		Files: files,
	})
	_ = outW.Close()
	_ = errW.Close()
	runtime.KeepAlive(binaryFile)
	if err != nil {
		return nil, nil, exitFail, err
	}

	var outBuf, errBuf bytes.Buffer
	var readWG sync.WaitGroup
	readWG.Add(2)
	go func() {
		defer readWG.Done()
		_, _ = io.Copy(&outBuf, io.LimitReader(outR, maxOutput))
	}()
	go func() {
		defer readWG.Done()
		_, _ = io.Copy(&errBuf, io.LimitReader(errR, maxOutput))
	}()

	waitCh := make(chan struct {
		ws  unix.WaitStatus
		err error
	}, 1)
	go func() {
		for {
			var ws unix.WaitStatus
			_, werr := unix.Wait4(pid, &ws, 0, nil)
			if werr == syscall.EINTR {
				continue
			}
			waitCh <- struct {
				ws  unix.WaitStatus
				err error
			}{ws, werr}
			return
		}
	}()

	var res struct {
		ws  unix.WaitStatus
		err error
	}
	select {
	case res = <-waitCh:
	case <-ctx.Done():
		_ = syscall.Kill(pid, syscall.SIGKILL)
		res = <-waitCh
		readWG.Wait()
		return outBuf.Bytes(), errBuf.Bytes(), exitFail, ctx.Err()
	}

	readWG.Wait()
	if res.err != nil {
		return outBuf.Bytes(), errBuf.Bytes(), exitFail, res.err
	}
	code := exitFail
	if res.ws.Exited() {
		code = res.ws.ExitStatus()
	} else if res.ws.Signaled() {
		code = 128 + int(res.ws.Signal())
	}
	return outBuf.Bytes(), errBuf.Bytes(), code, nil
}

// waitRefused keeps the launcher alive with no child serving while exposing
// its status/health socket (unhealthy) and reaping zombies until SIGTERM or
// SIGINT arrives (ADR-0076 Decisions 3, 5, 7, 11).
func waitRefused(log *slog.Logger) int {
	sigCh := make(chan os.Signal, 16)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGCHLD)
	defer signal.Stop(sigCh)

	for {
		sig := <-sigCh
		switch sig {
		case syscall.SIGCHLD:
			for {
				var ws unix.WaitStatus
				wpid, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil)
				if err == syscall.EINTR {
					continue
				}
				if wpid <= 0 || err != nil {
					break
				}
			}
		case syscall.SIGTERM, syscall.SIGINT:
			log.Info("launcher exiting on signal while in refused state", "signal", sig.String())
			return exitOK
		}
	}
}
