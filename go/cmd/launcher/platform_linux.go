// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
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
	// O_NONBLOCK: a named pipe with no writer must not stall the launcher
	// (the open returns at once and fstat refuses it); a regular file reads
	// the same either way.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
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
			if rec, _ := readRecord(runtimeDir, ""); rec != nil && rec.Operation != nil {
				return nil, fmt.Errorf("operation %s is in progress (phase %s); retry after it finishes", rec.Operation.ID, rec.Operation.Phase)
			}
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
			return nil, &opLockBusyError{lockPath: lockPath}
		}
		return nil, fmt.Errorf("locking %s: %w", lockPath, err)
	}
	return os.NewFile(uintptr(fd), lockPath), nil
}

// isDefiniteNoServerDialErr reports whether a Unix-socket dial error proves
// that no server is listening (socket absent or connection refused). Any other
// error (timeout, permission denied, resource error) must be treated fail-closed.
func isDefiniteNoServerDialErr(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED)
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
	HealthReplyTimeout  time.Duration
	StopGrace           time.Duration
	Log                 *slog.Logger
	StatusFunc          func() launcherchan.Status
	OnStarted           func(pid int)
	OnSandboxConfirmed  func(c sandboxConfirm)
	OnChannelReady      func(rep launcherchan.ReadyReport)
	OnChannelHealth     func(hc launcherchan.HealthCheck, err error)
	OnChannelFallback   func(reason string)
	OnStopping          func()
}

// channelFailureError is returned when a child in managed (or record-backed)
// mode fails to speak launcher protocol v1 during the initial held start.
type channelFailureError struct {
	reason string
}

func (e *channelFailureError) Error() string { return e.reason }

// channelBrokenError is returned when an established private channel breaks
// unrecoverably during health polling after open, so the launcher terminates
// the child and exits non-zero for Docker to restart it.
type channelBrokenError struct {
	reason string
	eof    bool
}

func (e *channelBrokenError) Error() string { return e.reason }

// sandboxFailureError is returned when the sandbox stub fails to apply
// Landlock when the sandbox is required.
type sandboxFailureError struct {
	abi    int
	reason string
}

func (e *sandboxFailureError) Error() string { return e.reason }

func readSandboxConfirm(r *os.File, timeout time.Duration) (sandboxConfirm, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = r.SetReadDeadline(time.Now().Add(timeout))
	data, err := io.ReadAll(io.LimitReader(r, 4096))
	_ = r.SetReadDeadline(time.Time{})
	if err != nil {
		return sandboxConfirm{}, fmt.Errorf("reading sandbox confirmation from stub: %w", err)
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return sandboxConfirm{}, errors.New("sandbox stub exited before confirming Landlock enforcement")
	}
	var c sandboxConfirm
	if err := json.Unmarshal(data, &c); err != nil {
		return sandboxConfirm{}, fmt.Errorf("decoding sandbox confirmation from stub: %w", err)
	}
	return c, nil
}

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
		confirmR *os.File
		confirmW *os.File
	)
	if opts.UseSandboxStub {
		stubExe, prefixArgs, err := stubExecutablePath(opts.Paths)
		if err != nil {
			return exitFail, fmt.Errorf("resolving launcher executable for sandbox stub: %w", err)
		}
		confirmR, confirmW, err = os.Pipe()
		if err != nil {
			return exitFail, fmt.Errorf("creating sandbox confirmation pipe: %w", err)
		}
		defer func() {
			if confirmR != nil {
				_ = confirmR.Close()
			}
			if confirmW != nil {
				_ = confirmW.Close()
			}
		}()
		// fd 3 = verified binary, fd 4 = sandbox confirmation pipe write end,
		// optional fd 5 = private channel socketpair end.
		files = append(files, opts.BinaryFile.Fd(), confirmW.Fd())
		var keepFDs []int
		if childChan != nil {
			files = append(files, childChan.Fd())
			keepFDs = append(keepFDs, 5)
			execEnv = childEnvWithFD(execEnv, "5")
		} else {
			execEnv = childEnvWithFD(execEnv, "")
		}
		stubArgs, err := buildStubArgs(opts.Sandbox, 3, 4, keepFDs, opts.Argv)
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
		runtime.KeepAlive(confirmW)
		runtime.KeepAlive(childChan)
		return exitFail, err
	}
	// Close parent copies of the verified binary, confirmation pipe write end,
	// and child channel end now that the child has inherited them.
	runtime.KeepAlive(opts.BinaryFile)
	_ = opts.BinaryFile.Close()
	if confirmW != nil {
		runtime.KeepAlive(confirmW)
		_ = confirmW.Close()
		confirmW = nil
	}
	if childChan != nil {
		runtime.KeepAlive(childChan)
		_ = childChan.Close()
		childChan = nil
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

	// Wait for the sandbox stub to confirm it applied Landlock (before execveat)
	// so nothing reports the sandbox as active until enforcement actually ran.
	if confirmR != nil {
		confirm, cerr := readSandboxConfirm(confirmR, 10*time.Second)
		_ = confirmR.Close()
		confirmR = nil
		if cerr != nil {
			confirm = sandboxConfirm{Active: false, Error: cerr.Error()}
		}
		if opts.Sandbox.Required && (!confirm.Active || confirm.ABI < requiredLandlockABI) {
			if confirm.Error == "" {
				confirm.Error = fmt.Sprintf("Landlock ABI %d is below required ABI %d", confirm.ABI, requiredLandlockABI)
			}
			confirm.Active = false
			if opts.OnSandboxConfirmed != nil {
				opts.OnSandboxConfirmed(confirm)
			}
			reap()
			if !childExited {
				_ = syscall.Kill(childPID, syscall.SIGTERM)
				deadline := time.NewTimer(2 * time.Second)
				for !childExited {
					select {
					case sig := <-sigCh:
						if sig == syscall.SIGCHLD {
							reap()
						}
					case <-deadline.C:
						_ = syscall.Kill(childPID, syscall.SIGKILL)
						reap()
						for !childExited {
							var ws unix.WaitStatus
							wpid, werr := unix.Wait4(childPID, &ws, 0, nil)
							if werr == syscall.EINTR {
								continue
							}
							if wpid == childPID {
								childStatus = ws
								childExited = true
							}
							break
						}
					}
				}
				deadline.Stop()
			}
			return exitConfig, &sandboxFailureError{abi: confirm.ABI, reason: confirm.Error}
		}
		if opts.OnSandboxConfirmed != nil {
			opts.OnSandboxConfirmed(confirm)
		}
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

	reap()

	var (
		graceTimer *time.Timer
		graceCh    <-chan time.Time
		eofTimer   *time.Timer
		eofCh      <-chan time.Time
		pendingEOF error
		stopping   bool
		chanErr    error
	)
	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
		if eofTimer != nil {
			eofTimer.Stop()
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
				reap()
				var broken *channelBrokenError
				if errors.As(err, &broken) && broken.eof {
					if childExited {
						// Child exited on its own and closed its socketpair end.
						break
					}
					// Give SIGCHLD a brief moment in case the child just exited
					// cleanly; if it stays alive with a closed channel, stop it.
					pendingEOF = err
					eofTimer = time.NewTimer(100 * time.Millisecond)
					eofCh = eofTimer.C
					break
				}
				chanErr = err
				beginStop(syscall.SIGTERM, "private channel failure: "+err.Error())
			}
		case <-eofCh:
			eofCh = nil
			reap()
			if !childExited && pendingEOF != nil {
				chanErr = pendingEOF
				beginStop(syscall.SIGTERM, "private channel closed while child still running: "+pendingEOF.Error())
			}
		case <-graceCh:
			graceCh = nil
			opts.Log.Warn("child did not exit within stop grace period; sending SIGKILL", "pid", childPID, "grace", opts.StopGrace.String())
			_ = syscall.Kill(childPID, syscall.SIGKILL)
		}
	}

	reap()

	if chanErr != nil {
		var broken *channelBrokenError
		if errors.As(chanErr, &broken) {
			return exitFail, chanErr
		}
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

type chanReadResult struct {
	msg launcherchan.Message
	err error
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
	replyTimeout := opts.HealthReplyTimeout
	if replyTimeout <= 0 {
		replyTimeout = 3 * time.Second
	}

	// Single dedicated reader goroutine so timeouts never interrupt a partial
	// frame read and frame boundaries remain intact across late replies.
	readerStop := make(chan struct{})
	readCh := make(chan chanReadResult, 1)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			msg, err := launcherchan.ReadMessage(conn)
			select {
			case readCh <- chanReadResult{msg: msg, err: err}:
			case <-readerStop:
				return
			case <-stopReq:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() {
		close(readerStop)
		_ = conn.SetReadDeadline(time.Now())
		<-readDone
	}()

	// 1. Wait for initial TypeReady from the held child.
	startTimer := time.NewTimer(startTimeout)
	defer startTimer.Stop()
	startTimerC := startTimer.C

	var (
		readyMsg         launcherchan.Message
		gotReady         bool
		fallbackNotified bool
	)
	for !gotReady {
		select {
		case <-stopReq:
			return
		case <-startTimerC:
			startTimerC = nil
			if opts.RequireChannel {
				failCh <- &channelFailureError{
					reason: fmt.Sprintf("server did not speak launcher protocol v%d during held start: timed out after %s", launcherchan.ProtocolVersion, startTimeout),
				}
				return
			}
			// Pinned mode without a record: keep liveness health, but keep
			// reading the channel so a slow channel-aware child (for example
			// running a rollback-safe schema upgrade) still receives open when
			// its late ready arrives.
			if !fallbackNotified && opts.OnChannelFallback != nil {
				fallbackNotified = true
				opts.OnChannelFallback(fmt.Sprintf("no ready message within %s; keeping liveness health while waiting", startTimeout))
			}
		case res := <-readCh:
			if res.err != nil {
				select {
				case <-stopReq:
					return
				default:
				}
				if !opts.RequireChannel {
					if !fallbackNotified && opts.OnChannelFallback != nil {
						fallbackNotified = true
						opts.OnChannelFallback(res.err.Error())
					}
					return
				}
				failCh <- &channelFailureError{
					reason: fmt.Sprintf("server did not speak launcher protocol v%d during held start: %v", launcherchan.ProtocolVersion, res.err),
				}
				return
			}
			readyMsg = res.msg
			gotReady = true
		}
	}
	startTimer.Stop()

	if readyMsg.Type != launcherchan.TypeReady || readyMsg.Ready == nil {
		if !opts.RequireChannel {
			if !fallbackNotified && opts.OnChannelFallback != nil {
				fallbackNotified = true
				opts.OnChannelFallback(fmt.Sprintf("unexpected initial message %q", readyMsg.Type))
			}
			return
		}
		failCh <- &channelFailureError{
			reason: fmt.Sprintf("server sent %q instead of ready over launcher channel", readyMsg.Type),
		}
		return
	}

	rep := *readyMsg.Ready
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
	var openStatus *launcherchan.Status
	if opts.StatusFunc != nil {
		snap := opts.StatusFunc()
		openStatus = &snap
	}
	err := writeMsg(launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeOpen,
		Status:          openStatus,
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

	var (
		pendingHealth int
		replyTimer    *time.Timer
		replyTimerC   <-chan time.Time
	)
	stopReplyTimer := func() {
		if replyTimer != nil {
			if !replyTimer.Stop() {
				select {
				case <-replyTimer.C:
				default:
				}
			}
			replyTimer = nil
		}
		replyTimerC = nil
	}
	defer stopReplyTimer()

	failBroken := func(reason string, cause error, isEOF bool) {
		if opts.OnChannelHealth != nil {
			opts.OnChannelHealth(launcherchan.HealthCheck{Healthy: false, Detail: reason}, cause)
		}
		select {
		case failCh <- &channelBrokenError{reason: reason, eof: isEOF}:
		default:
		}
	}

	for {
		select {
		case <-stopReq:
			return

		case <-ticker.C:
			if pendingHealth > 0 {
				// Previous health request is still awaiting a reply; avoid
				// pipelining unbounded requests so correlation stays intact.
				continue
			}
			err := writeMsg(launcherchan.Message{
				ProtocolVersion: launcherchan.ProtocolVersion,
				Type:            launcherchan.TypeHealthReq,
			}, replyTimeout)
			if err != nil {
				select {
				case <-stopReq:
					return
				default:
				}
				failBroken(fmt.Sprintf("writing health request over launcher channel: %v", err), err, false)
				return
			}
			pendingHealth++
			replyTimer = time.NewTimer(replyTimeout)
			replyTimerC = replyTimer.C

		case <-replyTimerC:
			replyTimer = nil
			replyTimerC = nil
			err := fmt.Errorf("health check timed out after %s", replyTimeout)
			if opts.OnChannelHealth != nil {
				opts.OnChannelHealth(launcherchan.HealthCheck{Healthy: false, Detail: err.Error()}, err)
			}
			// Keep listening on readCh without touching the socket deadline so
			// frame boundaries remain intact and a late reply can recover
			// health polling cleanly.

		case res := <-readCh:
			if res.err != nil {
				select {
				case <-stopReq:
					return
				default:
				}
				failBroken(fmt.Sprintf("launcher channel read failed during health polling: %v", res.err), res.err, errors.Is(res.err, io.EOF))
				return
			}
			if res.msg.Type != launcherchan.TypeHealthResp || res.msg.Health == nil {
				stopReplyTimer()
				if pendingHealth > 0 {
					pendingHealth--
				}
				err := fmt.Errorf("unexpected launcher channel message %q during health polling", res.msg.Type)
				if opts.OnChannelHealth != nil {
					opts.OnChannelHealth(launcherchan.HealthCheck{Healthy: false, Detail: err.Error()}, err)
				}
				continue
			}
			stopReplyTimer()
			if pendingHealth > 0 {
				pendingHealth--
			}
			if opts.OnChannelHealth != nil {
				opts.OnChannelHealth(*res.msg.Health, nil)
			}
		}
	}
}

// runSandboxedCommand executes a verified binary fd through the sandbox stub
// with bounded stdout/stderr capture and a timeout (used for e.g. ADOPT=seed's
// `admin schema status --json`).
func runSandboxedCommand(ctx context.Context, paths Paths, binaryFile *os.File, argv, env []string, policy sandboxPolicy, maxOutput int64) (stdout, stderr []byte, exitCode int, err error) {
	return runSandboxedCommandWithStdin(ctx, paths, binaryFile, argv, env, policy, nil, maxOutput)
}

// runSandboxedCommandWithStdin executes a verified binary fd through the
// sandbox stub, optionally feeding stdinData to standard input (used for the
// installed varlatch's `__upgrade-data` data ops).
func runSandboxedCommandWithStdin(ctx context.Context, paths Paths, binaryFile *os.File, argv, env []string, policy sandboxPolicy, stdinData []byte, maxOutput int64) (stdout, stderr []byte, exitCode int, err error) {
	stubExe, prefixArgs, err := stubExecutablePath(paths)
	if err != nil {
		return nil, nil, exitFail, fmt.Errorf("resolving launcher executable: %w", err)
	}
	stubArgs, err := buildStubArgs(policy, 3, -1, nil, argv)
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

	var (
		stdinFD uintptr
		inR     *os.File
		inW     *os.File
		devNull *os.File
	)
	if len(stdinData) > 0 {
		inR, inW, err = os.Pipe()
		if err != nil {
			_ = outW.Close()
			_ = errW.Close()
			return nil, nil, exitFail, err
		}
		stdinFD = inR.Fd()
	} else {
		devNull, err = os.Open(os.DevNull)
		stdinFD = os.Stdin.Fd()
		if err == nil {
			defer devNull.Close()
			stdinFD = devNull.Fd()
		}
	}

	files := []uintptr{stdinFD, outW.Fd(), errW.Fd(), binaryFile.Fd()}
	pid, err := syscall.ForkExec(stubExe, execArgv, &syscall.ProcAttr{
		Env:   childEnvWithFD(env, ""),
		Files: files,
	})
	_ = outW.Close()
	_ = errW.Close()
	if inR != nil {
		_ = inR.Close()
	}
	runtime.KeepAlive(binaryFile)
	if err != nil {
		if inW != nil {
			_ = inW.Close()
		}
		return nil, nil, exitFail, err
	}
	if inW != nil {
		go func() {
			_, _ = inW.Write(stdinData)
			_ = inW.Close()
		}()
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

// killAllOtherProcesses enforces ADR-0076 Decision 6 step 7: from PID 1,
// kill(-1, SIGKILL) reaches every other process in the container namespace
// (varlatchd, docker exec shells, shims) and reaps until no child is left.
// Outside PID 1 (unit tests), it signals only childPID (never kill(-1)) and
// honors Paths.KillOtherProcesses if injected.
func killAllOtherProcesses(paths Paths, childPID int) error {
	if paths.KillOtherProcesses != nil {
		return paths.KillOtherProcesses(childPID)
	}
	if os.Getpid() == 1 {
		if err := unix.Kill(-1, unix.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("kill(-1, SIGKILL): %w", err)
		}
		for {
			var ws unix.WaitStatus
			wpid, err := unix.Wait4(-1, &ws, 0, nil)
			if err == syscall.EINTR {
				continue
			}
			if errors.Is(err, syscall.ECHILD) || wpid <= 0 {
				break
			}
		}
		return nil
	}
	if childPID > 0 {
		_ = unix.Kill(childPID, unix.SIGKILL)
		for {
			var ws unix.WaitStatus
			wpid, err := unix.Wait4(childPID, &ws, 0, nil)
			if err == syscall.EINTR {
				continue
			}
			if wpid == childPID || err != nil {
				break
			}
		}
	}
	return nil
}

// abruptCrash terminates the process immediately without running defers or
// flushing buffers, simulating SIGKILL even when running as Linux PID 1
// (where kill(1, SIGKILL) is ignored by the kernel).
func abruptCrash() {
	unix.Exit(137)
}
