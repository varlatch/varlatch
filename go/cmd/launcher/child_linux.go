// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

type childExit struct {
	Code int
	Err  error
}

type managedChildOpts struct {
	Paths              Paths
	BinaryFile         *os.File
	Argv               []string
	Env                []string
	Sandbox            sandboxPolicy
	ExpectedVersion    string
	ExpectedSchema     int64 // 0 means do not require a specific schema version
	RequireReadyChecks bool  // require schema, rootKek, installation checks to pass
	HealthPollInterval time.Duration
	HealthReplyTimeout time.Duration
	Log                *slog.Logger
	Health             *healthServer
	OnSandboxConfirmed func(c sandboxConfirm)
	OnHealth           func(hc launcherchan.HealthCheck, err error)
}

// managedChild is a sandboxed varlatchd child supervised over the v1 private
// channel with an explicit held -> ready -> open -> serving -> stop lifecycle.
// This lets the operation machine perform the single commit write strictly
// between WaitReady and Open (ADR-0076 Decisions 5 & 6).
type managedChild struct {
	pid             int
	expectedVersion string
	expectedSchema  int64
	requireChecks   bool
	healthPoll      time.Duration
	healthTimeout   time.Duration
	log             *slog.Logger
	health          *healthServer
	onHealth        func(launcherchan.HealthCheck, error)

	conn          net.Conn
	writeMu       sync.Mutex
	statusPushCh  chan launcherchan.Status
	readCh        chan chanReadResult
	readerStarted bool
	readerStop    chan struct{}
	readerDone    chan struct{}

	pollMu      sync.Mutex
	pollStarted bool
	pollStop    chan struct{}
	pollDone    chan struct{}

	exitCh   chan childExit
	brokenCh chan error

	mu     sync.Mutex
	exited bool
	exit   childExit
	closed bool
}

func startManagedChild(opts managedChildOpts) (*managedChild, error) {
	if opts.BinaryFile == nil {
		return nil, errors.New("missing binary file descriptor")
	}
	files := []uintptr{os.Stdin.Fd(), os.Stdout.Fd(), os.Stderr.Fd()}
	for i, f := range opts.Paths.Stdio {
		if f != nil {
			files[i] = f.Fd()
		}
	}

	parentConn, childChan, err := newSocketpair()
	if err != nil {
		_ = opts.BinaryFile.Close()
		return nil, err
	}

	stubExe, prefixArgs, err := stubExecutablePath(opts.Paths)
	if err != nil {
		_ = opts.BinaryFile.Close()
		_ = parentConn.Close()
		_ = childChan.Close()
		return nil, fmt.Errorf("resolving launcher executable for sandbox stub: %w", err)
	}
	confirmR, confirmW, err := os.Pipe()
	if err != nil {
		_ = opts.BinaryFile.Close()
		_ = parentConn.Close()
		_ = childChan.Close()
		return nil, fmt.Errorf("creating sandbox confirmation pipe: %w", err)
	}

	// fd 3 = verified binary, fd 4 = sandbox confirmation pipe write end,
	// fd 5 = private channel socketpair end.
	files = append(files, opts.BinaryFile.Fd(), confirmW.Fd(), childChan.Fd())
	execEnv := childEnvWithFD(opts.Env, "5")
	stubArgs, err := buildStubArgs(opts.Sandbox, 3, 4, []int{5}, opts.Argv)
	if err != nil {
		_ = opts.BinaryFile.Close()
		_ = parentConn.Close()
		_ = childChan.Close()
		_ = confirmR.Close()
		_ = confirmW.Close()
		return nil, fmt.Errorf("encoding sandbox stub arguments: %w", err)
	}
	var execArgv []string
	if len(prefixArgs) > 0 {
		execArgv = append([]string{stubArgs[0]}, prefixArgs...)
		execArgv = append(execArgv, stubArgs[1:]...)
	} else {
		execArgv = stubArgs
	}

	childPID, err := syscall.ForkExec(stubExe, execArgv, &syscall.ProcAttr{
		Env:   execEnv,
		Files: files,
	})
	runtime.KeepAlive(opts.BinaryFile)
	runtime.KeepAlive(confirmW)
	runtime.KeepAlive(childChan)
	_ = opts.BinaryFile.Close()
	_ = confirmW.Close()
	_ = childChan.Close()
	if err != nil {
		_ = parentConn.Close()
		_ = confirmR.Close()
		return nil, err
	}

	mc := &managedChild{
		pid:             childPID,
		expectedVersion: opts.ExpectedVersion,
		expectedSchema:  opts.ExpectedSchema,
		requireChecks:   opts.RequireReadyChecks,
		healthPoll:      opts.HealthPollInterval,
		healthTimeout:   opts.HealthReplyTimeout,
		log:             opts.Log,
		health:          opts.Health,
		onHealth:        opts.OnHealth,
		conn:            parentConn,
		statusPushCh:    make(chan launcherchan.Status, 1),
		readCh:          make(chan chanReadResult, 1),
		readerStop:      make(chan struct{}),
		readerDone:      make(chan struct{}),
		exitCh:          make(chan childExit, 1),
		brokenCh:        make(chan error, 1),
	}
	if mc.healthPoll <= 0 {
		mc.healthPoll = defaultHealthPollInterval
	}
	if mc.healthTimeout <= 0 {
		mc.healthTimeout = 3 * time.Second
	}
	if mc.log == nil {
		mc.log = newLogger(io.Discard)
	}

	// Reap this specific child PID in a dedicated waiter goroutine so it never
	// steals exit statuses from concurrent runSandboxedCommand children.
	go func() {
		var ws unix.WaitStatus
		for {
			_, werr := unix.Wait4(childPID, &ws, 0, nil)
			if werr == syscall.EINTR {
				continue
			}
			var res childExit
			if werr != nil {
				res = childExit{Code: exitFail, Err: werr}
			} else if ws.Exited() {
				res = childExit{Code: ws.ExitStatus()}
			} else if ws.Signaled() {
				res = childExit{Code: 128 + int(ws.Signal())}
			} else {
				res = childExit{Code: exitFail}
			}
			mc.mu.Lock()
			mc.exited = true
			mc.exit = res
			mc.mu.Unlock()
			mc.exitCh <- res
			close(mc.exitCh)
			return
		}
	}()

	// Wait for sandbox stub confirmation before returning.
	confirm, cerr := readSandboxConfirm(confirmR, 10*time.Second)
	_ = confirmR.Close()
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
		mc.Stop(2 * time.Second)
		return nil, &sandboxFailureError{abi: confirm.ABI, reason: confirm.Error}
	}
	if opts.OnSandboxConfirmed != nil {
		opts.OnSandboxConfirmed(confirm)
	}

	// Dedicated reader goroutine preserves message frame boundaries.
	mc.readerStarted = true
	go func() {
		defer close(mc.readerDone)
		for {
			msg, rerr := launcherchan.ReadMessage(mc.conn)
			select {
			case mc.readCh <- chanReadResult{msg: msg, err: rerr}:
			case <-mc.readerStop:
				return
			}
			if rerr != nil {
				return
			}
		}
	}()

	return mc, nil
}

func (mc *managedChild) PID() int                 { return mc.pid }
func (mc *managedChild) ExitCh() <-chan childExit { return mc.exitCh }
func (mc *managedChild) BrokenCh() <-chan error   { return mc.brokenCh }

func (mc *managedChild) writeMsg(msg launcherchan.Message, timeout time.Duration) error {
	mc.writeMu.Lock()
	defer mc.writeMu.Unlock()
	_ = mc.conn.SetWriteDeadline(time.Now().Add(timeout))
	err := launcherchan.WriteMessage(mc.conn, msg)
	_ = mc.conn.SetWriteDeadline(time.Time{})
	return err
}

// WaitReady waits for the held child's initial TypeReady report over the
// private channel and validates its version, schema, and health checks.
// It does NOT send TypeOpen; the caller sends Open() after any commit write.
func (mc *managedChild) WaitReady(ctx context.Context) (launcherchan.ReadyReport, error) {
	select {
	case <-ctx.Done():
		return launcherchan.ReadyReport{}, &channelFailureError{
			reason: fmt.Sprintf("server did not report ready over launcher protocol v%d: %v", launcherchan.ProtocolVersion, ctx.Err()),
		}
	case ex := <-mc.exitCh:
		return launcherchan.ReadyReport{}, &channelFailureError{
			reason: fmt.Sprintf("server exited with code %d before sending ready over launcher channel", ex.Code),
		}
	case res := <-mc.readCh:
		if res.err != nil {
			return launcherchan.ReadyReport{}, &channelFailureError{
				reason: fmt.Sprintf("server did not speak launcher protocol v%d during held start: %v", launcherchan.ProtocolVersion, res.err),
			}
		}
		if res.msg.Type != launcherchan.TypeReady || res.msg.Ready == nil {
			return launcherchan.ReadyReport{}, &channelFailureError{
				reason: fmt.Sprintf("server sent %q instead of ready over launcher channel", res.msg.Type),
			}
		}
		rep := *res.msg.Ready
		if !rep.Serving || !rep.Healthy {
			return rep, &channelFailureError{
				reason: fmt.Sprintf("server ready check failed (serving=%v healthy=%v error=%q)", rep.Serving, rep.Healthy, rep.Error),
			}
		}
		if mc.expectedVersion != "" && rep.Version != mc.expectedVersion {
			return rep, &channelFailureError{
				reason: fmt.Sprintf("server reported version %q, expected %q", rep.Version, mc.expectedVersion),
			}
		}
		if mc.expectedSchema > 0 && rep.SchemaVersion != mc.expectedSchema {
			return rep, &channelFailureError{
				reason: fmt.Sprintf("server reported schema %d, expected %d", rep.SchemaVersion, mc.expectedSchema),
			}
		}
		if mc.requireChecks && (!rep.Checks.Schema || !rep.Checks.RootKEK || !rep.Checks.Installation) {
			return rep, &channelFailureError{
				reason: fmt.Sprintf("server readiness checks failed (schema=%v rootKek=%v installation=%v)", rep.Checks.Schema, rep.Checks.RootKEK, rep.Checks.Installation),
			}
		}
		return rep, nil
	}
}

// Open sends TypeOpen over the private channel (carrying launcher-authoritative
// Status and optional UpgradeAudit facts from runtime/record.json) and starts
// periodic health polling and live status pushes in the background.
func (mc *managedChild) Open(audit *launcherchan.UpgradeAudit) error {
	var st *launcherchan.Status
	if mc.health != nil {
		snap := mc.health.current()
		st = &snap
	}
	if err := mc.writeMsg(launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeOpen,
		UpgradeAudit:    audit,
		Status:          st,
	}, 5*time.Second); err != nil {
		return &channelFailureError{reason: fmt.Sprintf("sending open over launcher channel: %v", err)}
	}
	if mc.health != nil {
		mc.health.SetStatusPush(mc.enqueueStatusPush)
	}
	mc.startHealthPolling()
	return nil
}

func (mc *managedChild) enqueueStatusPush(st launcherchan.Status) {
	// Coalesce latest status so a slow child can never block healthServer.
	select {
	case mc.statusPushCh <- st:
	default:
		select {
		case <-mc.statusPushCh:
		default:
		}
		select {
		case mc.statusPushCh <- st:
		default:
		}
	}
}

func (mc *managedChild) startHealthPolling() {
	if mc.health != nil {
		mc.health.SetStatusPush(nil)
	}
	mc.pollMu.Lock()
	if mc.pollStarted {
		mc.pollMu.Unlock()
		return
	}
	mc.pollStarted = true
	mc.pollStop = make(chan struct{})
	mc.pollDone = make(chan struct{})
	mc.pollMu.Unlock()

	go func() {
		defer close(mc.pollDone)
		ticker := time.NewTicker(mc.healthPoll)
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
			if mc.onHealth != nil {
				mc.onHealth(launcherchan.HealthCheck{Healthy: false, Detail: reason}, cause)
			}
			select {
			case mc.brokenCh <- &channelBrokenError{reason: reason, eof: isEOF}:
			default:
			}
		}

		for {
			select {
			case <-mc.pollStop:
				return
			case st := <-mc.statusPushCh:
				snap := st
				_ = mc.writeMsg(launcherchan.Message{
					ProtocolVersion: launcherchan.ProtocolVersion,
					Type:            launcherchan.TypeStatus,
					Status:          &snap,
				}, mc.healthTimeout)
			case <-ticker.C:
				if mc.health != nil {
					snap := mc.health.current()
					_ = mc.writeMsg(launcherchan.Message{
						ProtocolVersion: launcherchan.ProtocolVersion,
						Type:            launcherchan.TypeStatus,
						Status:          &snap,
					}, mc.healthTimeout)
				}
				if pendingHealth > 0 {
					continue
				}
				err := mc.writeMsg(launcherchan.Message{
					ProtocolVersion: launcherchan.ProtocolVersion,
					Type:            launcherchan.TypeHealthReq,
				}, mc.healthTimeout)
				if err != nil {
					select {
					case <-mc.pollStop:
						return
					default:
					}
					failBroken(fmt.Sprintf("writing health request over launcher channel: %v", err), err, false)
					return
				}
				pendingHealth++
				replyTimer = time.NewTimer(mc.healthTimeout)
				replyTimerC = replyTimer.C
			case <-replyTimerC:
				replyTimer = nil
				replyTimerC = nil
				err := fmt.Errorf("health check timed out after %s", mc.healthTimeout)
				if mc.onHealth != nil {
					mc.onHealth(launcherchan.HealthCheck{Healthy: false, Detail: err.Error()}, err)
				}
			case res := <-mc.readCh:
				if res.err != nil {
					select {
					case <-mc.pollStop:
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
					if mc.onHealth != nil {
						mc.onHealth(launcherchan.HealthCheck{Healthy: false, Detail: err.Error()}, err)
					}
					continue
				}
				stopReplyTimer()
				if pendingHealth > 0 {
					pendingHealth--
				}
				if mc.onHealth != nil {
					mc.onHealth(*res.msg.Health, nil)
				}
			}
		}
	}()
}

// Stop sends TypeStop over the private channel and SIGTERM to the child, waits
// up to grace, then sends SIGKILL and waits for the child to exit.
func (mc *managedChild) Stop(grace time.Duration) childExit {
	if mc == nil {
		return childExit{}
	}
	if grace <= 0 {
		grace = defaultStopGrace
	}

	if mc.health != nil {
		mc.health.SetStatusPush(nil)
	}
	mc.pollMu.Lock()
	started := mc.pollStarted
	pollStop := mc.pollStop
	pollDone := mc.pollDone
	mc.pollMu.Unlock()
	if started {
		select {
		case <-pollStop:
		default:
			close(pollStop)
		}
	}

	// Best-effort channel TypeStop before SIGTERM.
	_ = mc.writeMsg(launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeStop,
	}, 500*time.Millisecond)

	mc.mu.Lock()
	alreadyExited := mc.exited
	ex := mc.exit
	mc.mu.Unlock()

	if !alreadyExited {
		_ = syscall.Kill(mc.pid, syscall.SIGTERM)
		timer := time.NewTimer(grace)
		select {
		case res, ok := <-mc.exitCh:
			if ok {
				ex = res
			}
		case <-timer.C:
			mc.log.Warn("child did not exit within stop grace period; sending SIGKILL", "pid", mc.pid, "grace", grace.String())
			_ = syscall.Kill(mc.pid, syscall.SIGKILL)
			if res, ok := <-mc.exitCh; ok {
				ex = res
			}
		}
		timer.Stop()
	}

	mc.closeChannel()
	if started && pollDone != nil {
		<-pollDone
	}
	return ex
}

func (mc *managedChild) closeChannel() {
	mc.mu.Lock()
	if mc.closed {
		mc.mu.Unlock()
		return
	}
	mc.closed = true
	started := mc.readerStarted
	mc.mu.Unlock()

	close(mc.readerStop)
	_ = mc.conn.Close()
	if started {
		<-mc.readerDone
	}
}
