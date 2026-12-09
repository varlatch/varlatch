// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

var errLinuxOnly = errors.New("launcher is supported on Linux only")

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

type channelFailureError struct {
	reason string
}

func (e *channelFailureError) Error() string { return e.reason }

type channelBrokenError struct {
	reason string
	eof    bool
}

func (e *channelBrokenError) Error() string { return e.reason }

type sandboxFailureError struct {
	abi    int
	reason string
}

func (e *sandboxFailureError) Error() string { return e.reason }

func disableDumps() error                             { return errLinuxOnly }
func openRegularNoFollow(string) (*os.File, error)    { return nil, errLinuxOnly }
func acquireSharedOpLock(string) (*os.File, error)    { return nil, errLinuxOnly }
func acquireExclusiveOpLock(string) (*os.File, error) { return nil, errLinuxOnly }
func isDefiniteNoServerDialErr(error) bool            { return false }
func clearCloexec(int) error                          { return errLinuxOnly }
func execVerifiedFD(int, []string, []string) error    { return errLinuxOnly }
func abstractHealthSocket() string                    { return "" }
func listenHealthSocket(Paths) (net.Listener, string, error) {
	return nil, "", errLinuxOnly
}
func superviseChild(superviseOpts) (int, error) { return exitFail, errLinuxOnly }
func runSandboxedCommand(context.Context, Paths, *os.File, []string, []string, sandboxPolicy, int64) ([]byte, []byte, int, error) {
	return nil, nil, exitFail, errLinuxOnly
}
func runSandboxedCommandWithStdin(context.Context, Paths, *os.File, []string, []string, sandboxPolicy, []byte, int64) ([]byte, []byte, int, error) {
	return nil, nil, exitFail, errLinuxOnly
}
func killAllOtherProcesses(Paths, int) error { return errLinuxOnly }
func abruptCrash()                           { os.Exit(137) }
func waitRefused(*slog.Logger) int           { return exitFail }
