// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package main

import (
	"context"
	"log/slog"
	"os"
	"time"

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
	ExpectedSchema     int64
	RequireReadyChecks bool
	HealthPollInterval time.Duration
	HealthReplyTimeout time.Duration
	Log                *slog.Logger
	OnSandboxConfirmed func(c sandboxConfirm)
	OnHealth           func(hc launcherchan.HealthCheck, err error)
}

type managedChild struct{}

func startManagedChild(managedChildOpts) (*managedChild, error)            { return nil, errLinuxOnly }
func (*managedChild) PID() int                                            { return 0 }
func (*managedChild) ExitCh() <-chan childExit                            { return nil }
func (*managedChild) BrokenCh() <-chan error                              { return nil }
func (*managedChild) WaitReady(context.Context) (launcherchan.ReadyReport, error) {
	return launcherchan.ReadyReport{}, errLinuxOnly
}
func (*managedChild) Open() error                 { return errLinuxOnly }
func (*managedChild) Stop(time.Duration) childExit { return childExit{Code: exitFail, Err: errLinuxOnly} }
func (*managedChild) closeChannel()               {}
