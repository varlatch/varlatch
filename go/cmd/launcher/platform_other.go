// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package main

import (
	"errors"
	"log/slog"
	"net"
	"os"
	"time"
)

var errLinuxOnly = errors.New("launcher is supported on Linux only")

func disableDumps() error                          { return errLinuxOnly }
func openRegularNoFollow(string) (*os.File, error) { return nil, errLinuxOnly }
func acquireSharedOpLock(string) (*os.File, error) { return nil, errLinuxOnly }
func clearCloexec(int) error                       { return errLinuxOnly }
func execVerifiedFD(int, []string, []string) error { return errLinuxOnly }
func abstractHealthSocket() string                 { return "" }
func listenHealthSocket(Paths) (net.Listener, string, error) {
	return nil, "", errLinuxOnly
}
func superviseChild(*os.File, []string, []string, [3]*os.File, time.Duration, *slog.Logger, func(int), func()) (int, error) {
	return exitFail, errLinuxOnly
}
