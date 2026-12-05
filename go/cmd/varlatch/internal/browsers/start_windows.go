// SPDX-License-Identifier: Apache-2.0

//go:build windows

package browsers

import (
	"errors"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

const (
	createBreakawayFromJob = 0x01000000
	detachedProcess        = 0x00000008
)

// StartDetached is the real Starter: argv created with
// CREATE_BREAKAWAY_FROM_JOB and DETACHED_PROCESS, its standard streams
// the null device, so a desktop app's job object does not end it. When
// the CLI's own job forbids breakaway, the same launch is retried once
// without it (Decision 7).
func StartDetached(argv, env []string) (<-chan error, error) {
	var cmd *exec.Cmd
	err := retryWithoutBreakaway(func(breakaway bool) error {
		cmd = exec.Command(argv[0], argv[1:]...)
		cmd.Env = env
		flags := uint32(detachedProcess)
		if breakaway {
			flags |= createBreakawayFromJob
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: flags}
		return cmd.Start()
	}, func(err error) bool { return errors.Is(err, windows.ERROR_ACCESS_DENIED) })
	if err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return done, nil
}
