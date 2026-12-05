// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package browsers

import (
	"os/exec"
	"syscall"
)

// StartDetached is the real Starter: argv in a session (and so a process
// group) of its own, its standard streams the null device.
func StartDetached(argv, env []string) (<-chan error, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return done, nil
}
