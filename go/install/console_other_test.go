// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package install

import (
	"os/exec"
	"testing"
)

// onConsole is only used by the Windows end-to-end test.
func onConsole(t *testing.T, _ *exec.Cmd, _ window, _ []typed) (int, string) {
	t.Helper()
	t.Fatal("onConsole needs Windows")
	return 0, ""
}
