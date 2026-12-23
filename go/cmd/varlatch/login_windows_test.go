// SPDX-License-Identifier: Apache-2.0

package main

import (
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// `varlatch login` with no known server in a console nobody sees: its
// streams are a terminal's (install's TestPS1HiddenConsoleIsNotRedirected
// shows it for the same start), and it still asks nothing.
func TestLoginInAHiddenConsoleAsksNothing(t *testing.T) {
	for name, attr := range map[string]*syscall.SysProcAttr{
		"no window":       {CreationFlags: windows.CREATE_NO_WINDOW},
		"a hidden window": {CreationFlags: windows.CREATE_NEW_CONSOLE, HideWindow: true},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSessionRun(t)
			_, handle, err := syscall.StartProcess(s.exe, []string{s.exe, "login"}, &syscall.ProcAttr{
				Dir: s.dir,
				Env: []string{asCLI + "=1", "VARLATCH_CONFIG_DIR=" + s.config, "VARLATCH_NO_BROWSER=1", "SYSTEMROOT=" + windowsDirectory(t)},
				// No handles: the process opens its own console's.
				Files: []uintptr{0, 0, 0},
				Sys:   attr,
			})
			if err != nil {
				t.Fatal(err)
			}
			process := windows.Handle(handle)
			defer windows.CloseHandle(process)
			if event, err := windows.WaitForSingleObject(process, 60_000); event != windows.WAIT_OBJECT_0 {
				_ = windows.TerminateProcess(process, 1)
				t.Fatalf("login waited for an answer nobody gives (%d, %v)", event, err)
			}
			var code uint32
			if err := windows.GetExitCodeProcess(process, &code); err != nil {
				t.Fatal(err)
			}
			if code != 64 {
				t.Fatalf("exit %d, not 64", code)
			}
		})
	}
}

func windowsDirectory(t *testing.T) string {
	t.Helper()
	dir, err := windows.GetWindowsDirectory()
	if err != nil {
		t.Fatal(err)
	}
	return dir
}
