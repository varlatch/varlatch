// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var getConsoleWindow = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleWindow")

// consoleShows is whether someone can see this process's console: a program
// started without a window, or with a hidden one, has a console all the
// same, and no redirected stream tells. The window of a pseudoconsole
// (Windows Terminal, ssh, an editor's terminal) may never be visible: there
// the terminal shows it. install.ps1 asks the same.
func consoleShows() bool {
	handle, _, _ := getConsoleWindow.Call()
	window := windows.HWND(handle)
	if window == 0 {
		return false
	}
	if windows.IsWindowVisible(window) {
		return true
	}
	name := make([]uint16, 64)
	if _, err := windows.GetClassName(window, unsafe.SliceData(name), int32(len(name))); err != nil {
		return false
	}
	return windows.UTF16ToString(name) == "PseudoConsoleWindow"
}
