// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	getConsoleWindow         = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleWindow")
	getProcessWindowStation  = windows.NewLazySystemDLL("user32.dll").NewProc("GetProcessWindowStation")
	getUserObjectInformation = windows.NewLazySystemDLL("user32.dll").NewProc("GetUserObjectInformationW")
)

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
		return sessionShows()
	}
	name := make([]uint16, 64)
	if _, err := windows.GetClassName(window, unsafe.SliceData(name), int32(len(name))); err != nil {
		return false
	}
	return windows.UTF16ToString(name) == "PseudoConsoleWindow"
}

// sessionShows is whether this process's windows are on a desktop someone
// can see: a service's, or those of a scheduled task that runs whether or
// not its user is signed in, are not (.NET's Environment.UserInteractive).
func sessionShows() bool {
	const (
		uoiFlags   = 1 // UOI_FLAGS
		wsfVisible = 1 // WSF_VISIBLE
	)
	var info struct{ inherit, reserved, flags uint32 } // USEROBJECTFLAGS
	station, _, _ := getProcessWindowStation.Call()
	ok, _, _ := getUserObjectInformation.Call(station, uoiFlags, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), 0)
	return ok != 0 && info.flags&wsfVisible != 0
}
