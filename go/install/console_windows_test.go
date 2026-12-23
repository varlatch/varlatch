// SPDX-License-Identifier: Apache-2.0

package install

import (
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// swHide is ShowWindow's SW_HIDE.
const swHide = 0

var (
	// The screen a pseudoconsole describes: a run of blanks is a cursor
	// movement, everything else that is no text is left out.
	cursorForward = regexp.MustCompile(`\x1b\[(\d*)C`)
	controls      = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[=>]`)
)

func screenText(raw string) string {
	raw = cursorForward.ReplaceAllStringFunc(raw, func(m string) string {
		n, err := strconv.Atoi(cursorForward.FindStringSubmatch(m)[1])
		if err != nil {
			n = 1
		}
		return strings.Repeat(" ", n)
	})
	return controls.ReplaceAllString(raw, "")
}

// onConsole runs cmd attached to a console, with no stream redirected, types
// each answer once the text before it shows, and returns the exit code and
// what a pseudoconsole showed. A run that has not ended after two minutes
// waits for an answer nobody gives.
func onConsole(t *testing.T, cmd *exec.Cmd, w window, answers []typed) (int, string) {
	t.Helper()
	args := cmd.Args
	if !w.nonInteractive {
		args = slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == "-NonInteractive" })
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	if err != nil {
		t.Fatal(err)
	}
	// The null handles are what has the process open its console's own,
	// rather than take over this test's.
	si := &windows.StartupInfoEx{StartupInfo: windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfoEx{})), Flags: windows.STARTF_USESTDHANDLES}}
	flags := uint32(windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT)
	attributes, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		t.Fatal(err)
	}
	defer attributes.Delete()
	si.ProcThreadAttributeList = attributes.List()

	var pseudo windows.Handle
	var keys, screen *os.File
	switch {
	case w.none:
		flags |= windows.CREATE_NO_WINDOW
	case w.hidden:
		flags |= windows.CREATE_NEW_CONSOLE
		si.Flags |= windows.STARTF_USESHOWWINDOW
		si.ShowWindow = swHide
	default:
		keysRead, keysWrite, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		screenRead, screenWrite, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		// Wide enough that nothing wraps.
		if err := windows.CreatePseudoConsole(windows.Coord{X: 500, Y: 50}, windows.Handle(keysRead.Fd()), windows.Handle(screenWrite.Fd()), 0, &pseudo); err != nil {
			t.Fatal(err)
		}
		_, _ = keysRead.Close(), screenWrite.Close()
		keys, screen = keysWrite, screenRead
		defer keys.Close()
		defer screen.Close()
		// The attribute's value is the handle itself.
		if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, *(*unsafe.Pointer)(unsafe.Pointer(&pseudo)), unsafe.Sizeof(pseudo)); err != nil {
			t.Fatal(err)
		}
	}

	var pi windows.ProcessInformation
	env := environmentBlock(cmd.Env)
	if err := windows.CreateProcess(nil, line, nil, nil, false, flags, &env[0], nil, &si.StartupInfo, &pi); err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(pi.Process)
	_ = windows.CloseHandle(pi.Thread)
	ended := make(chan bool, 1)
	go func() {
		event, _ := windows.WaitForSingleObject(pi.Process, uint32((2 * time.Minute).Milliseconds()))
		if event != windows.WAIT_OBJECT_0 {
			_ = windows.TerminateProcess(pi.Process, 1)
		}
		if pseudo != 0 {
			windows.ClosePseudoConsole(pseudo) // ends the reads below
		}
		ended <- event == windows.WAIT_OBJECT_0
	}()

	raw, from := "", 0
	if screen != nil {
		buf := make([]byte, 4096)
		for {
			n, err := screen.Read(buf)
			raw += string(buf[:n])
			for text := screenText(raw); len(answers) > 0; {
				// A blank at the end may be a cursor movement still to come.
				after := strings.TrimRight(answers[0].after, " ")
				i := strings.Index(text[min(from, len(text)):], after)
				if i < 0 {
					break
				}
				from += i + len(after)
				if _, err := keys.WriteString(answers[0].keys); err != nil {
					t.Fatal(err)
				}
				answers = answers[1:]
			}
			if err != nil {
				break
			}
		}
	}
	shown := screenText(raw)
	if !<-ended {
		t.Fatalf("the run waited for an answer nobody gives:\n%s", shown)
	}
	if len(answers) > 0 {
		t.Fatalf("never showed %q:\n%s", answers[0].after, shown)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(pi.Process, &code); err != nil {
		t.Fatal(err)
	}
	return int(code), shown
}

// environmentBlock is env as CreateProcess takes it: the last of several
// entries for a name.
func environmentBlock(env []string) []uint16 {
	last := map[string]string{}
	for _, e := range env {
		name, _, _ := strings.Cut(e[1:], "=") // "=C:=C:\..." names a drive's directory
		last[strings.ToUpper(e[:1]+name)] = e
	}
	var block []uint16
	for _, name := range slices.Sorted(maps.Keys(last)) {
		block = append(append(block, utf16.Encode([]rune(last[name]))...), 0)
	}
	return append(block, 0)
}

// A console without a window, and one whose window is hidden, redirect no
// stream: only the window tells that nobody sees a question.
func TestPS1HiddenConsoleIsNotRedirected(t *testing.T) {
	for name, w := range map[string]window{"no window": {none: true}, "a hidden window": {hidden: true}} {
		t.Run(name, func(t *testing.T) {
			file := t.TempDir() + `\redirected`
			cmd := exec.Command("powershell", "-NoProfile", "-Command",
				"[IO.File]::WriteAllText('"+file+"', ('{0} {1}' -f [Console]::IsInputRedirected, [Console]::IsOutputRedirected))")
			cmd.Env = os.Environ()
			if code, _ := onConsole(t, cmd, w, nil); code != 0 {
				t.Fatalf("exit %d", code)
			}
			if got, _ := os.ReadFile(file); string(got) != "False False" {
				t.Fatalf("redirected: %q", got)
			}
		})
	}
}
