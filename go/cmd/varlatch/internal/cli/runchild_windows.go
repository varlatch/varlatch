// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// forwardedSignals are what Windows has of inject.ts's FORWARDED_SIGNALS:
// Ctrl-C (os.Interrupt) and a stop.
var forwardedSignals = []os.Signal{os.Interrupt, syscall.SIGTERM}

var interruptingSignals = forwardedSignals

// forwardSignal ends the command, as Node's child.kill does on Windows for
// either signal (TerminateProcess).
func forwardSignal(p *os.Process, _ os.Signal) { _ = p.Kill() }

func exitStatus(state *os.ProcessState) int { return state.ExitCode() }

func ignoreBrokenPipe() func() { return func() {} }

// envNameEqual compares variable names as Windows does: without case.
func envNameEqual(a, b string) bool { return strings.EqualFold(a, b) }

// lookCommand finds the command as libuv does without a shell (decision
// 4): in the working directory, then each directory of PATH, the name as
// it is when it has an extension, then with .com, then with .exe. After
// those, in the same directory, a .cmd or .bat file: npm, npx, pnpm and
// yarn are .cmd files (#637). An npm.cmd that lies in the working directory
// is not on the person's PATH, so a batch file there needs a path
// (.\build.bat).
func lookCommand(name, path string) (string, error) {
	if strings.ContainsAny(name, `/\:`) {
		if found := commandIn("", name, true); found != "" {
			return found, nil
		}
		return "", errNotFound
	}
	if found := commandIn(".", name, false); found != "" {
		return found, nil
	}
	for _, dir := range filepath.SplitList(path) {
		// An empty entry (a stray ";") is the working directory.
		if found := commandIn(dir, name, dir != ""); found != "" {
			return found, nil
		}
	}
	return "", errNotFound
}

// commandIn is the file the name starts in one directory, "" for none.
func commandIn(dir, name string, batch bool) string {
	var tries []string
	if filepath.Ext(name) != "" {
		tries = append(tries, name)
	}
	tries = append(tries, name+".com", name+".exe")
	if batch {
		tries = append(tries, name+".cmd", name+".bat")
	}
	for _, t := range tries {
		if isBatchFile(t) && !batch {
			continue
		}
		candidate := t
		if dir != "" {
			candidate = filepath.Join(dir, t)
		}
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate
		}
	}
	return ""
}

// isBatchFile is by the name Windows would open: it drops the dots and
// spaces a name ends with.
func isBatchFile(name string) bool {
	switch strings.ToLower(filepath.Ext(strings.TrimRight(name, ". "))) {
	case ".bat", ".cmd":
		return true
	}
	return false
}

// prepareCommand makes a batch file run through the system's own cmd.exe,
// with a command line quoted for it (batchCommandLine). The shell is never
// taken from ComSpec, which the run's environment can set.
func prepareCommand(cmd *exec.Cmd) error {
	if !isBatchFile(cmd.Path) {
		return nil
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	file, err := filepath.Abs(cmd.Path)
	if err != nil {
		return err
	}
	shell := filepath.Join(system, "cmd.exe")
	line, err := batchCommandLine(shell, file, cmd.Args[1:])
	if err != nil {
		return err
	}
	cmd.Path = shell
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: line}
	return nil
}

// spawnErrnoName is the error's name as libuv gives it on Windows, for the
// errors starting a command can end with; "" for another (its message is
// then kept).
func spawnErrnoName(errno syscall.Errno) string {
	switch errno {
	case syscall.ERROR_FILE_NOT_FOUND, syscall.ERROR_PATH_NOT_FOUND:
		return "ENOENT"
	case syscall.ERROR_ACCESS_DENIED:
		return "EACCES"
	}
	return ""
}
