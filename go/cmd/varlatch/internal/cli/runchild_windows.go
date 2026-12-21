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
// it is when it has an extension, then with .com, then with .exe. Only
// when that finds nothing, a .cmd or .bat file: npm, npx, pnpm and yarn are
// .cmd files (#637). A batch file is looked for in the absolute directories
// of PATH alone, so an npm.cmd that lies in a cloned repository never
// replaces the person's own; one in the working directory needs a path
// (.\build.bat).
func lookCommand(name, path string) (string, error) {
	program := []string{".com", ".exe"}
	batch := []string{".cmd", ".bat"}
	if isBatchFile(name) {
		batch = []string{""}
	} else if filepath.Ext(name) != "" {
		program = []string{"", ".com", ".exe"}
	}
	if strings.ContainsAny(name, `/\:`) {
		extensions := append(program, batch...)
		if isBatchFile(name) {
			extensions = []string{"", ".com", ".exe"} // the very file that was named
		}
		if found := commandIn("", name, extensions); found != "" {
			return found, nil
		}
		return "", errNotFound
	}
	dirs := filepath.SplitList(path)
	for _, dir := range append([]string{"."}, dirs...) {
		if found := commandIn(dir, name, program); found != "" {
			return found, nil
		}
	}
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) {
			continue
		}
		if found := commandIn(dir, name, batch); found != "" {
			return found, nil
		}
	}
	return "", errNotFound
}

// commandIn is the file the name starts in one directory with one of these
// extensions, "" for none.
func commandIn(dir, name string, extensions []string) string {
	for _, ext := range extensions {
		candidate := name + ext
		if dir != "" {
			candidate = filepath.Join(dir, candidate)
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
	// cmd.exe opens no script by its extended-length name, and starts in
	// the Windows directory instead of a network folder.
	if rest, ok := strings.CutPrefix(file, `\\?\`); ok {
		if len(rest) < 3 || rest[1] != ':' {
			return errBatchFolder
		}
		file = rest
	}
	if dir, err := os.Getwd(); err != nil || strings.HasPrefix(dir, `\\`) {
		return errBatchFolder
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
