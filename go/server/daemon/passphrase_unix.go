// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux || darwin || freebsd || openbsd || netbsd

package daemon

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// readHidden reads one line from the terminal without echoing it, as the
// TypeScript CLI's raw-mode prompt does; false when stdin is not one.
func readHidden(prompt string, stderr io.Writer) (string, bool, error) {
	fd := int(os.Stdin.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return "", false, nil
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &quiet); err != nil {
		return "", true, err
	}
	defer unix.IoctlSetTermios(fd, ioctlSetTermios, old)
	fmt.Fprint(stderr, prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	fmt.Fprintln(stderr)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", true, err
	}
	return strings.TrimRight(line, "\r\n"), true, nil
}

// isInteractiveTerminal reports whether both r and w are connected to a
// terminal device so secrets are never printed to redirected logs or pipes.
func isInteractiveTerminal(r io.Reader, w io.Writer) bool {
	rf, ok := r.(*os.File)
	if !ok {
		return false
	}
	wf, ok := w.(*os.File)
	if !ok {
		return false
	}
	if _, err := unix.IoctlGetTermios(int(rf.Fd()), ioctlGetTermios); err != nil {
		return false
	}
	if _, err := unix.IoctlGetTermios(int(wf.Fd()), ioctlGetTermios); err != nil {
		return false
	}
	return true
}

// isStdinTerminal reports whether r is connected to a terminal device so a
// hidden prompt can disable echo even when stdout is redirected (e.g. --json).
func isStdinTerminal(r io.Reader) bool {
	rf, ok := r.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetTermios(int(rf.Fd()), ioctlGetTermios)
	return err == nil
}
