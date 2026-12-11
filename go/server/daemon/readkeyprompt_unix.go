// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux || darwin || freebsd || openbsd || netbsd

package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

// promptStop stops the process once the terminal is restored; the stop may
// land after it returns, so the prompt waits for SIGCONT. It is SIGSTOP: a Go program that once took SIGTSTP
// keeps the runtime's handler for it, so raising SIGTSTP again never stops
// it. Only under job control (jobControlled): nothing would continue a
// job no shell controls, which is why the kernel discards a terminal's
// stop for one.
var promptStop = func() { _ = unix.Kill(os.Getpid(), unix.SIGSTOP) }

// jobControlled is whether this process's group is a job a shell can
// continue: an ancestor outside the group is in the same session (the
// group is not orphaned, as far as its ancestors tell).
func jobControlled() bool {
	pgid := unix.Getpgrp()
	sid, err := unix.Getsid(0)
	if err != nil {
		return false
	}
	pid := os.Getpid()
	for range 64 {
		ppid, ok := parentOf(pid)
		if !ok || ppid <= 1 {
			return false
		}
		ppg, err := unix.Getpgid(ppid)
		if err != nil {
			return false
		}
		if ppg != pgid {
			psid, err := unix.Getsid(ppid)
			return err == nil && psid == sid
		}
		pid = ppid
	}
	return false
}

// errPromptEnded is a prompt ended by end of input before both answers.
var errPromptEnded = errors.New("the prompt ended before both answers were given")

// foreground is whether this process's group is the terminal fd's
// foreground job (one that may set its modes and read it).
func foreground(fd int) bool {
	pgrp, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	return err == nil && pgrp == unix.Getpgrp()
}

// readSecretLines asks each of prompts in turn on the terminal that is
// standard input, with echo off for the whole exchange (one terminal
// session: echo is not turned back on between the questions), and
// returns the answers in slices the caller owns and wipes. false when
// standard input is no terminal.
//
// However it ends the terminal is restored: an answer, end of input, an
// error, or SIGINT, SIGTERM or SIGHUP (restored, then the signal ends the
// process as it would have). SIGTSTP (Ctrl-Z) restores it, discards what
// was typed and not read, and stops the process for real (promptStop),
// when a shell can continue it. Once continued (SIGCONT) in the
// foreground, echo goes off again, what was typed meanwhile is discarded,
// and the question is asked again; continued in the background, it waits,
// touching nothing, until it is brought to the foreground.
func readSecretLines(stderr io.Writer, prompts ...string) ([][]byte, bool, error) {
	fd := int(os.Stdin.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return nil, false, nil
	}
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGTSTP, syscall.SIGCONT)
	defer signal.Stop(sigs)
	restore := func() { _ = unix.IoctlSetTermios(fd, ioctlSetTermios, old) }
	quiet := func() error {
		t, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
		if err != nil {
			return err
		}
		t.Lflag &^= unix.ECHO
		return unix.IoctlSetTermios(fd, ioctlSetTermios, t)
	}
	if err := quiet(); err != nil {
		restore()
		return nil, true, err
	}
	defer restore()
	answers := make([][]byte, 0, len(prompts))
	wipe := func() {
		for _, a := range answers {
			clear(a)
		}
	}
	for _, prompt := range prompts {
		fmt.Fprint(stderr, prompt)
		line := readTerminalLine(fd)
		// stopped: the stop was raised, and SIGCONT has not come yet (the
		// stop lands after the raise returns). waiting: continued in the
		// background, the question not asked again yet.
		stopped, waiting := false, false
		askAgain := func() {
			if !foreground(fd) {
				waiting = true
				return
			}
			waiting = false
			_ = quiet()
			_ = flushInput(fd)
			fmt.Fprint(stderr, prompt)
		}
	wait:
		for {
			select {
			case r := <-line:
				fmt.Fprintln(stderr)
				if r.err != nil {
					wipe()
					return nil, true, r.err
				}
				if r.eof {
					wipe()
					return nil, true, errPromptEnded
				}
				answers = append(answers, r.line)
				break wait
			case sig := <-sigs:
				switch sig {
				case syscall.SIGTSTP:
					restore()
					_ = flushInput(fd)
					fmt.Fprintln(stderr)
					if jobControlled() {
						promptStop()
						stopped = true // asked again on SIGCONT
					} else {
						askAgain()
					}
				case syscall.SIGCONT:
					if stopped || waiting {
						stopped = false
						askAgain()
					} else if foreground(fd) {
						_ = quiet()
					}
				default:
					// A half-typed secret goes no further: not to the shell.
					_ = flushInput(fd)
					restore()
					fmt.Fprintln(stderr)
					wipe()
					signal.Reset(sig)
					_ = unix.Kill(os.Getpid(), sig.(syscall.Signal))
					return nil, true, errors.New("the prompt was interrupted")
				}
			}
		}
	}
	return answers, true, nil
}

type terminalLine struct {
	line []byte
	eof  bool
	err  error
}

// readTerminalLine reads one line from the terminal fd in canonical mode
// (each read returns at most one line), into a slice the caller owns; the
// read buffer is wiped. A line ended by end of input (Ctrl-D after text)
// counts as one; end of input alone is eof.
func readTerminalLine(fd int) <-chan terminalLine {
	out := make(chan terminalLine, 1)
	go func() {
		buf := make([]byte, 4096)
		defer clear(buf)
		for {
			n, err := unix.Read(fd, buf)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) {
				// A descriptor left non-blocking: wait until it reads.
				_, _ = unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, -1)
				continue
			}
			if err != nil {
				out <- terminalLine{err: err}
				return
			}
			if n == 0 {
				out <- terminalLine{eof: true}
				return
			}
			got := bytes.TrimRight(buf[:n], "\r\n")
			out <- terminalLine{line: bytes.Clone(got)}
			return
		}
	}()
	return out
}
