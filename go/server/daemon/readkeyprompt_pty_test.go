// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// TestPromptChild is not a test: it is readSecretLines in a process of its
// own on a pseudo-terminal, for TestReadSecretLinesOnATerminal. Its stop
// for SIGTSTP is a pause that says so, since the kernel discards a real one
// in the test's orphaned process group.
func TestPromptChild(t *testing.T) {
	if os.Getenv("VL_TEST_PROMPT_CHILD") == "" {
		t.Skip("run by TestReadSecretLinesOnATerminal")
	}
	promptStop = func() {
		fmt.Fprintln(os.Stderr, "STOPPED")
		time.Sleep(time.Second)
		fmt.Fprintln(os.Stderr, "RESUMED")
	}
	answers, ok, err := readSecretLines(os.Stderr, "First: ", "Second: ")
	if err != nil || !ok {
		fmt.Fprintf(os.Stderr, "ENDED %t %v\n", ok, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "GOT %d %d\n", len(answers[0]), len(answers[1]))
	os.Exit(0)
}

func TestReadSecretLinesOnATerminal(t *testing.T) {
	type terminal struct {
		master *os.File
		cmd    *exec.Cmd
		out    *bytes.Buffer
		mu     *sync.Mutex
		before unix.Termios
	}
	start := func(t *testing.T) *terminal {
		t.Helper()
		master, tty, err := pty.Open()
		if err != nil {
			t.Skipf("no pseudo-terminal: %v", err)
		}
		t.Cleanup(func() { _ = master.Close(); _ = tty.Close() })
		before, err := unix.IoctlGetTermios(int(master.Fd()), unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestPromptChild$")
		cmd.Env = append(os.Environ(), "VL_TEST_PROMPT_CHILD=1")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		term := &terminal{master: master, cmd: cmd, out: &bytes.Buffer{}, mu: &sync.Mutex{}, before: *before}
		go func() {
			buf := make([]byte, 1024)
			for {
				n, err := master.Read(buf)
				term.mu.Lock()
				term.out.Write(buf[:n])
				term.mu.Unlock()
				if err != nil {
					return
				}
			}
		}()
		return term
	}
	waitFor := func(t *testing.T, term *terminal, text string, n int) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			term.mu.Lock()
			shown := term.out.String()
			term.mu.Unlock()
			if strings.Count(shown, text) >= n {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("the terminal never showed %q (%d times): %q", text, n, term.out.String())
	}
	echo := func(t *testing.T, term *terminal) bool {
		t.Helper()
		tio, err := unix.IoctlGetTermios(int(term.master.Fd()), unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		return tio.Lflag&unix.ECHO != 0
	}
	finish := func(t *testing.T, term *terminal) (syscall.WaitStatus, string) {
		t.Helper()
		done := make(chan struct{})
		go func() { _ = term.cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			_ = term.cmd.Process.Kill()
			t.Fatal("the prompt did not end")
		}
		time.Sleep(100 * time.Millisecond)
		term.mu.Lock()
		defer term.mu.Unlock()
		return term.cmd.ProcessState.Sys().(syscall.WaitStatus), term.out.String()
	}
	restored := func(t *testing.T, term *terminal) {
		t.Helper()
		after, err := unix.IoctlGetTermios(int(term.master.Fd()), unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		if after.Lflag != term.before.Lflag || after.Iflag != term.before.Iflag || after.Oflag != term.before.Oflag {
			t.Errorf("the terminal was not restored: %+v, was %+v", *after, term.before)
		}
	}
	type step func(t *testing.T, term *terminal)
	typed := func(text string) step {
		return func(t *testing.T, term *terminal) {
			if _, err := term.master.Write([]byte(text)); err != nil {
				t.Fatal(err)
			}
		}
	}
	signal := func(sig syscall.Signal) step {
		return func(t *testing.T, term *terminal) {
			time.Sleep(100 * time.Millisecond) // the typed bytes reach it first
			if err := term.cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		name   string
		steps  []step
		signal syscall.Signal // the signal that ends it, 0 for an exit
		shows  string
	}{
		{"both answers", []step{typed("abc-first\r"), func(t *testing.T, term *terminal) { waitFor(t, term, "Second: ", 1) }, typed("defgh-second\r")}, 0, "GOT 9 12"},
		{"SIGINT at the second", []step{typed("abc-first\r"), func(t *testing.T, term *terminal) { waitFor(t, term, "Second: ", 1) }, typed("half"), signal(syscall.SIGINT)}, syscall.SIGINT, ""},
		{"SIGTERM at the first", []step{typed("half"), signal(syscall.SIGTERM)}, syscall.SIGTERM, ""},
		{"SIGHUP at the second", []step{typed("abc-first\r"), func(t *testing.T, term *terminal) { waitFor(t, term, "Second: ", 1) }, signal(syscall.SIGHUP)}, syscall.SIGHUP, ""},
		{"SIGTSTP then SIGCONT", []step{
			typed("abc-first\r"),
			func(t *testing.T, term *terminal) { waitFor(t, term, "Second: ", 1) },
			signal(syscall.SIGTSTP),
			func(t *testing.T, term *terminal) {
				// Stopped: the terminal is the shell's again, echo on.
				waitFor(t, term, "STOPPED", 1)
				if !echo(t, term) {
					t.Error("echo is off while stopped")
				}
				waitFor(t, term, "RESUMED", 1)
				waitFor(t, term, "Second: ", 2) // asked again
				if echo(t, term) {
					t.Error("echo is on once continued")
				}
				// A shell that put echo back on before SIGCONT: off again.
				tio, _ := unix.IoctlGetTermios(int(term.master.Fd()), unix.TCGETS)
				tio.Lflag |= unix.ECHO
				_ = unix.IoctlSetTermios(int(term.master.Fd()), unix.TCSETS, tio)
				if err := term.cmd.Process.Signal(syscall.SIGCONT); err != nil {
					t.Fatal(err)
				}
				deadline := time.Now().Add(5 * time.Second)
				for echo(t, term) && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if echo(t, term) {
					t.Error("echo stayed on after SIGCONT")
				}
			},
			typed("defgh-second\r"),
		}, 0, "GOT 9 12"},
	} {
		t.Run(c.name, func(t *testing.T) {
			term := start(t)
			waitFor(t, term, "First: ", 1)
			if echo(t, term) {
				t.Fatal("echo is on at the first question")
			}
			for _, s := range c.steps {
				s(t, term)
			}
			status, shown := finish(t, term)
			switch {
			case c.signal != 0 && (!status.Signaled() || status.Signal() != c.signal):
				t.Errorf("ended %+v, want by %v: %q", status, c.signal, shown)
			case c.signal == 0 && (status.Signaled() || status.ExitStatus() != 0 || !strings.Contains(shown, c.shows)):
				t.Errorf("ended %+v: %q", status, shown)
			}
			for _, secret := range []string{"abc-first", "defgh-second", "half"} {
				if strings.Contains(shown, secret) {
					t.Errorf("the terminal echoed %q: %q", secret, shown)
				}
			}
			restored(t, term)
		})
	}
}
