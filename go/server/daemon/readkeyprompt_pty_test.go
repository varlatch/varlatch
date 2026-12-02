// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// TestPromptChild is not a test: it is readSecretLines in a process of its
// own on a pseudo-terminal, for TestReadSecretLinesOnATerminal and
// TestReadSecretLinesStopsOnCtrlZ.
func TestPromptChild(t *testing.T) {
	if os.Getenv("VL_TEST_PROMPT_CHILD") == "" {
		t.Skip("run by TestReadSecretLinesOnATerminal")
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
		// No shell controls this job (its group is orphaned): Ctrl-Z
		// restores and asks again, never stopping a job nothing would
		// continue.
		{"SIGTSTP without job control", []step{typed("abc-first\r"), func(t *testing.T, term *terminal) { waitFor(t, term, "Second: ", 1) },
			signal(syscall.SIGTSTP), func(t *testing.T, term *terminal) { waitFor(t, term, "Second: ", 2) }, typed("defgh-second\r")}, 0, "GOT 9 12"},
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

// TestPromptLeader is not a test: it is a shell's part for
// TestReadSecretLinesStopsOnCtrlZ, the session leader of a pseudo-terminal
// that runs the prompt (TestPromptChild) as a foreground job of its own, so
// a stop is a stop: it waits for the job with WUNTRACED, reports on fd 3
// ("pid", "stopped <signal>", "continued", "exited <status>"), takes the
// terminal back when the job stops, and on a line on fd 4 gives it back
// and continues the job (SIGCONT), as fg does.
func TestPromptLeader(t *testing.T) {
	if os.Getenv("VL_TEST_PROMPT_LEADER") == "" {
		t.Skip("run by TestReadSecretLinesStopsOnCtrlZ")
	}
	report, control := os.NewFile(3, "report"), bufio.NewReader(os.NewFile(4, "control"))
	// Caught, not ignored: an ignored signal stays ignored in the job it
	// starts, whose Ctrl-Z would then never stop it.
	held := make(chan os.Signal, 8)
	signal.Notify(held, syscall.SIGTTOU, syscall.SIGTTIN, syscall.SIGTSTP)
	go func() {
		for range held {
		}
	}()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPromptChild$")
	cmd.Env = append(os.Environ(), "VL_TEST_PROMPT_CHILD=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Foreground: true, Ctty: int(os.Stdin.Fd())}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(report, "failed %v\n", err)
		os.Exit(1)
	}
	pid := cmd.Process.Pid
	fmt.Fprintf(report, "pid %d\n", pid)
	for {
		var ws unix.WaitStatus
		if _, err := unix.Wait4(pid, &ws, unix.WUNTRACED, nil); err != nil {
			fmt.Fprintf(report, "failed %v\n", err)
			os.Exit(1)
		}
		if ws.Stopped() {
			_ = unix.IoctlSetPointerInt(0, unix.TIOCSPGRP, unix.Getpgrp())
			fmt.Fprintf(report, "stopped %d\n", int(ws.StopSignal()))
			if _, err := control.ReadString('\n'); err != nil {
				os.Exit(1)
			}
			_ = unix.IoctlSetPointerInt(0, unix.TIOCSPGRP, pid)
			_ = unix.Kill(-pid, syscall.SIGCONT)
			fmt.Fprintln(report, "continued")
			continue
		}
		fmt.Fprintf(report, "exited %d\n", ws.ExitStatus())
		os.Exit(0)
	}
}

// Ctrl-Z at the second question stops the prompt for real (the kernel
// reports the job stopped), with the terminal restored, echo on, and what
// was typed of the answer discarded; fg continues it in the foreground,
// echo off, the question asked again; a SIGCONT with echo turned back on
// meanwhile turns it off again; the answer is taken, and nothing typed was
// ever shown.
func TestReadSecretLinesStopsOnCtrlZ(t *testing.T) {
	master, tty, err := pty.Open()
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	defer master.Close()
	defer tty.Close()
	before, err := unix.IoctlGetTermios(int(master.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	reportR, reportW, _ := os.Pipe()
	controlR, controlW, _ := os.Pipe()
	defer reportR.Close()
	defer controlW.Close()
	leader := exec.Command(os.Args[0], "-test.run=^TestPromptLeader$")
	leader.Env = append(os.Environ(), "VL_TEST_PROMPT_LEADER=1")
	leader.Stdin, leader.Stdout, leader.Stderr = tty, tty, tty
	leader.ExtraFiles = []*os.File{reportW, controlR}
	leader.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := leader.Start(); err != nil {
		t.Fatal(err)
	}
	reportW.Close()
	controlR.Close()
	defer func() { _ = leader.Process.Kill(); _ = leader.Wait() }()
	reports := make(chan string, 8)
	go func() {
		r := bufio.NewScanner(reportR)
		for r.Scan() {
			reports <- r.Text()
		}
		close(reports)
	}()
	var shownNow func() string
	next := func(prefix string) string {
		t.Helper()
		select {
		case line := <-reports:
			if !strings.HasPrefix(line, prefix) {
				t.Fatalf("the leader said %q, want %q", line, prefix)
			}
			return line
		case <-time.After(20 * time.Second):
			t.Fatalf("the leader never said %q; the terminal showed %q", prefix, shownNow())
		}
		return ""
	}
	var out bytes.Buffer
	var mu sync.Mutex
	go func() {
		buf := make([]byte, 1024)
		for {
			n, err := master.Read(buf)
			mu.Lock()
			out.Write(buf[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	shown := func() string { mu.Lock(); defer mu.Unlock(); return out.String() }
	shownNow = shown
	waitFor := func(text string, n int) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for strings.Count(shown(), text) < n {
			if time.Now().After(deadline) {
				t.Fatalf("the terminal never showed %q (%d times): %q", text, n, shown())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	echo := func() bool {
		tio, err := unix.IoctlGetTermios(int(master.Fd()), unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		return tio.Lflag&unix.ECHO != 0
	}
	var pid int
	if _, err := fmt.Sscanf(next("pid "), "pid %d", &pid); err != nil {
		t.Fatal(err)
	}
	waitFor("First: ", 1)
	if _, err := master.Write([]byte("abc-first\r")); err != nil {
		t.Fatal(err)
	}
	waitFor("Second: ", 1)
	if echo() {
		t.Error("echo is on at the second question")
	}
	if _, err := master.Write([]byte("half-typed")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := master.Write([]byte{0x1a}); err != nil { // Ctrl-Z
		t.Fatal(err)
	}
	if got := next("stopped "); got != fmt.Sprintf("stopped %d", int(syscall.SIGSTOP)) {
		t.Fatalf("the job: %q", got)
	}
	if !echo() {
		t.Errorf("echo is off while the prompt is stopped: %q", shown())
	}
	if _, err := controlW.Write([]byte("fg\n")); err != nil {
		t.Fatal(err)
	}
	next("continued")
	waitFor("Second: ", 2) // asked again
	deadline := time.Now().Add(5 * time.Second)
	for echo() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if echo() {
		t.Error("echo is on once continued in the foreground")
	}
	// Echo turned back on meanwhile (as by a shell): SIGCONT turns it off.
	tio, _ := unix.IoctlGetTermios(int(master.Fd()), unix.TCGETS)
	tio.Lflag |= unix.ECHO
	_ = unix.IoctlSetTermios(int(master.Fd()), unix.TCSETS, tio)
	if err := unix.Kill(pid, syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for echo() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if echo() {
		t.Error("echo stayed on after SIGCONT")
	}
	if _, err := master.Write([]byte("defgh-second\r")); err != nil {
		t.Fatal(err)
	}
	if got := next("exited "); got != "exited 0" {
		t.Fatalf("the prompt: %q; the terminal showed %q", got, shown())
	}
	time.Sleep(100 * time.Millisecond)
	// "half-typed" was discarded at the stop: the answer is the 12 bytes
	// typed after it.
	if !strings.Contains(shown(), "GOT 9 12") {
		t.Errorf("the answers: %q", shown())
	}
	for _, secret := range []string{"abc-first", "half-typed", "defgh-second"} {
		if strings.Contains(shown(), secret) {
			t.Errorf("the terminal echoed %q: %q", secret, shown())
		}
	}
	after, _ := unix.IoctlGetTermios(int(master.Fd()), unix.TCGETS)
	if after.Lflag != before.Lflag {
		t.Errorf("the terminal was not restored: %+v, was %+v", *after, *before)
	}
}
