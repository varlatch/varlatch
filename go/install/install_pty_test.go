// SPDX-License-Identifier: Apache-2.0

//go:build linux

package install

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
)

// install.sh on a real pseudo-terminal: a first install asks for the server
// and signs in, and nothing else is ever asked. What must not ask runs with
// a terminal too, on which nobody answers: a question there would hang, and
// fails the test after a minute.

// terminal is how a run's streams are laid out; the zero value has all three
// on the terminal.
type terminal struct {
	piped  bool // the script on standard input, as curl ... | sh has it
	stdin  io.Reader
	stdout io.Writer
}

const ctrlC = "\x03"

func onTerminal(t *testing.T, how terminal, answers []typed, r *release, args []string, env ...string) run {
	t.Helper()
	cmd, res := installCommand(t, r, true, args, env...)
	if how.piped {
		// cat's pipe ends where the script does, as curl's. The shell the
		// line is typed in lives on after a Ctrl-C.
		cmd.Args = append([]string{"sh", "-c", `trap : INT; f=$1; shift; cat "$f" | sh -s -- "$@"`, "sh", cmd.Args[1]}, args...)
	}
	master, tty, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	if how.stdin != nil {
		cmd.Stdin = how.stdin
	}
	if how.stdout != nil {
		cmd.Stdout = how.stdout
	}
	// The terminal is the session's own, so /dev/tty opens it whatever the
	// streams are: standard error is always it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 2}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = tty.Close()
	hung := time.AfterFunc(time.Minute, func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
	var shown strings.Builder
	from := 0
	buf := make([]byte, 4096)
	for {
		n, err := master.Read(buf)
		shown.Write(buf[:n])
		for len(answers) > 0 {
			i := strings.Index(shown.String()[from:], answers[0].after)
			if i < 0 {
				break
			}
			from += i + len(answers[0].after)
			if _, err := master.WriteString(answers[0].keys); err != nil {
				t.Fatal(err)
			}
			if answers[0].keys == ctrlC {
				// dash runs a trap between commands: a Ctrl-C after the
				// question is printed and before read waits is only
				// remembered, and read waits all the same. A person presses
				// it again; so does this, until the terminal is closed.
				go func() {
					for range time.Tick(3 * time.Second) {
						if _, err := master.WriteString(ctrlC); err != nil {
							return
						}
					}
				}()
			}
			answers = answers[1:]
		}
		if err != nil {
			// Linux: EIO once nothing has the terminal open.
			if !errors.Is(err, io.EOF) && !errors.Is(err, syscall.EIO) {
				t.Fatal(err)
			}
			break
		}
	}
	_ = cmd.Wait()
	res.code, res.out = cmd.ProcessState.ExitCode(), strings.ReplaceAll(shown.String(), "\r\n", "\n")
	if !hung.Stop() {
		t.Fatalf("the run waited for an answer nobody gives:\n%s", res.out)
	}
	if len(answers) > 0 {
		t.Fatalf("never asked %q (exit %d):\n%s", answers[0].after, res.code, res.out)
	}
	return res
}

// logins are the stub's login calls.
func logins(t *testing.T, res run) string {
	t.Helper()
	log, _ := os.ReadFile(res.stubLog)
	var calls []string
	for _, line := range strings.Split(string(log), "\n") {
		if strings.HasPrefix(line, "login") {
			calls = append(calls, line)
		}
	}
	return strings.Join(calls, "\n")
}

func TestInstallAsksAndSignsIn(t *testing.T) {
	for name, how := range map[string]terminal{"from a file": {}, "curl | sh": {piped: true}} {
		t.Run(name, func(t *testing.T) {
			res := onTerminal(t, how, []typed{
				{addressAsked, "vault\r"},
				{"That does not work: give an address such as", ""},
				{addressAsked, "http://vault.example.com\r"},
				{addressAsked, "https://user@vault.example.com\r"},
				{addressAsked, "https://vault.example.com/enroll\r"},
				{addressAsked, " Vault.example.com/ \r"},
			}, newRelease(), nil)
			if res.code != 0 || !strings.Contains(res.out, "stub: logged in") || strings.Contains(res.out, "Next:") {
				t.Fatalf("exit %d:\n%s", res.code, res.out)
			}
			if got := logins(t, res); got != "login --server https://vault.example.com" {
				t.Fatalf("signed in with %q", got)
			}
			emptyTmp(t, res)
		})
	}
}

func TestInstallTakesTheseAddresses(t *testing.T) {
	for given, want := range map[string]string{
		"vault.example.com:8443":     "https://vault.example.com:8443",
		"https://vault":              "https://vault",
		"http://localhost:8686":      "http://localhost:8686",
		"HTTPS://Vault.Example.com/": "https://vault.example.com",
	} {
		res := onTerminal(t, terminal{}, []typed{{addressAsked, given + "\r"}}, newRelease(), nil)
		if got := logins(t, res); res.code != 0 || got != "login --server "+want {
			t.Errorf("%s: exit %d, signed in with %q", given, res.code, got)
		}
	}
}

// Skipped, failed or stopped with Ctrl-C, the install is done: exit 0, and
// the next step said once.
func TestInstallWithoutTheSignIn(t *testing.T) {
	const nextTyped = "Next: varlatch login --server https://vault.example.com"
	for name, c := range map[string]struct {
		answers []typed
		env     []string
		next    string
		logins  string
	}{
		"an empty answer":        {answers: []typed{{addressAsked, "\r"}}, next: nextUnknown},
		"Ctrl-D":                 {answers: []typed{{addressAsked, "\x04"}}, next: nextUnknown},
		"Ctrl-C at the question": {answers: []typed{{addressAsked, ctrlC}}, next: nextUnknown},
		"a sign-in that fails": {answers: []typed{{addressAsked, "vault.example.com\r"}}, env: []string{"STUB_LOGIN=fail"},
			next: nextTyped, logins: "login --server https://vault.example.com"},
		"Ctrl-C during the sign-in": {answers: []typed{{addressAsked, "vault.example.com\r"}, {"stub: waiting", ctrlC}}, env: []string{"STUB_LOGIN=wait"},
			next: nextTyped, logins: "login --server https://vault.example.com"},
	} {
		for form, how := range map[string]terminal{"from a file": {}, "curl | sh": {piped: true}} {
			t.Run(name+", "+form, func(t *testing.T) {
				res := onTerminal(t, how, c.answers, newRelease(), nil, c.env...)
				if res.code != 0 || strings.Count(res.out, "Next:") != 1 || !strings.HasSuffix(res.out, c.next+"\n") {
					t.Fatalf("exit %d:\n%s", res.code, res.out)
				}
				if got := logins(t, res); got != c.logins {
					t.Fatalf("signed in with %q", got)
				}
				if installed(t, filepath.Join(res.dir, "varlatch")) == nil {
					t.Fatal("varlatch is not installed")
				}
				emptyTmp(t, res)
			})
		}
	}
}

// A copy an installation serves offers that installation, and asks for no
// address.
func TestInstallFromAnInstallationOffersIt(t *testing.T) {
	for keys, signsIn := range map[string]bool{"\r": true, "y\r": true, "n\r": false} {
		r := newRelease()
		r.servedOnly = true
		res := onTerminal(t, terminal{piped: true}, []typed{{" now? [Y/n] ", keys}}, r, nil, "ORIGIN=server")
		if res.code != 0 || !strings.Contains(res.out, "Sign in to https://127.0.0.1:") || strings.Contains(res.out, addressAsked) {
			t.Fatalf("%q: exit %d:\n%s", keys, res.code, res.out)
		}
		if got := strings.HasPrefix(logins(t, res), "login --server https://127.0.0.1:"); got != signsIn {
			t.Errorf("%q: signed in %v:\n%s", keys, got, res.out)
		}
		if strings.Contains(res.out, "Next: varlatch login --server https://127.0.0.1:") == signsIn {
			t.Errorf("%q: the next step:\n%s", keys, res.out)
		}
	}
}

// Nothing is asked of a run nobody attends, or one that is no first
// install, although each has a terminal: it ends as it did before there was
// a question.
func TestInstallAsksNothing(t *testing.T) {
	older := t.TempDir()
	if err := os.WriteFile(filepath.Join(older, "varlatch"), []byte("#!/bin/sh\necho older\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var captured strings.Builder
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	for name, c := range map[string]struct {
		how  terminal
		args []string
		env  []string
		home bool // over an older varlatch in place
	}{
		"--no-login":                     {args: []string{"--no-login"}},
		"--no-login, piped":              {how: terminal{piped: true}, args: []string{"--no-login"}},
		"its output captured":            {how: terminal{stdout: &captured}},
		"its output captured, piped":     {how: terminal{piped: true, stdout: &captured}},
		"its input from /dev/null":       {how: terminal{stdin: null}},
		"its input fed by a program":     {how: terminal{stdin: strings.NewReader("yes\n")}},
		"a CI job with a terminal":       {env: []string{"CI=true"}},
		"a coding agent with a terminal": {env: []string{"CODEX_THREAD_ID=t1"}},
		"VARLATCH_ASSISTED":              {env: []string{"VARLATCH_ASSISTED=1"}},
		"a server is known":              {env: []string{`STUB_SERVER="https://vault.example.com"`}},
		"a varlatch elsewhere on PATH":   {env: []string{"PATH_FIRST=" + older}},
	} {
		t.Run(name, func(t *testing.T) {
			captured.Reset()
			res := onTerminal(t, c.how, nil, newRelease(), c.args, c.env...)
			out := res.out + captured.String()
			if res.code != 0 || !strings.HasSuffix(out, nextUnknown+"\n") || strings.Contains(out, addressAsked) || logins(t, res) != "" {
				t.Fatalf("exit %d:\n%s", res.code, out)
			}
		})
	}
	t.Run("an update, as the menu bar app runs it", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "varlatch"), []byte("#!/bin/sh\necho older\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Installed varlatch " + version, "already installed"} {
			res := onTerminal(t, terminal{piped: true}, nil, newRelease(), []string{"--version", version, "--dir", dir})
			if res.code != 0 || !strings.Contains(res.out, want) || !strings.HasSuffix(res.out, nextUnknown+"\n") {
				t.Fatalf("exit %d:\n%s", res.code, res.out)
			}
		}
	})
	t.Run("no terminal at all", func(t *testing.T) {
		cmd, res := installCommand(t, newRelease(), true, nil)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		cmd.Stdin = strings.NewReader("vault.example.com\n")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.HasSuffix(string(out), nextUnknown+"\n") || logins(t, res) != "" {
			t.Fatalf("%v:\n%s", err, out)
		}
	})
}

// VARLATCH_ASSISTED=0 says a person runs it, whatever agent started the
// shell, as varlatch reads it.
func TestInstallAsksAPersonInAnAgentsShell(t *testing.T) {
	res := onTerminal(t, terminal{}, []typed{{addressAsked, "\r"}}, newRelease(), nil, "CLAUDECODE=1", "VARLATCH_ASSISTED=0")
	if res.code != 0 {
		t.Fatalf("exit %d:\n%s", res.code, res.out)
	}
}

// Under every POSIX shell found, the script on standard input asks.
func TestInstallAsksUnderEveryShell(t *testing.T) {
	for name, shell := range shells(t) {
		t.Run(name, func(t *testing.T) {
			link := t.TempDir()
			real, err := exec.LookPath(shell)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, filepath.Join(link, "sh")); err != nil {
				t.Fatal(err)
			}
			res := onTerminal(t, terminal{piped: true}, []typed{{addressAsked, "vault.example.com\r"}}, newRelease(), nil, "PATH_FIRST="+link)
			if res.code != 0 || !strings.Contains(res.out, "stub: logged in") {
				t.Fatalf("exit %d:\n%s", res.code, res.out)
			}
		})
	}
}
