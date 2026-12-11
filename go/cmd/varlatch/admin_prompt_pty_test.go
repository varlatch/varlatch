// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// `varlatch admin backup verify-remote --ask` on a real pseudo-terminal,
// with a varlatchd built from this tree: varlatchd asks for the read key's
// ID and secret, both shown live through varlatch with nothing typed
// echoed; interrupted at the second question (Ctrl-C on the terminal, or
// SIGTERM sent to varlatch, which passes it on), the terminal is back as
// it was, echo on, once varlatch returns.
func TestAdminVerifyRemoteAskOnATerminal(t *testing.T) {
	if testing.Short() {
		t.Skip("builds varlatchd")
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go tool to build varlatchd")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	build := exec.Command(goTool, "build", "-trimpath", "-o", filepath.Join(bin, "varlatchd"), "github.com/varlatch/varlatch/go/cmd/varlatchd")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build varlatchd: %v\n%s", err, out)
	}
	data := filepath.Join(dir, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	kek := write("root-kek", strings.Repeat("ab", 32)+"\n")
	write("write.json", `{"accessKeyId":"w","secretAccessKey":"w"}`)
	dest := write("destinations.json", `{"offsite":{"endpoint":"http://127.0.0.1:9","region":"us-east-1","bucket":"b","writeCredentialsFile":"write.json"}}`)
	conf := write("varlatchd.conf", fmt.Sprintf("listen = 127.0.0.1:0\ndata_dir = %s\nroot_kek_file = %s\naccess_log = off\nbackup_destinations_file = %s\nbackup_destination = offsite\n", data, kek, dest))
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	echoOn := func(master *os.File) bool {
		t.Helper()
		tio, err := unix.IoctlGetTermios(int(master.Fd()), unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		return tio.Lflag&unix.ECHO != 0
	}
	for _, c := range []struct {
		name      string
		interrupt func(t *testing.T, master *os.File, cmd *exec.Cmd)
		status    int
	}{
		{"ctrl-c on the terminal", func(t *testing.T, master *os.File, _ *exec.Cmd) {
			if _, err := master.Write([]byte{3}); err != nil {
				t.Fatal(err)
			}
		}, 128 + int(syscall.SIGINT)},
		{"SIGTERM to varlatch", func(t *testing.T, _ *os.File, cmd *exec.Cmd) {
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
		}, 128 + int(syscall.SIGTERM)},
	} {
		t.Run(c.name, func(t *testing.T) {
			master, tty, err := pty.Open()
			if err != nil {
				t.Skipf("no pseudo-terminal: %v", err)
			}
			t.Cleanup(func() { _ = master.Close(); _ = tty.Close() })
			before, err := term.GetState(int(master.Fd()))
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(exe, "admin", "backup", "verify-remote", "--ask", "--config", conf)
			cmd.Env = []string{asCLI + "=1", "PATH=" + bin + ":" + os.Getenv("PATH"), "HOME=" + filepath.Join(dir, "home"), "TERM=dumb"}
			cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			out, mu := readMaster(master)
			waitFor(t, out, mu, "Bucket read key ID: ")
			if echoOn(master) {
				t.Error("echo is on at the first question")
			}
			if _, err := master.Write([]byte("typed-key-id\r")); err != nil {
				t.Fatal(err)
			}
			waitFor(t, out, mu, "Bucket read key secret: ")
			// One terminal session: echo stays off between the questions.
			if echoOn(master) {
				t.Error("echo is on at the second question")
			}
			if _, err := master.Write([]byte("typed-secret-half")); err != nil {
				t.Fatal(err)
			}
			typed(t, master, tty)
			c.interrupt(t, master, cmd)
			status, _, shown := finish(t, cmd, out, mu)
			if status != c.status {
				t.Errorf("status %d, want %d; the terminal showed %q", status, c.status, shown)
			}
			if strings.Contains(shown, "typed-") {
				t.Errorf("the terminal echoed what was typed: %q", shown)
			}
			if !echoOn(master) {
				t.Error("echo is still off once varlatch returned")
			}
			restored(t, master, before)
		})
	}
}

// typed waits until the terminal has taken all that was written to master:
// the kernel hands it over later, and what comes after echo is back on is
// echoed. It stops the terminal's output (Ctrl-S), which shows once the
// terminal comes to it, then starts it again (Ctrl-Q).
func typed(t *testing.T, master, tty *os.File) {
	t.Helper()
	for _, c := range []struct {
		key      byte
		writable bool
	}{{19, false}, {17, true}} {
		if _, err := master.Write([]byte{c.key}); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Millisecond) {
			fds := []unix.PollFd{{Fd: int32(tty.Fd()), Events: unix.POLLOUT}}
			if _, err := unix.Poll(fds, 0); err != nil && err != unix.EINTR {
				t.Fatal(err)
			}
			if (fds[0].Revents&unix.POLLOUT != 0) == c.writable {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the terminal did not take key %d", c.key)
			}
		}
	}
}

// readMaster collects what the terminal shows, until it closes.
func readMaster(master *os.File) (*bytes.Buffer, *sync.Mutex) {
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
	return &out, &mu
}
