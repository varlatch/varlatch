// SPDX-License-Identifier: Apache-2.0

//go:build windows

package browsers

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

const breakawayChild = "VARLATCH_TEST_BREAKAWAY_CHILD"

func cmdExe() string {
	if c := os.Getenv("ComSpec"); c != "" {
		return c
	}
	return filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
}

// TestBreakawayRetryUnderAJob: in a process whose job forbids breakaway,
// a process created with CREATE_BREAKAWAY_FROM_JOB is refused, and
// StartDetached's retry without it still starts the launcher. The job is
// the child test process's, so this one stays as it was.
func TestBreakawayRetryUnderAJob(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestBreakawayChild$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), breakawayChild+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
}

// TestBreakawayChild runs only as TestBreakawayRetryUnderAJob's child.
func TestBreakawayChild(t *testing.T) {
	if os.Getenv(breakawayChild) != "1" {
		t.Skip("the child of TestBreakawayRetryUnderAJob")
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		t.Fatal(err)
	}
	// The job (no JOB_OBJECT_LIMIT_BREAKAWAY_OK) refuses breakaway.
	direct := exec.Command(cmdExe(), "/c", "exit", "0")
	direct.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createBreakawayFromJob | detachedProcess}
	if err := direct.Start(); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		if err == nil {
			_ = direct.Wait()
		}
		t.Fatalf("breakaway under a job that forbids it: %v, want access denied", err)
	}
	if !Launch(StartDetached, []string{cmdExe(), "/c", "exit", "0"}, os.Environ(), 10*time.Second) {
		t.Fatal("the retry without breakaway did not open")
	}
	if Launch(StartDetached, []string{cmdExe(), "/c", "exit", "3"}, os.Environ(), 10*time.Second) {
		t.Fatal("a nonzero exit counted as opened")
	}
}
