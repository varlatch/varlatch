// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package browsers

import (
	"os"
	"path/filepath"
	"testing"
)

// TestReadMacPolicyAnswers: the preferences check's answer is read
// strictly; anything but "forced" or "free", or a failure, cannot tell.
func TestReadMacPolicyAnswers(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		script string
		forced bool
		ok     bool
	}{
		{"echo forced", true, true},
		{"echo free", false, true},
		{"echo", false, false},
		{"echo maybe", false, false},
		{"echo forced; exit 1", false, false},
	} {
		program := filepath.Join(dir, "osascript")
		if err := os.WriteFile(program, []byte("#!/bin/sh\n"+c.script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		forced, err := readMacPolicy(program, "com.google.Chrome")
		if forced != c.forced || (err == nil) != c.ok {
			t.Errorf("%q: %v %v", c.script, forced, err)
		}
	}
	if _, err := readMacPolicy(filepath.Join(dir, "missing"), "com.google.Chrome"); err == nil {
		t.Error("a missing program answered")
	}
}
