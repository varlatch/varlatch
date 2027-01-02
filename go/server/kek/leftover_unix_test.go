// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package kek

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
)

// TestReadStatusLeftoverFIFODoesNotBlock: a FIFO (no writer) or a symlink
// under root-kek.new's name or a staged copy's is reported, never opened
// blocking or followed: status, and the start-time check that reads it
// (CheckNoOpenRotation), return at once.
func TestReadStatusLeftoverFIFODoesNotBlock(t *testing.T) {
	ctx := context.Background()
	store, k1, _ := openTestStore(t)
	dir := t.TempDir()
	p1 := filepath.Join(dir, "root-kek")
	p2 := filepath.Join(dir, "root-kek-next")
	writeKeyFile(t, p1, k1)
	if err := syscall.Mkfifo(p1+".new", 0o600); err != nil {
		t.Fatal(err)
	}
	staged := StagedPrefix(p1) + "fifo"
	if err := syscall.Mkfifo(staged, 0o600); err != nil {
		t.Fatal(err)
	}
	// A symlinked staged copy pointing at the active key is not followed.
	link := StagedPrefix(p1) + "link"
	if err := os.Symlink(p1, link); err != nil {
		t.Fatal(err)
	}

	type result struct {
		st  Status
		err error
	}
	done := make(chan result, 1)
	go func() {
		st, err := ReadStatus(ctx, store.Reader(), p1, p2, false)
		if err == nil {
			err = CheckNoOpenRotation(ctx, store.Reader(), p1, p2, false)
		}
		done <- result{st, err}
	}()
	var r result
	select {
	case r = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("ReadStatus blocked on a FIFO under a leftover's name")
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	if !r.st.LeftoverNew || r.st.NewVersion != 0 || !strings.Contains(r.st.NewProblem, "named pipe") {
		t.Fatalf("status with a FIFO root-kek.new = %+v, want it reported as a named pipe", r.st)
	}
	problems := map[string]string{}
	for _, c := range r.st.StagedFiles {
		if c.Version != 0 {
			t.Fatalf("staged %s version = %d, want 0 (not read)", c.Path, c.Version)
		}
		problems[c.Path] = c.Problem
	}
	if !strings.Contains(problems[staged], "named pipe") || !strings.Contains(problems[link], "symlink") {
		t.Fatalf("staged problems = %v, want the FIFO and the symlink named", problems)
	}
	if r.st.ActiveKeyFile != p1 {
		t.Fatalf("active key file = %q, want %s", r.st.ActiveKeyFile, p1)
	}

	// A file larger than any key file is not read.
	big := StagedPrefix(p1) + "big"
	if err := os.WriteFile(big, []byte(strings.Repeat("a", MaxKeyFileSize+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if kf := ReadKeyFileNoFollow(big); kf.ReadErr == nil || !strings.Contains(kf.ReadErr.Error(), "larger than any key file") {
		t.Fatalf("oversized file read = %+v, want a size refusal", kf)
	}
	// And a regular key file is read.
	good := filepath.Join(dir, "good")
	k := envelope.GenerateKey()
	writeKeyFile(t, good, k)
	if kf := ReadKeyFileNoFollow(good); kf.ReadErr != nil || kf.ParseErr != nil || string(kf.Key) != string(k) {
		t.Fatalf("regular key file read = %+v", kf)
	}
}
