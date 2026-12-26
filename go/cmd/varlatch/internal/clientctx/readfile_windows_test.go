// SPDX-License-Identifier: Apache-2.0

//go:build windows

package clientctx

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/varlatch/varlatch/go/lib/jsjson"
)

const (
	heldA = "https://a.example"
	heldB = "https://b.example"
)

// hold locks all of path, as another program may: until release, every
// read of it fails. (Opening it without sharing is not enough: a test run
// by an administrator, as in CI, still reads it.)
func hold(t *testing.T, path string) (release func()) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	release = sync.OnceFunc(func() { _ = f.Close() })
	t.Cleanup(release)
	var overlapped windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1<<20, 0, &overlapped); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); !readHeld(err) {
		t.Fatalf("reading the held file: %v", err)
	}
	return release
}

func heldEnv(t *testing.T) (mapEnv, string) {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, "config")
	return mapEnv{"HOME": home, "USERPROFILE": home, "VARLATCH_CONFIG_DIR": dir}, dir
}

func token(value string) jsjson.Object { return jsjson.Object{{Key: "token", Value: value}} }

func pendingEntry(server string) jsjson.Object {
	return jsjson.Object{{Key: "server", Value: server}, {Key: "deviceCode", Value: "code"}}
}

// A file another program holds for a moment is waited for. Read as empty,
// it would look signed out, and the write that follows would drop
// everything else it holds.
func TestHeldFilesAreWaitedFor(t *testing.T) {
	env, dir := heldEnv(t)
	if err := SaveCredential(heldA, token("a"), env); err != nil {
		t.Fatal(err)
	}
	if err := UpdateSettings(env, func(s jsjson.Object) (jsjson.Object, bool, error) { return s.Set("other", "kept"), true, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := SavePendingSignIn(pendingEntry(heldA), env); err != nil {
		t.Fatal(err)
	}
	during := func(file string, do func() error) {
		t.Helper()
		release := hold(t, filepath.Join(dir, file))
		go func() {
			time.Sleep(150 * time.Millisecond)
			release()
		}()
		if err := do(); err != nil {
			t.Fatal(err)
		}
		release()
	}

	during("credentials.json", func() error {
		e, err := LoadCredential(heldA, env)
		if EntryToken(e) != "a" {
			t.Errorf("read while held: %v", e)
		}
		return err
	})
	during("credentials.json", func() error { return SaveCredential(heldB, token("b"), env) })
	if e, err := LoadCredential(heldA, env); err != nil || EntryToken(e) != "a" {
		t.Errorf("the other sign-in is gone: %v %v", e, err)
	}
	during("settings.json", func() error { return SetDefaultServer(heldA, true, env) })
	if s, err := ReadSettings(env); err != nil || s.Value("other") != "kept" {
		t.Errorf("the other setting is gone: %v %v", s, err)
	}
	during("pending-sign-ins.json", func() error { _, err := SavePendingSignIn(pendingEntry(heldB), env); return err })
	if p, err := LoadPendingSignIn(heldA, env); err != nil || p == nil {
		t.Errorf("the other pending sign-in is gone: %v %v", p, err)
	}
}

// Held past the limit: an error that says so, never "signed out".
func TestHeldFilesAreAnError(t *testing.T) {
	was := replaceRetryFor
	replaceRetryFor = 200 * time.Millisecond
	t.Cleanup(func() { replaceRetryFor = was })
	env, dir := heldEnv(t)
	if err := SaveCredential(heldA, token("a"), env); err != nil {
		t.Fatal(err)
	}
	release := hold(t, filepath.Join(dir, "credentials.json"))
	if e, err := LoadCredential(heldA, env); err == nil || !strings.Contains(err.Error(), "another program kept") {
		t.Errorf("read: %v, %v", e, err)
	}
	if err := SaveCredential(heldB, token("b"), env); err == nil || !strings.Contains(err.Error(), "another program kept") {
		t.Errorf("save: %v", err)
	}
	release()

	// Signing out of the default server: all of it or none of it.
	if err := SetDefaultServer(heldA, true, env); err != nil {
		t.Fatal(err)
	}
	release = hold(t, filepath.Join(dir, "settings.json"))
	if _, err := DeleteCredential(heldA, env); err == nil {
		t.Error("deleted without reading the default server")
	}
	release()
	if e, err := LoadCredential(heldA, env); err != nil || EntryToken(e) != "a" {
		t.Errorf("after: %v %v", e, err)
	}
}

// A reader without the lock, while another command replaces the file.
func TestReadsDuringReplaces(t *testing.T) {
	env, _ := heldEnv(t)
	if err := SaveCredential(heldA, token("a"), env); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for range 200 {
			if err := SaveCredential(heldB, token("b"), env); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	reads, missed := 0, 0
	var last error
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
			if missed > 0 {
				t.Errorf("%d of %d reads found no sign-in, the last with %v", missed, reads, last)
			}
			return
		default:
		}
		reads++
		if e, err := LoadCredential(heldA, env); err != nil || EntryToken(e) != "a" {
			missed++
			last = err
		}
		time.Sleep(100 * time.Microsecond)
	}
}
