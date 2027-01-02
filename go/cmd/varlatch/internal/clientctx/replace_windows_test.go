// SPDX-License-Identifier: Apache-2.0

//go:build windows

package clientctx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// heldTarget writes target and a replacement beside it, and opens target
// as os.Open does (sharing read and write, not delete), as an unlocked
// reader of credentials.json does. Without a retry the replace fails.
func heldTarget(t *testing.T) (target, replacement string, held *os.File) {
	t.Helper()
	dir := t.TempDir()
	target, replacement = filepath.Join(dir, "credentials.json"), filepath.Join(dir, ".credentials.json.tmp")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(replacement, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	held, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Close() })
	if err := os.Rename(replacement, target); err == nil || !replaceHeld(err) {
		t.Fatalf("a plain rename over a file open in another handle: %v, want access denied or a sharing violation", err)
	}
	return target, replacement, held
}

// The replace waits for a reader that closes the file soon.
func TestReplaceFileWaitsForAReader(t *testing.T) {
	target, replacement, held := heldTarget(t)
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = held.Close()
	}()
	if err := ReplaceFile(replacement, target); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "new" {
		t.Fatalf("%q %v", data, err)
	}
}

// A reader that keeps the file open past the limit: a clear error, the
// target unchanged.
func TestReplaceFileGivesUp(t *testing.T) {
	was := replaceRetryFor
	replaceRetryFor = 200 * time.Millisecond
	t.Cleanup(func() { replaceRetryFor = was })
	target, replacement, _ := heldTarget(t)
	start := time.Now()
	err := ReplaceFile(replacement, target)
	if err == nil || !replaceHeld(err) || !strings.Contains(err.Error(), "another program kept") {
		t.Fatalf("%v", err)
	}
	if elapsed := time.Since(start); elapsed < 200*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("gave up after %s", elapsed)
	}
	if data, _ := os.ReadFile(target); string(data) != "old" {
		t.Fatalf("target %q", data)
	}
}

// Saving a credential while another handle reads credentials.json.
func TestSaveCredentialWhileRead(t *testing.T) {
	home := t.TempDir()
	env := mapEnv{"HOME": home, "USERPROFILE": home, "VARLATCH_CONFIG_DIR": filepath.Join(home, "config")}
	if err := SaveCredential("https://a.example", jsjson.Object{{Key: "token", Value: "t1"}}, env); err != nil {
		t.Fatal(err)
	}
	path, err := CredentialsPath(env)
	if err != nil {
		t.Fatal(err)
	}
	held, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = held.Close()
	}()
	if err := SaveCredential("https://a.example", jsjson.Object{{Key: "token", Value: "t2"}}, env); err != nil {
		t.Fatal(err)
	}
	if e, err := LoadCredential("https://a.example", env); err != nil || EntryToken(e) != "t2" {
		t.Fatalf("%v %v", e, err)
	}
}
