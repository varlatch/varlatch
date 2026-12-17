// SPDX-License-Identifier: Apache-2.0

package credseal_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/credseal"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/credseal/credsealtest"
)

// reopen is the box as another process gets it: from the key file alone.
func reopen(t *testing.T, k *credseal.Key) (*credseal.Box, error) {
	t.Helper()
	parsed, err := credseal.ParseKey([]byte(k.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Open()
}

// TestSealedValues: a sealed value opens through the key file, as the same
// thing only, and nowhere else; it never shows what it holds and is not
// JSON.
func TestSealedValues(t *testing.T) {
	credsealtest.Use(t)
	k, box, err := credseal.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal("credential one", []byte("plain-text"))
	if err != nil {
		t.Fatal(err)
	}
	if !credseal.Sealed(sealed) || strings.Contains(sealed, "plain-text") || json.Valid([]byte(sealed)) {
		t.Fatalf("sealed as %q", sealed)
	}
	again, err := reopen(t, k)
	if err != nil {
		t.Fatal(err)
	}
	// A whole file ends with a newline.
	if got, err := again.Open("credential one", sealed+"\n"); err != nil || string(got) != "plain-text" {
		t.Fatalf("got %q, %v", got, err)
	}
	_, other, err := credseal.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, open := range map[string]func() ([]byte, error){
		"as another thing":  func() ([]byte, error) { return box.Open("credential two", sealed) },
		"with another key":  func() ([]byte, error) { return other.Open("credential one", sealed) },
		"cut short":         func() ([]byte, error) { return box.Open("credential one", sealed[:len(sealed)-4]) },
		"nothing in it":     func() ([]byte, error) { return box.Open("credential one", sealed[:strings.Index(sealed, ".")+1]) },
		"a value in plain":  func() ([]byte, error) { return box.Open("credential one", "plain-text") },
		"not the same text": func() ([]byte, error) { return box.Open("credential one", strings.ToUpper(sealed)) },
	} {
		if got, err := open(); !errors.Is(err, credseal.ErrRejected) || got != nil {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}

	// The same files on another computer.
	credsealtest.Use(t)
	if _, err := reopen(t, k); !errors.Is(err, credseal.ErrRejected) {
		t.Errorf("another machine: %v", err)
	}
}

// TestKeyNotUsableNow: a key store that fails is told apart from one that
// rejects the key, and a key is only given once it was proved.
func TestKeyNotUsableNow(t *testing.T) {
	m := credsealtest.Use(t)
	k, _, err := credseal.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if n := m.Unwraps.Load(); n != 1 {
		t.Errorf("a new key was opened %d times, not once, before it was given", n)
	}
	m.Err = errors.New("locked")
	if _, err := reopen(t, k); err == nil || errors.Is(err, credseal.ErrRejected) {
		t.Errorf("a key store that cannot be used now: %v", err)
	}
	if _, _, err := credseal.NewKey(); err == nil {
		t.Error("a key was given that never opened")
	}
	credseal.Machine = nil
	if _, _, err := credseal.NewKey(); !errors.Is(err, credseal.ErrUnsupported) {
		t.Errorf("no key store: %v", err)
	}
	if _, err := reopen(t, k); !errors.Is(err, credseal.ErrRejected) {
		t.Errorf("no key store: %v", err)
	}
}

// TestParseKey: a key file that cannot be read is an error, never "no key".
// One from a newer CLI is not called damaged.
func TestParseKey(t *testing.T) {
	credsealtest.Use(t)
	k, _, err := credseal.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := credseal.ParseKey([]byte(k.Encode())); err != nil || got.ID != k.ID || got.Kind() != "test" {
		t.Errorf("got %+v, %v", got, err)
	}
	for _, text := range []string{"", "{}x", "{}", "null", `{"version":1}`, strings.Replace(k.Encode(), `"key": "`, `"key": "!`, 1)} {
		if _, err := credseal.ParseKey([]byte(text)); !errors.Is(err, credseal.ErrRejected) {
			t.Errorf("%q: %v", text, err)
		}
	}
	if _, err := credseal.ParseKey([]byte(strings.Replace(k.Encode(), `"version": 1`, `"version": 2`, 1))); err == nil || errors.Is(err, credseal.ErrRejected) {
		t.Errorf("a newer version: %v", err)
	}
}
