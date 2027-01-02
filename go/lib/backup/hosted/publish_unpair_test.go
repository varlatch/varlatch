// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hosted

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// The fallback's temporary file replaced at its name before the link. Moved
// away and replaced, it is still the file pairing wrote: linked by its
// descriptor (Linux), that file is published and what was put at the
// temporary name is left; linked by name, nothing is. Renamed over (the file
// pairing wrote has no name left), nothing is published either way.
func TestTheLinkPublishesTheFileWritten(t *testing.T) {
	useTmpfile = false
	defer func() { useTmpfile, useFdLink, afterTemp = true, true, nil }()
	c := CredentialFile{DeliveryCredential: "vlbd_" + strings.Repeat("0", 43), Endpoint: "https://backup.example.com", InstallationRef: "hbi_slotone", Generation: 1, Pairing: "mine"}
	for _, moved := range []bool{true, false} {
		for _, fd := range []bool{true, false} {
			if fd && !procFdUsable() {
				// Without /proc/self/fd the descriptor link falls back to
				// the name, which the fd=false case covers.
				continue
			}
			useFdLink = fd
			dir := t.TempDir()
			d, err := backup.OpenTrusted(dir)
			if err != nil {
				t.Fatal(err)
			}
			var temp string
			afterTemp = func() error {
				if moved {
					if err := os.Rename(temp, filepath.Join(dir, "moved")); err != nil {
						return err
					}
				}
				planted := filepath.Join(dir, "planted")
				os.WriteFile(planted, []byte("theirs"), 0o600)
				return os.Rename(planted, temp)
			}
			err = InstallCredentialFile(d, "cred.json", c, 0o600, -1, func(tp string, _ backup.FileID) error {
				if tp != "" {
					temp = tp
				}
				return nil
			})
			d.Close()
			if b, _ := os.ReadFile(temp); string(b) != "theirs" {
				t.Fatalf("moved=%v fd=%v: the file at the temporary name was not left: %q", moved, fd, b)
			}
			got, rerr := ReadCredentialFile(filepath.Join(dir, "cred.json"))
			switch {
			case moved && fd && (err != nil || rerr != nil || got.Pairing != "mine"):
				t.Fatalf("moved, by descriptor: %v %v %+v", err, rerr, got)
			case !(moved && fd) && (err == nil || !strings.Contains(err.Error(), "no longer the temporary file") || exists(filepath.Join(dir, "cred.json"))):
				t.Fatalf("moved=%v fd=%v: %v", moved, fd, err)
			}
		}
	}
}

// Unpair stops before anything is detached or
// removed when varlatchd.conf names the destination in another file than
// the record's.
func TestUnpairStopsWhenTheSelectionIsInAnotherFile(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
		t.Fatal(err)
	}
	host.confFile = filepath.Join(host.dir, "elsewhere.json")
	_, err := Unpair(host.dir, host.conf(), "hosted", unpairFake{host}, -1, nil)
	if !errors.Is(err, backup.ErrDetachMismatch) || host.detached != 0 {
		t.Fatalf("%v, detached %d", err, host.detached)
	}
	if e, _ := host.Entry("hosted"); e == nil || len(credentialFiles(t, host.dir)) != 1 || !exists(filepath.Join(host.dir, backup.DetachFile)) {
		t.Fatal("something was removed, or the record is gone")
	}
}

// procFdUsable reports whether this process can link through
// /proc/self/fd (Linux with /proc mounted and readable).
func procFdUsable() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	_, err := os.ReadDir("/proc/self/fd")
	return err == nil
}
