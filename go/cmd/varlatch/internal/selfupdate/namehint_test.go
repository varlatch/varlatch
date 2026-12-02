// SPDX-License-Identifier: Apache-2.0

package selfupdate_test

import (
	"path/filepath"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/selfupdate"
)

// A file whose name still says the old version gets a hint after the
// update; a plain name, or a near miss, gets none.
func TestNameHint(t *testing.T) {
	for _, c := range []struct {
		name, goos string
		hint       bool
	}{
		{"varlatch-0.54.1", "linux", true},
		{"varlatch-v0.54.1", "linux", true},
		{"varlatch_0.54.1", "darwin", true},
		{"0.54.1", "linux", true},
		{"v0.54.1", "linux", true},
		{"varlatch-0.54.1-linux-amd64", "linux", true},
		{"varlatch-0.54.1-darwin-arm64", "darwin", true},
		{"varlatch-0.54.1.exe", "windows", true},
		{"varlatch-0.54.1-windows-amd64.EXE", "windows", true},
		{"varlatch", "linux", false},
		{"varlatch.exe", "windows", false},
		{"varlatch-latest", "linux", false},
		{"varlatch-0.54.10", "linux", false},
		{"varlatch-10.54.1", "linux", false},
		{"varlatch-0.54.1.2", "linux", false},
		{"varlatch-0.54.1-rc.1", "linux", false},
		{"varlatch-0.54.1+build", "linux", false},
		{"varlatch-0.54.1.bin", "linux", false},
		{"varlatch-0.54.1backup", "linux", false},
		{"backup0.54.1", "linux", false},
		{"varlatchv0.54.1", "linux", false},
		{"varlatch-vv0.54.1", "linux", false},
		{"varlatch.0.54.1", "linux", false},
		{"varlatch-0.54.1-linux-arm64x", "linux", false},
		{"varlatch-0.54.1-linux-386", "linux", false},
		{"varlatch-0.54.1-darwin-arm64", "linux", false},
		{"varlatch-0.54.1.exe", "linux", false},
		{"varlatch-0.53.0", "linux", false},
		// Multi-byte characters whose lower case is longer must not shift the cut.
		{"\u023a\u023a\u023a\u023a\u023a-0.54.1.exe", "windows", true},
		{"\u023a\u023a\u023a\u023a\u023a-0.54.1", "windows", true},
	} {
		got := selfupdate.NameHint(filepath.Join("bin", c.name), "0.54.1", "0.55.0", c.goos)
		want := ""
		if c.hint {
			want = "The file name " + c.name + " still names 0.54.1; it now holds 0.55.0. Rename it if you keep versioned file names (and update any link to it)."
		}
		if got != want {
			t.Errorf("%s on %s: %q, want %q", c.name, c.goos, got, want)
		}
	}
	if got := selfupdate.NameHint("varlatch-0.50.0-rc.1", "0.50.0-rc.1", "0.50.0-rc.2", "linux"); got == "" {
		t.Error("a prerelease's name: no hint")
	}
}

// A name that also holds the new release as a version of its own already
// matches the file: no hint, even when the old version is part of it.
func TestNameHintSkipsANameOfTheNewRelease(t *testing.T) {
	if got := selfupdate.NameHint(filepath.Join("bin", "varlatch-0.55.0-0.54.1"), "0.54.1", "0.55.0-0.54.1", "linux"); got != "" {
		t.Errorf("hint for a name of the new release: %q", got)
	}
}
