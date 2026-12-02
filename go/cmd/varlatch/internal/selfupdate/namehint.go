// SPDX-License-Identifier: Apache-2.0

package selfupdate

import (
	"path/filepath"
	"strings"
)

// NameHint is a line for after an update from version old to next replaced
// the file at path, when that file's name holds old as a version of its
// own (varlatch-0.54.1, varlatch-v0.54.1, varlatch_0.54.1,
// varlatch-0.54.1-linux-amd64): the name no longer matches what the file
// holds. "" otherwise. It only says so: self-update never renames the file
// or changes a link to it.
func NameHint(path, old, next, goos string) string {
	name := filepath.Base(path)
	// A name that also holds the new version already matches what the file holds.
	if !namesVersion(name, old, goos) || namesVersion(name, next, goos) {
		return ""
	}
	return "The file name " + name + " still names " + old + "; it now holds " + next + ". Rename it if you keep versioned file names (and update any link to it)."
}

// namesVersion is whether name holds version as a token of its own: after
// the start of the name, a "-" or a "_", with an optional "v" before it,
// and ending the name or followed by a release asset's platform suffix
// (-<goos>-amd64, -<goos>-arm64; on Windows with or without .exe).
func namesVersion(name, version, goos string) bool {
	if version == "" {
		return false
	}
	// Only the ASCII ".exe" is compared without regard to case, so the
	// original name is cut by those four bytes whatever else it holds.
	if goos == "windows" && len(name) >= 4 && strings.EqualFold(name[len(name)-4:], ".exe") {
		name = name[:len(name)-4]
	}
	for i := 0; ; {
		at := strings.Index(name[i:], version)
		if at < 0 {
			return false
		}
		at += i
		if tokenStart(name[:at]) && tokenEnd(name[at+len(version):], goos) {
			return true
		}
		i = at + 1
	}
}

func tokenStart(before string) bool {
	before = strings.TrimSuffix(before, "v")
	return before == "" || strings.HasSuffix(before, "-") || strings.HasSuffix(before, "_")
}

func tokenEnd(after, goos string) bool {
	return after == "" || after == "-"+goos+"-amd64" || after == "-"+goos+"-arm64"
}
