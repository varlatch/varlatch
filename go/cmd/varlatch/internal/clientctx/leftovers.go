// SPDX-License-Identifier: Apache-2.0

package clientctx

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// writePrivateFile writes a whole new copy of a file next to it before the
// rename. A process that dies in between leaves that copy, with the sign-in
// tokens or keys in it, and nothing would ever read or remove it.

// abandonedAfter is how old a temporary file is before it counts as left
// behind. The CLI lock does not cover every writer (pending sign-ins, older
// CLIs), and a live one renames its file within moments.
const abandonedAfter = 10 * time.Minute

// The temporary names writePrivateFile gives the files that hold secrets:
// "." + the file's name + "." + process id + "." + 12 hex digits + ".tmp".
var (
	credentialLeftover = regexp.MustCompile(`^\.(credentials|pending-sign-ins)\.json\.[0-9]+\.[0-9a-f]{12}\.tmp$`)
	renewalLeftover    = regexp.MustCompile(`^\.[0-9a-f]{32}\.(json|key|staged)\.[0-9]+\.[0-9a-f]{12}\.tmp$`)
)

// RenewalFileKey names server's remote renewal files: the first 32 hex
// digits of the SHA-256 of its ServerKey, which is a URL and not a safe
// file name.
func RenewalFileKey(server string) string {
	key, err := ServerKey(server)
	if err != nil {
		// A stored server no URL parser reads (an older CLI's entry): its
		// stored form names it.
		key = StoredServerKey(server)
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])[:32]
}

// RemoteRenewalDir is the remote renewal files' directory (package
// remoterenewal) in the configuration directory.
const RemoteRenewalDir = "remote-renewal"

// removeLeftovers deletes the abandoned temporary files in the
// configuration directory dir. It is best effort: a file it cannot remove
// is tried again the next time the CLI lock is taken, and never stops a
// command.
func removeLeftovers(dir string, now time.Time) {
	removeAbandoned(dir, credentialLeftover, now)
	removeAbandoned(filepath.Join(dir, RemoteRenewalDir), renewalLeftover, now)
}

func removeAbandoned(dir string, name *regexp.Regexp, now time.Time) {
	list, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range list {
		if !e.Type().IsRegular() || !name.MatchString(e.Name()) {
			continue
		}
		if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > abandonedAfter {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}
