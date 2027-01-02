// SPDX-License-Identifier: Apache-2.0

package clientctx

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// TestLockRemovesLeftovers: the next locked write removes the whole copies
// a dead process left of every file that holds secrets, and nothing else:
// not a live writer's file, the files themselves, or a name that is not
// writePrivateFile's.
func TestLockRemovesLeftovers(t *testing.T) {
	dir := t.TempDir()
	env := mapEnv{"VARLATCH_CONFIG_DIR": dir}
	if err := os.MkdirAll(filepath.Join(dir, RemoteRenewalDir), 0o700); err != nil {
		t.Fatal(err)
	}
	server := strings.Repeat("0a", 16) // a server's file name
	key := RemoteRenewalDir + "/." + server
	write := func(name string, age time.Duration) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	gone := []string{
		".credentials.json.123.0123456789ab.tmp",
		".pending-sign-ins.json.123.0123456789ab.tmp",
		key + ".json.123.0123456789ab.tmp",
		key + ".key.123.0123456789ab.tmp",
		key + ".staged.123.0123456789ab.tmp",
	}
	for _, name := range gone {
		write(name, time.Hour)
	}
	kept := []string{
		"pending-sign-ins.json",
		RemoteRenewalDir + "/" + server + ".key",
		".credentials.json.tmp",
		".credentials.json.123.0123456789ab.tmp.mine",
		".notes.json.123.0123456789ab.tmp",
	}
	for _, name := range kept {
		write(name, time.Hour)
	}
	live := ".credentials.json.124.0123456789ab.tmp"
	write(live, time.Minute)

	if _, err := CompareAndSwapCredential("https://one.example", "", jsjson.Object{{Key: "token", Value: "t"}}, env); err != nil {
		t.Fatal(err)
	}
	for _, name := range gone {
		if existsSync(filepath.Join(dir, name)) {
			t.Errorf("%s is still there", name)
		}
	}
	for _, name := range append(kept, live) {
		if !existsSync(filepath.Join(dir, name)) {
			t.Errorf("%s is gone", name)
		}
	}
}

// TestLeftoverNames: the names removed are the ones writePrivateFile gives.
func TestLeftoverNames(t *testing.T) {
	server := strings.Repeat("0a", 16)
	for name, pattern := range map[string]*regexp.Regexp{
		"credentials.json":      credentialLeftover,
		"pending-sign-ins.json": credentialLeftover,
		server + ".json":        renewalLeftover,
		server + ".key":         renewalLeftover,
		server + ".staged":      renewalLeftover,
	} {
		temporary, err := temporaryName(filepath.Join(t.TempDir(), name))
		if err != nil {
			t.Fatal(err)
		}
		if base := filepath.Base(temporary); !pattern.MatchString(base) {
			t.Errorf("%s is not recognized", base)
		}
	}
}
