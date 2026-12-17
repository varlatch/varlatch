// SPDX-License-Identifier: Apache-2.0

package clientctx

import (
	"os"
	"path/filepath"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/jsval"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// The CLI lock (ADR-0074 Decision 5 and Open check 3): every Go writer of
// credentials.json, and of the remote renewal files next to it, holds
// credentials.json.lock in the configuration directory while it reads the
// entry it changes and writes. It is the settings.json.lock pattern
// (ADR-0073 Decision 4): an exclusive flock on Unix, an exclusive
// LockFileEx on the file's first byte on Windows, both released when the
// file is closed or the process ends, so a crash never leaves it held. The
// file is created owner-only and never deleted (deleting a lock file races
// with the next taker). On Windows the lock is on the lock file only:
// credentials.json itself stays readable by readers that take no lock, as
// on Unix. Readers take no lock; writes stay writePrivateFile's atomic,
// durable rename.

// CredentialsLockPath is credentials.json.lock next to credentials.json.
func CredentialsLockPath(env Env) (string, error) { return configFile(env, "credentials.json.lock") }

// lockCredentials takes the CLI lock and gives the function that releases
// it. Inside an agent-safe run with the operator's store nothing is
// locked or written.
func lockCredentials(env Env) (func(), error) {
	blocked, err := operatorStoreBlocked(env)
	if err != nil {
		return nil, err
	}
	if blocked {
		return nil, &ContextError{Message: "This command runs inside agent-safe run " + AgentRunOf(env) + ", which never writes the operator's credential store."}
	}
	path, err := CredentialsLockPath(env)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// Locked is the credential store while the CLI lock is held. Its methods
// are LoadCredential, SaveCredential and DeleteCredential; they must not
// be used once WithCredentialsLock's function returned.
type Locked struct{ env Env }

// Env is the environment the store was locked in.
func (l *Locked) Env() Env { return l.env }

// Load is the stored entry for server, nil when none.
func (l *Locked) Load(server string) (any, error) { return LoadCredential(server, l.env) }

// Save replaces server's entry.
func (l *Locked) Save(server string, entry jsjson.Object) error {
	return SaveCredential(server, entry, l.env)
}

// Delete removes server's entry (and forgets it as the default server).
func (l *Locked) Delete(server string) (bool, error) { return DeleteCredential(server, l.env) }

// Token is server's stored token, "" when there is none.
func (l *Locked) Token(server string) (string, error) {
	entry, err := l.Load(server)
	if err != nil {
		return "", err
	}
	return EntryToken(entry), nil
}

// WithCredentialsLock runs fn with the CLI lock held. fn must not take the
// lock again (it would wait for itself). Temporary files a process that
// died left behind are removed first.
func WithCredentialsLock(env Env, fn func(*Locked) error) error {
	unlock, err := lockCredentials(env)
	if err != nil {
		return err
	}
	defer unlock()
	if dir, err := ConfigDir(env); err == nil {
		removeLeftovers(dir, time.Now())
	}
	return fn(&Locked{env: env})
}

// EntryToken is a stored entry's token as a string, "" for none.
func EntryToken(entry any) string {
	if entry == nil {
		return ""
	}
	v, ok := jsval.Get(entry, "token")
	if s, isString := v.(string); ok && isString {
		return s
	}
	return ""
}

// CompareAndSwapCredential is one locked compare-and-swap of server's
// entry: when the stored token is still expected ("" for no entry), the
// entry becomes next (nil removes it). It reports whether it wrote. A
// writer that lost a race writes nothing (ADR-0074 Decision 5).
func CompareAndSwapCredential(server, expected string, next jsjson.Object, env Env) (bool, error) {
	swapped := false
	err := WithCredentialsLock(env, func(l *Locked) error {
		token, err := l.Token(server)
		if err != nil || token != expected {
			return err
		}
		swapped = true
		if next == nil {
			_, err = l.Delete(server)
			return err
		}
		return l.Save(server, next)
	})
	return swapped, err
}

// WritePrivateFile writes text to path atomically and durably, readable by
// its owner only (writePrivateFile).
func WritePrivateFile(path, text string) error { return writePrivateFile(path, text) }

// RefuseInAgentRun is the pending sign-ins store's refusal inside an
// agent-safe run (ADR-0043 Decision 5), which the remote renewal files
// share (ADR-0074 Decision 1).
func RefuseInAgentRun(env Env) error { return refuseInAgentRun(env) }
