// SPDX-License-Identifier: Apache-2.0

package clientctx

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/credseal"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/credseal/credsealtest"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

const (
	protectedA = "https://a.example"
	protectedB = "https://b.example"
)

// protectedDir is a configuration directory with two sign-ins, remote
// renewal files for the first and a pending sign-in, all holding "secret".
func protectedDir(t *testing.T) (mapEnv, string) {
	t.Helper()
	dir := t.TempDir()
	env := mapEnv{"VARLATCH_CONFIG_DIR": dir}
	for _, server := range []string{protectedA, protectedB} {
		if err := SaveCredential(server, jsjson.Object{{Key: "token", Value: "secret " + server}, {Key: "name", Value: "laptop"}}, env); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, RemoteRenewalDir), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range renewalFilesOf(protectedA) {
		if err := writePrivateFile(filepath.Join(dir, RemoteRenewalDir, name), `{"secret":"`+filepath.Ext(name)+`"}`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := SavePendingSignIn(jsjson.Object{{Key: "server", Value: protectedA}, {Key: "deviceCode", Value: "secret code"}}, env); err != nil {
		t.Fatal(err)
	}
	return env, dir
}

// contents are the files of the directory, without the lock and the key.
func contents(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(path, ".lock") || d.Name() == "credential-protection.json" {
			return err
		}
		data, err := os.ReadFile(path)
		rel, _ := filepath.Rel(dir, path)
		out[filepath.ToSlash(rel)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// secrets reads every secret as the commands do.
func secrets(env Env, dir string) (map[string]string, error) {
	out := map[string]string{}
	for _, server := range []string{protectedA, protectedB} {
		entry, err := LoadCredential(server, env)
		if err != nil {
			return nil, err
		}
		out[server] = EntryToken(entry)
	}
	for _, name := range renewalFilesOf(protectedA) {
		data, err := ReadSecretFile(env, filepath.Join(dir, RemoteRenewalDir, name))
		if err != nil {
			return nil, err
		}
		out[name] = string(data)
	}
	pending, err := LoadPendingSignIn(protectedA, env)
	if err != nil {
		return nil, err
	}
	out["pending"], _ = pending.Value("deviceCode").(string)
	return out, nil
}

func mustSecrets(t *testing.T, env Env, dir string) map[string]string {
	t.Helper()
	out, err := secrets(env, dir)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func state(t *testing.T, env Env) string {
	t.Helper()
	p, err := ReadProtection(env)
	if err != nil {
		t.Fatal(err)
	}
	if p == nil {
		return "off"
	}
	return p.State
}

// noSealedNextToPlain: a server's entry is never sealed while one of its
// remote renewal files is in plain.
func noSealedNextToPlain(t *testing.T, env Env, dir string) {
	t.Helper()
	entry, err := LoadEntry(protectedA, env)
	if err != nil {
		t.Fatal(err)
	}
	if _, sealed := sealedToken(entry); !sealed {
		return
	}
	for _, name := range renewalFilesOf(protectedA) {
		data, err := os.ReadFile(filepath.Join(dir, RemoteRenewalDir, name))
		if err == nil && !credseal.Sealed(string(data)) {
			t.Errorf("the entry is sealed next to %s in plain", filepath.Ext(name))
		}
	}
}

var errStopped = errors.New("stopped (test)")

// stopAfter makes the process "die" after n durable steps.
func stopAfter(t *testing.T, n int) {
	t.Helper()
	protectStep = func() error {
		if n--; n < 0 {
			return errStopped
		}
		return nil
	}
	t.Cleanup(func() { protectStep = func() error { return nil } })
}

func runOn() { protectStep = func() error { return nil } }

// TestProtection: turned on, no file holds a secret in plain and
// everything reads as before, also for a sign-in stored since; turned off,
// the files are byte for byte what they were.
func TestProtection(t *testing.T) {
	credsealtest.Use(t)
	env, dir := protectedDir(t)
	before, want := contents(t, dir), mustSecrets(t, env, dir)
	if err := EnableProtection(env); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		for name, text := range contents(t, dir) {
			if strings.Contains(text, "secret") {
				t.Errorf("%s holds a secret in plain: %s", name, text)
			}
		}
		if got := mustSecrets(t, env, dir); !maps.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
		if s := state(t, env); s != ProtectionOn {
			t.Errorf("state %s", s)
		}
	}
	check()
	// What a sealed entry shows without its key.
	if entry, _ := LoadEntry(protectedA, env); entry.(jsjson.Object).Value("name") != "laptop" || EntryToken(entry) != "" {
		t.Errorf("listed as %v", entry)
	}
	// Writes while it is on.
	if ok, err := CompareAndSwapCredential(protectedB, want[protectedB], jsjson.Object{{Key: "token", Value: "secret next"}, {Key: "name", Value: "laptop"}}, env); err != nil || !ok {
		t.Fatal(ok, err)
	}
	want[protectedB] = "secret next"
	check()
	if ok, err := CompareAndSwapCredential(protectedB, "secret next", jsjson.Object{{Key: "token", Value: "secret " + protectedB}, {Key: "name", Value: "laptop"}}, env); err != nil || !ok {
		t.Fatal(ok, err)
	}
	want[protectedB] = "secret " + protectedB
	if was, err := DisableProtection(env); err != nil || !was {
		t.Fatal(was, err)
	}
	if got := contents(t, dir); !maps.Equal(got, before) {
		t.Errorf("after turning it off: %v, want %v", got, before)
	}
	if s := state(t, env); s != "off" {
		t.Errorf("state %s", s)
	}
	if was, err := DisableProtection(env); err != nil || was {
		t.Errorf("a second time: %v, %v", was, err)
	}
}

// TestProtectionInterrupted stops turning it on, and off, after every
// durable step: everything still reads, a sign-in can still be stored, the
// state is never reported as done, and running the command again finishes.
func TestProtectionInterrupted(t *testing.T) {
	for _, c := range []struct {
		name, done string
		run        func(Env) error
		on         bool
	}{
		{"on", ProtectionOn, EnableProtection, false},
		{"off", "off", func(env Env) error { _, err := DisableProtection(env); return err }, true},
	} {
		steps := 0
		for finished := false; !finished; steps++ {
			t.Run(fmt.Sprintf("%s/%d", c.name, steps), func(t *testing.T) {
				credsealtest.Use(t)
				env, dir := protectedDir(t)
				want := mustSecrets(t, env, dir)
				if c.on {
					if err := EnableProtection(env); err != nil {
						t.Fatal(err)
					}
				}
				stopAfter(t, steps)
				err := c.run(env)
				runOn()
				if finished = err == nil; finished {
					return
				}
				if !errors.Is(err, errStopped) {
					t.Fatal(err)
				}
				if got := mustSecrets(t, env, dir); !maps.Equal(got, want) {
					t.Fatalf("got %v, want %v", got, want)
				}
				noSealedNextToPlain(t, env, dir)
				// Done is only reported when it is.
				inPlain := 0
				files := contents(t, dir)
				for _, text := range files {
					if strings.Contains(text, "secret") {
						inPlain++
					}
				}
				switch s := state(t, env); {
				case s == ProtectionOn && inPlain > 0, s == "off" && inPlain < len(files), s == ProtectionUnavailable:
					t.Errorf("reported as %s with %d of %d files in plain", s, inPlain, len(files))
				}
				// A sign-in in this state.
				if _, err := CompareAndSwapCredential(protectedA, want[protectedA], jsjson.Object{{Key: "token", Value: "secret new"}}, env); err != nil {
					t.Fatal(err)
				}
				want[protectedA] = "secret new"
				noSealedNextToPlain(t, env, dir)
				if err := c.run(env); err != nil {
					t.Fatal(err)
				}
				if got := mustSecrets(t, env, dir); !maps.Equal(got, want) {
					t.Errorf("finished: got %v, want %v", got, want)
				}
				if s := state(t, env); s != c.done {
					t.Errorf("finished as %s", s)
				}
			})
			if t.Failed() {
				return
			}
		}
		// The key file, the four other files and credentials.json.
		if steps < 6 {
			t.Errorf("%s: only %d steps were stopped", c.name, steps)
		}
	}
}

// TestProtectionUnavailable: a key that cannot be used now, a damaged or
// missing key file and another machine are errors, told apart, and never
// "no token"; nothing is written in plain and no file changes.
func TestProtectionUnavailable(t *testing.T) {
	for name, c := range map[string]struct {
		never bool
		spoil func(m *credsealtest.Machine, key string) error
	}{
		"not now":         {false, func(m *credsealtest.Machine, _ string) error { m.Err = errors.New("locked"); return nil }},
		"another machine": {true, func(*credsealtest.Machine, string) error { credsealtest.Use(t); return nil }},
		"no key store":    {true, func(*credsealtest.Machine, string) error { credseal.Machine = nil; return nil }},
		"key missing":     {true, func(_ *credsealtest.Machine, key string) error { return os.Remove(key) }},
		"key damaged":     {true, func(_ *credsealtest.Machine, key string) error { return os.WriteFile(key, nil, 0o600) }},
		"key unreadable": {false, func(_ *credsealtest.Machine, key string) error {
			return errors.Join(os.Remove(key), os.Mkdir(key, 0o700))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			m := credsealtest.Use(t)
			env, dir := protectedDir(t)
			if err := EnableProtection(env); err != nil {
				t.Fatal(err)
			}
			// Another process, which opened nothing yet.
			opened.box = nil
			if err := c.spoil(m, filepath.Join(dir, "credential-protection.json")); err != nil {
				t.Fatal(err)
			}
			before := contents(t, dir)
			entry := jsjson.Object{{Key: "token", Value: "secret"}}
			for what, do := range map[string]func() error{
				"load":         func() error { _, err := LoadCredential(protectedA, env); return err },
				"load pending": func() error { _, err := LoadPendingSignIn(protectedA, env); return err },
				"load file": func() error {
					_, err := ReadSecretFile(env, filepath.Join(dir, RemoteRenewalDir, renewalFilesOf(protectedA)[0]))
					return err
				},
				"swap":  func() error { _, err := CompareAndSwapCredential(protectedA, "", entry, env); return err },
				"store": func() error { return SaveCredential("https://new.example", entry, env) },
				"save pending": func() error {
					_, err := SavePendingSignIn(jsjson.Object{{Key: "server", Value: protectedB}}, env)
					return err
				},
				"check": func() error { return CheckProtection(env) },
				"on":    func() error { return EnableProtection(env) },
				"off":   func() error { _, err := DisableProtection(env); return err },
			} {
				var p *ProtectionError
				if err := do(); !errors.As(err, &p) || p.Never != c.never {
					t.Errorf("%s: %v", what, err)
				}
			}
			if got := contents(t, dir); !maps.Equal(got, before) {
				t.Errorf("the files changed: %v, were %v", got, before)
			}
			if s := state(t, env); s != ProtectionUnavailable {
				t.Errorf("state %s", s)
			}
			if servers, err := StoredServers(env); err != nil || len(servers) != 2 {
				t.Errorf("listed %v, %v", servers, err)
			}
		})
	}
}

// TestProtectionOlderWriter: an older CLI's plain entry is read and
// reported, and the next write of that server's entry seals its remote
// renewal files first.
func TestProtectionOlderWriter(t *testing.T) {
	credsealtest.Use(t)
	env, dir := protectedDir(t)
	plain := contents(t, dir)
	if err := EnableProtection(env); err != nil {
		t.Fatal(err)
	}
	for name, text := range plain {
		if strings.HasPrefix(name, RemoteRenewalDir) || name == "credentials.json" {
			if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if s := state(t, env); s != ProtectionIncomplete {
		t.Errorf("state %s", s)
	}
	if _, err := CompareAndSwapCredential(protectedA, "secret "+protectedA, jsjson.Object{{Key: "token", Value: "secret new"}}, env); err != nil {
		t.Fatal(err)
	}
	if entry, _ := LoadEntry(protectedA, env); EntryToken(entry) != "" {
		t.Error("stored in plain")
	}
	noSealedNextToPlain(t, env, dir)
	if err := EnableProtection(env); err != nil {
		t.Fatal(err)
	}
	if s := state(t, env); s != ProtectionOn {
		t.Errorf("state %s", s)
	}
}

// TestProtectionLeftoverInPlain: a copy a killed command just left, too new
// to be removed, keeps the state from reading as on.
func TestProtectionLeftoverInPlain(t *testing.T) {
	credsealtest.Use(t)
	env, dir := protectedDir(t)
	if err := EnableProtection(env); err != nil {
		t.Fatal(err)
	}
	leftover := filepath.Join(dir, ".credentials.json.1.0123456789ab.tmp")
	if err := os.WriteFile(leftover, []byte(`{"servers":{"x":{"token":"secret"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := state(t, env); s != ProtectionIncomplete {
		t.Errorf("state %s", s)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(leftover, old, old); err != nil {
		t.Fatal(err)
	}
	if err := EnableProtection(env); err != nil {
		t.Fatal(err)
	}
	if s := state(t, env); s != ProtectionOn {
		t.Errorf("state %s", s)
	}
}

// TestResetProtection: on another machine it removes what that one cannot
// open, keeps and seals what is in plain, and can be stopped anywhere and
// run again. It refuses while everything opens, and when the key may only
// be unusable for now.
func TestResetProtection(t *testing.T) {
	for steps, finished := 0, false; !finished; steps++ {
		t.Run(fmt.Sprint(steps), func(t *testing.T) {
			m := credsealtest.Use(t)
			env, dir := protectedDir(t)
			if _, err := ResetProtection(env, true); !errors.Is(err, ErrProtectionOff) {
				t.Errorf("off: %v", err)
			}
			if err := EnableProtection(env); err != nil {
				t.Fatal(err)
			}
			if _, err := ResetProtection(env, true); !errors.Is(err, ErrProtectionWorks) {
				t.Errorf("the key works: %v", err)
			}
			opened.box = nil
			m.Err = errors.New("locked")
			before := contents(t, dir)
			if _, err := ResetProtection(env, false); err == nil || isNever(err) {
				t.Errorf("not now: %v", err)
			}
			credsealtest.Use(t).Err = errors.New("no new key")
			if _, err := ResetProtection(env, true); err == nil {
				t.Error("reset without a new key")
			}
			if got := contents(t, dir); !maps.Equal(got, before) {
				t.Errorf("a refused reset changed the files")
			}

			credsealtest.Use(t)
			// An older CLI signed in to one server since.
			if err := func() error {
				file, _ := readCredentialsFile(env)
				o := file.(jsjson.Object)
				servers := o.Value("servers").(jsjson.Object)
				return writeCredentialsFile(o.Set("servers", servers.Set(protectedB, jsjson.Object{{Key: "token", Value: "secret plain"}})), env)
			}(); err != nil {
				t.Fatal(err)
			}
			stopAfter(t, steps)
			removed, err := ResetProtection(env, false)
			runOn()
			if finished = err == nil; finished {
				if !slices.Equal(removed, []string{protectedA}) {
					t.Errorf("removed %v", removed)
				}
			} else {
				if !errors.Is(err, errStopped) {
					t.Fatal(err)
				}
				// Once the new key is written, enable finishes it too.
				if _, err := ResetProtection(env, false); errors.Is(err, ErrProtectionWorks) {
					err = EnableProtection(env)
					if err != nil {
						t.Fatal(err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
			}
			if entry, err := LoadCredential(protectedA, env); err != nil || entry != nil {
				t.Errorf("the removed entry: %v, %v", entry, err)
			}
			if entry, err := LoadCredential(protectedB, env); err != nil || EntryToken(entry) != "secret plain" {
				t.Errorf("the plain entry: %v, %v", entry, err)
			}
			if s := state(t, env); s != ProtectionOn {
				t.Errorf("state %s", s)
			}
			for name, text := range contents(t, dir) {
				if strings.Contains(text, "secret") {
					t.Errorf("%s holds a secret in plain", name)
				}
			}
		})
		if t.Failed() {
			return
		}
	}
}

// TestResetOneDamagedValue: while the key works, reset removes only what
// does not open, so nothing can keep protection from being turned off.
func TestResetOneDamagedValue(t *testing.T) {
	credsealtest.Use(t)
	env, dir := protectedDir(t)
	if err := EnableProtection(env); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(dir, RemoteRenewalDir, renewalFilesOf(protectedA)[0])
	data, _ := os.ReadFile(journal)
	if err := os.WriteFile(journal, data[:len(data)-8], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DisableProtection(env); !isNever(err) {
		t.Errorf("off: %v", err)
	}
	if removed, err := ResetProtection(env, false); err != nil || len(removed) != 0 {
		t.Errorf("reset: %v, %v", removed, err)
	}
	if existsSync(journal) {
		t.Error("the damaged file is still there")
	}
	if was, err := DisableProtection(env); err != nil || !was {
		t.Errorf("off after the reset: %v, %v", was, err)
	}
	if entry, err := LoadCredential(protectedA, env); err != nil || EntryToken(entry) != "secret "+protectedA {
		t.Errorf("the entry: %v, %v", entry, err)
	}
}

// TestProtectionReaders: commands that only read, without the lock, never
// miss a secret or fail while protection is turned on and off.
func TestProtectionReaders(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a file a reader has open cannot be removed there, and Windows has no key store yet")
	}
	credsealtest.Use(t)
	env, dir := protectedDir(t)
	want := mustSecrets(t, env, dir)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var passes [4]atomic.Int64
	for i := range passes {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if got, err := secrets(env, dir); err != nil || !maps.Equal(got, want) {
					t.Errorf("got %v, %v", got, err)
					return
				}
				if p, err := ReadProtection(env); err != nil || p != nil && p.State == ProtectionUnavailable {
					t.Errorf("protection read as %+v, %v", p, err)
					return
				}
				passes[i].Add(1)
			}
		})
	}
	// A reader reads again once, which is enough for one change during its
	// read. Two changes in one read take a person faster than any: each waits
	// until every reader is past the read the last one may have met.
	settled := func() {
		for i := range passes {
			for n := passes[i].Load(); passes[i].Load() == n && !t.Failed(); {
				runtime.Gosched()
			}
		}
	}
	for range 10 {
		if err := EnableProtection(env); err != nil {
			t.Error(err)
		}
		settled()
		if _, err := DisableProtection(env); err != nil {
			t.Error(err)
		}
		settled()
	}
	close(stop)
	wg.Wait()
}

// TestProtectionKeyLost: with its key file gone, nothing new is stored in
// plain next to what is still sealed, whichever file holds that, and a
// reset that stops anywhere never leaves protection off.
func TestProtectionKeyLost(t *testing.T) {
	entry := jsjson.Object{{Key: "token", Value: "secret"}}
	pending := func(server string) jsjson.Object {
		return jsjson.Object{{Key: "server", Value: server}, {Key: "deviceCode", Value: "secret"}}
	}
	saveEntry := func(env Env, server string) error { return SaveCredential(server, entry, env) }
	savePending := func(env Env, server string) error { _, err := SavePendingSignIn(pending(server), env); return err }
	lost := func(t *testing.T, sealed func(Env, string) error) (mapEnv, string) {
		credsealtest.Use(t)
		dir := t.TempDir()
		env := mapEnv{"VARLATCH_CONFIG_DIR": dir}
		if err := errors.Join(EnableProtection(env), sealed(env, protectedA), os.Remove(filepath.Join(dir, "credential-protection.json"))); err != nil {
			t.Fatal(err)
		}
		return env, dir
	}
	unlisted := func(env Env, server string) error {
		return errors.Join(savePending(env, server), os.WriteFile(filepath.Join(getenv(env, "VARLATCH_CONFIG_DIR"), RemoteRenewalDir), nil, 0o600))
	}
	for name, c := range map[string]struct{ sealed, next func(Env, string) error }{
		"an entry next to a pending sign-in": {savePending, saveEntry},
		"the renewal files cannot be listed": {unlisted, saveEntry},
		"a pending sign-in next to an entry": {saveEntry, savePending},
	} {
		t.Run(name, func(t *testing.T) {
			env, dir := lost(t, c.sealed)
			if err := c.next(env, protectedB); !isNever(err) {
				t.Errorf("stored: %v", err)
			}
			for name, text := range contents(t, dir) {
				if strings.Contains(text, "secret") {
					t.Errorf("%s holds a secret in plain", name)
				}
			}
		})
	}
	for steps, finished := 0, false; !finished; steps++ {
		env, _ := lost(t, saveEntry)
		stopAfter(t, steps)
		_, err := ResetProtection(env, false)
		runOn()
		if finished = err == nil; !finished && !errors.Is(err, errStopped) {
			t.Fatal(err)
		}
		if s := state(t, env); s == "off" {
			t.Fatalf("off after %d steps", steps)
		}
	}
}

// TestProtectionDamagedCredentials: a credentials.json that cannot be read
// is not an empty one: the key to what it holds stays. Without protection
// it keeps nobody from signing in, as before.
func TestProtectionDamagedCredentials(t *testing.T) {
	credsealtest.Use(t)
	env, dir := protectedDir(t)
	path, key := filepath.Join(dir, "credentials.json"), filepath.Join(dir, "credential-protection.json")
	if err := EnableProtection(env); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"servers":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DisableProtection(env); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Errorf("off: %v", err)
	}
	if !existsSync(key) {
		t.Error("the key is gone")
	}
	if s := state(t, env); s != ProtectionIncomplete {
		t.Errorf("state %s", s)
	}
	off := mapEnv{"VARLATCH_CONFIG_DIR": t.TempDir()}
	if err := os.WriteFile(filepath.Join(off["VARLATCH_CONFIG_DIR"], "credentials.json"), []byte(`{"servers":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(CheckProtection(off), SaveCredential(protectedA, jsjson.Object{{Key: "token", Value: "t"}}, off)); err != nil {
		t.Errorf("without protection: %v", err)
	}
}

// TestProtectionErrorAdvice: logging in is only advised when the machine's
// key store is what refused.
func TestProtectionErrorAdvice(t *testing.T) {
	m := credsealtest.Use(t)
	env, dir := protectedDir(t)
	if err := EnableProtection(env); err != nil {
		t.Fatal(err)
	}
	const advice = "Log in at this Mac"
	opened.box = nil
	m.Err = errors.New("locked")
	if err := CheckProtection(env); err == nil || !strings.Contains(err.Error(), advice) {
		t.Errorf("locked: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "credential-protection.json"), []byte(`{"version":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckProtection(env); err == nil || isNever(err) || strings.Contains(err.Error(), advice) || !strings.Contains(err.Error(), "upgrade the CLI") {
		t.Errorf("a newer key file: %v", err)
	}
}
