// SPDX-License-Identifier: Apache-2.0

package clientctx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/credseal"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// Turning credential protection on and off, one file at a time under the
// CLI lock. A process that dies anywhere in between leaves a directory
// every reader still reads, and running the command again finishes it.
//
// On: the key file first, from which point every writer seals; then the
// remote renewal files, the pending sign-ins, and credentials.json last.
// Off: credentials.json first, then the other files, and the key file is
// removed last. So an entry is never sealed while its remote renewal files
// are in plain (entryToStore says why that matters). In between, turning it
// on and turning it off both finish.

// protectStep is called after each durable step (a variable for tests).
var protectStep = func() error { return nil }

// Protection states.
const (
	ProtectionOn = "on"
	// ProtectionIncomplete: a secret is still in plain, for example because
	// an older CLI signed in, or a command that turns protection on or off
	// was interrupted.
	ProtectionIncomplete = "incomplete"
	// ProtectionUnavailable: the key cannot be used.
	ProtectionUnavailable = "unavailable"
)

// Protection is the state of a directory's credential protection.
type Protection struct {
	// Kind is the key store's, "" when the key file does not say.
	Kind  string
	State string
	// Err is why the key is unavailable.
	Err error
}

// ErrProtectionOff: there is no protection to reset.
var ErrProtectionOff = errors.New("credential protection is off")

// ErrNoNewKey: this machine's key store made no key, and nothing changed.
var ErrNoNewKey = errors.New("no new key")

// ErrProtectionWorks: everything opens, so there is nothing to reset.
var ErrProtectionWorks = errors.New("the stored sign-ins can be opened on this machine")

// vault is a configuration directory while its protection is changed.
type vault struct {
	env Env
	dir string
}

func newVault(env Env) (*vault, error) {
	dir, err := ConfigDir(env)
	return &vault{env, dir}, err
}

// ReadProtection is the directory's protection, nil when it is off.
func ReadProtection(env Env) (*Protection, error) {
	if blocked, err := operatorStoreBlocked(env); err != nil || blocked {
		return nil, err
	}
	v, err := newVault(env)
	if err != nil {
		return nil, err
	}
	key, err := readKey(env)
	if err != nil {
		return &Protection{State: ProtectionUnavailable, Err: err}, nil
	}
	if key == nil {
		if sealed, err := holdsSealed(env); err != nil || !sealed {
			return nil, err
		}
		// Without the lock, protection may have been turned on since.
		if key, err = readKey(env); err != nil {
			return &Protection{State: ProtectionUnavailable, Err: err}, nil
		}
	}
	if key == nil {
		return &Protection{State: ProtectionUnavailable, Err: &ProtectionError{Never: true, Err: errKeyMissing}}, nil
	}
	p := &Protection{Kind: key.Kind(), State: ProtectionOn}
	if _, err := openKey(key); err != nil {
		p.State, p.Err = ProtectionUnavailable, err
	} else if plain, _, err := v.holds(); plain || err != nil {
		// A file that cannot be read may hold a secret in plain.
		p.State = ProtectionIncomplete
	}
	return p, nil
}

// CheckProtection is the error storing a sign-in would end with because
// the key cannot be used, nil when there is none: asked before a sign-in
// starts.
func CheckProtection(env Env) error {
	p, err := ReadProtection(env)
	if err != nil || p == nil {
		return err
	}
	return p.Err
}

// EnableProtection turns protection on, or finishes turning it on.
func EnableProtection(env Env) error {
	return WithCredentialsLock(env, func(*Locked) error {
		v, err := newVault(env)
		if err != nil {
			return err
		}
		key, err := readKey(env)
		if err != nil {
			return err
		}
		var box *credseal.Box
		if key != nil {
			if box, err = openKey(key); err != nil {
				return err
			}
			return v.seal(box)
		}
		if _, sealed, err := v.holds(); err != nil {
			return err
		} else if sealed {
			return &ProtectionError{Never: true, Err: errKeyMissing}
		}
		if key, box, err = credseal.NewKey(); err != nil {
			return fmt.Errorf("%w: %v", ErrNoNewKey, err)
		}
		if err := v.writeKey(key); err != nil {
			return err
		}
		return v.seal(box)
	})
}

// DisableProtection turns protection off, or finishes turning it off. It
// reports whether there was any.
func DisableProtection(env Env) (bool, error) {
	was := false
	err := WithCredentialsLock(env, func(*Locked) error {
		v, err := newVault(env)
		if err != nil {
			return err
		}
		key, err := readKey(env)
		if err != nil {
			return err
		}
		_, sealed, err := v.holds()
		if err != nil {
			return err
		}
		if key == nil {
			if sealed {
				return &ProtectionError{Never: true, Err: errKeyMissing}
			}
			return nil
		}
		was = true
		// Everything opens before anything changes.
		files, err := secretFiles(v.dir)
		if err != nil {
			return err
		}
		plain := make([][]byte, len(files))
		for i, path := range files {
			if plain[i], err = ReadSecretFile(env, path); err != nil {
				return err
			}
		}
		credentials, changed, err := v.entries(func(server string, entry any) (any, error) { return openEntry(server, entry, env) })
		if err != nil {
			return err
		}
		if changed {
			if err := v.writeCredentials(credentials); err != nil {
				return err
			}
		}
		for i, path := range files {
			if data, err := os.ReadFile(path); err != nil {
				return err
			} else if !credseal.Sealed(string(data)) {
				continue
			}
			if err := v.write(path, string(plain[i])); err != nil {
				return err
			}
		}
		path, err := ProtectionPath(env)
		if err != nil {
			return err
		}
		return v.remove(path)
	})
	return was, err
}

// ResetProtection removes what this machine cannot open, and leaves
// protection on. When the key itself cannot be used, a new one replaces
// it; force does so also when that may be for now only. It gives the
// servers whose entries were removed.
func ResetProtection(env Env, force bool) ([]string, error) {
	var removed []string
	err := WithCredentialsLock(env, func(*Locked) error {
		v, err := newVault(env)
		if err != nil {
			return err
		}
		_, sealed, err := v.holds()
		if err != nil {
			return err
		}
		key, err := readKey(env)
		if err == nil && key == nil {
			if !sealed {
				return ErrProtectionOff
			}
			err = &ProtectionError{Never: true, Err: errKeyMissing}
		}
		var box *credseal.Box
		if err == nil {
			box, err = openKey(key)
		}
		if err != nil && !isNever(err) && !force {
			return err
		}
		changed := box == nil
		if box == nil {
			// The new key is proved, and written, before anything is
			// removed: protection stays on wherever this stops, and
			// running reset again finishes it.
			var fresh *credseal.Key
			if fresh, box, err = credseal.NewKey(); err != nil {
				return fmt.Errorf("%w: %v", ErrNoNewKey, err)
			}
			if err := v.writeKey(fresh); err != nil {
				return err
			}
		}
		opens := func(what, sealed string) bool {
			_, err := box.Open(what, sealed)
			return err == nil
		}
		credentials, gone, err := v.entries(func(server string, entry any) (any, error) {
			if s, ok := sealedToken(entry); ok && !opens(credentialName(server), s) {
				removed = append(removed, server)
				return nil, nil
			}
			return entry, nil
		})
		if err != nil {
			return err
		}
		if gone {
			changed = true
			if err := v.writeCredentials(credentials); err != nil {
				return err
			}
		}
		files, err := secretFiles(v.dir)
		if err != nil {
			return err
		}
		for _, path := range files {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if credseal.Sealed(string(data)) && !opens(fileName(path), string(data)) {
				changed = true
				if err := v.remove(path); err != nil {
					return err
				}
			}
		}
		if !changed {
			return ErrProtectionWorks
		}
		return v.seal(box)
	})
	return removed, err
}

// DeleteSealed removes a listed entry that cannot be opened, unless it
// changed since it was listed.
func DeleteSealed(e Entry, env Env) (bool, error) {
	deleted := false
	err := WithCredentialsLock(env, func(l *Locked) error {
		now, err := LoadEntry(e.Server, env)
		if err != nil || string(jsjson.Stringify(now)) != string(jsjson.Stringify(e.Credential)) {
			return err
		}
		deleted, err = l.Delete(e.Server)
		return err
	})
	return deleted, err
}

// holds is whether the directory has a secret in plain, and a sealed one.
func (v *vault) holds() (plain, sealed bool, err error) {
	files, err := secretFiles(v.dir)
	if err != nil {
		return false, false, err
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, false, err
		}
		if credseal.Sealed(string(data)) {
			sealed = true
		} else {
			plain = true
		}
	}
	_, _, err = v.entries(func(_ string, entry any) (any, error) {
		if _, ok := sealedToken(entry); ok {
			sealed = true
		} else if EntryToken(entry) != "" {
			plain = true
		}
		return entry, nil
	})
	return plain || plainCopies(v.dir), sealed, err
}

// entries is credentials.json with each server's entry given to change:
// its answer replaces the entry, nil removes it. changed is whether
// anything did. A file that cannot be read is an error, not an empty one:
// the key to what it holds must not be thrown away.
func (v *vault) entries(change func(server string, entry any) (any, error)) (file jsjson.Object, changed bool, err error) {
	read, err := readCredentialsFile(v.env)
	if err != nil {
		return nil, false, err
	}
	if read == nil {
		if err := v.credentialsReadable(); err != nil {
			return nil, false, err
		}
	}
	file, _ = read.(jsjson.Object)
	servers, ok := file.Value("servers").(jsjson.Object)
	if !ok {
		return file, false, nil // no CLI wrote this one
	}
	kept := jsjson.Object{}
	for _, m := range servers {
		entry, isObject := m.Value.(jsjson.Object)
		if !isObject {
			kept = append(kept, m)
			continue
		}
		next, err := change(m.Key, entry)
		if err != nil {
			return nil, false, err
		}
		if next == nil {
			changed = true
			continue
		}
		if string(jsjson.Stringify(next)) != string(jsjson.Stringify(entry)) {
			changed = true
		}
		kept = append(kept, jsjson.Member{Key: m.Key, Value: next})
	}
	return file.Set("servers", kept), changed, nil
}

// credentialsReadable is why credentials.json gave nothing, nil when there
// is none.
func (v *vault) credentialsReadable() error {
	path := filepath.Join(v.dir, "credentials.json")
	if _, err := os.ReadFile(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if _, ok := readJSONFile(path); !ok {
		return errors.New(path + " is damaged: it is not valid JSON. Repair it, or move it away and sign in again")
	}
	return nil
}

// seal seals everything that is in plain, credentials.json last.
func (v *vault) seal(box *credseal.Box) error {
	files, err := secretFiles(v.dir)
	if err != nil {
		return err
	}
	for _, path := range files {
		if err := sealFile(box, path); err != nil {
			return err
		}
		if err := protectStep(); err != nil {
			return err
		}
	}
	credentials, changed, err := v.entries(func(server string, entry any) (any, error) { return sealEntry(box, server, entry.(jsjson.Object)) })
	if err != nil || !changed {
		return err
	}
	return v.writeCredentials(credentials)
}

func (v *vault) writeKey(key *credseal.Key) error {
	return v.write(filepath.Join(v.dir, "credential-protection.json"), key.Encode())
}

func (v *vault) writeCredentials(file jsjson.Object) error {
	if err := writeCredentialsFile(file, v.env); err != nil {
		return err
	}
	return protectStep()
}

func (v *vault) write(path, text string) error {
	if err := writePrivateFile(path, text); err != nil {
		return err
	}
	return protectStep()
}

func (v *vault) remove(path string) error {
	if err := os.Remove(path); err != nil {
		return err
	}
	if err := SyncDir(filepath.Dir(path)); err != nil {
		return err
	}
	return protectStep()
}
