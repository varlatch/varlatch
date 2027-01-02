// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/varlatch/varlatch/go/lib/keyprotect"
)

// protection is how the answers have the two keys encrypted (ADR-0066
// Decision 3), nil for plain files.
func (a *Answers) protection() *keyprotect.Policy {
	if a.KeyProtection == "" || a.KeyProtection == Off {
		return nil
	}
	return &keyprotect.Policy{WithKey: a.KeyProtection, PCRs: a.TPM2PCRs}
}

func (a *Answers) checkProtection() error {
	if a.TPM2PCRs != "" && (a.KeyProtection == "" || a.KeyProtection == Off) {
		return errors.New("--tpm2-pcrs: goes with --key-protection tpm2 or host+tpm2")
	}
	p := a.protection()
	if p == nil {
		return nil
	}
	if err := p.Validate(); err != nil {
		return fmt.Errorf("--key-protection: %w (or %s for plain, root-only files)", err, Off)
	}
	return nil
}

// credPath is where the encrypted form of the key file path is.
func credPath(path string) string { return path + ".cred" }

func exists(p string) (bool, error) {
	_, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// tryProtection encrypts and opens again a value that is no key: some systemd
// versions cannot open what they encrypted.
func (r *run) tryProtection(ctx context.Context, p keyprotect.Policy) error {
	sealed, err := r.h.Seal(ctx, p, "root-kek", []byte("a test of varlatch setup, not a key\n"))
	clear(sealed)
	return err
}

// keyProtection settles how the keys are kept, before anything is made: a
// protection asked for has to work on this host, and with someone to ask, a
// host whose TPM works is offered it. Keys that are there already stay as
// they are.
func (r *run) keyProtection(ctx context.Context) error {
	a := &r.j.Answers
	if err := a.checkProtection(); err != nil {
		return &UsageError{err.Error()}
	}
	if r.j.Done["keys"] != "" {
		return nil
	}
	paths := []string{RootKEK, BackupKey}
	if r.j.Done["answers"] == "" {
		// Later they may be this setup's own.
		paths = append(paths, credPath(RootKEK), credPath(BackupKey))
	}
	there := ""
	for _, path := range paths {
		is, err := exists(r.path(path))
		if err != nil {
			return err
		}
		if is && there == "" {
			there = path
		}
	}
	p := a.protection()
	switch {
	case p != nil && filepath.Ext(there) == ".cred":
		return &UsageError{fmt.Sprintf("setup: %s is there already, an encrypted key of an earlier installation, which only opens on the machine that made it: move it away if it is not a key you need, then run setup again; nothing was changed", there)}
	case p != nil && there != "":
		return &UsageError{fmt.Sprintf("setup: --key-protection encrypts the keys setup makes, and %s is there already: leave the flag out, then encrypt them with `sudo varlatchd admin kek protect` once setup is done; nothing was changed", there)}
	case p != nil:
		if err := r.tryProtection(ctx, *p); err != nil {
			return &UsageError{fmt.Sprintf("setup: --key-protection %s does not work on this host: %v; nothing was changed", p.WithKey, err)}
		}
		return r.saveAnswers()
	case a.KeyProtection == Off || there != "" || !r.h.HasTPM(ctx):
		return nil
	}
	tpm := keyprotect.Policy{WithKey: "tpm2"}
	if err := r.tryProtection(ctx, tpm); err != nil {
		return r.o.Say("This server has a TPM, but its systemd cannot use it for the keys without more settings (" + err.Error() + "): they are kept as root-only files. See https://docs.varlatch.com/self-hosting/operate/#encrypting-the-keys-with-the-tpm")
	}
	if r.o.Ask == nil {
		return r.o.Say("This server has a TPM, which can encrypt the two keys on its disk: give --key-protection tpm2 for that, or run `sudo varlatchd admin kek protect --tpm` once setup is done.")
	}
	if err := r.o.Say("This server has a TPM. Encrypted with it, the two keys open on this machine only, so a stolen disk does not open your data.\n" +
		"It does not protect against root on this server. If the machine or its TPM is replaced, you need your own copies of the keys.\n" +
		"This is new, and so far tested with a software TPM only: if you say yes, restart the server once when setup is done, and check that varlatchd starts."); err != nil {
		return err
	}
	// Default no until it has run on real TPM hardware (ADR-0066): a chip that
	// fails later stops varlatchd at a restart.
	yes, err := r.o.Ask.Confirm("Protect the keys with this machine's TPM?", false)
	if err != nil {
		return err
	}
	a.KeyProtection = Off
	if yes {
		a.KeyProtection = tpm.WithKey
	}
	return r.saveAnswers()
}

// saveAnswers records a protection answered on a rerun, when the answers step
// is done and nothing else saves it: the next run must keep the second key as
// this one keeps the first.
func (r *run) saveAnswers() error {
	if r.j.Done["answers"] == "" {
		return nil
	}
	return r.saveJournal()
}

// keyFile is where the key file path is: its encrypted form, or, with none,
// the plain one; "" when neither is there.
func (r *run) keyFile(path string) (string, error) {
	for _, p := range []string{credPath(path), path} {
		if is, err := exists(r.path(p)); err != nil {
			return "", err
		} else if is {
			return p, nil
		}
	}
	return "", nil
}

// readKey is the key kept at path, opened when it is encrypted. The caller
// clears it.
func (r *run) readKey(ctx context.Context, path string) ([]byte, error) {
	at, err := r.keyFile(path)
	if err != nil {
		return nil, err
	}
	if at == "" {
		at = path
	}
	raw, err := os.ReadFile(r.path(at))
	if err != nil || at == path {
		return raw, err
	}
	key, err := r.h.Unseal(ctx, filepath.Base(path), raw)
	if err != nil {
		return nil, fmt.Errorf("setup: cannot open %s: %w. If this machine or its TPM was replaced, move the file away and restore with your own copies of the keys", at, err)
	}
	return key, nil
}

// createKey puts a new key where the answers say it goes, encrypted first
// when they do, so that its plain text never reaches the disk; and says so.
func (r *run) createKey(ctx context.Context, path string, text []byte, did string) error {
	p := r.j.Answers.protection()
	if p == nil {
		if err := createPrivate(r.path(path), text); err != nil {
			return fmt.Errorf("setup: writing %s: %w", path, err)
		}
		return r.o.Say(did + " in " + path + " (root, 0600).")
	}
	sealed, err := r.h.Seal(ctx, *p, filepath.Base(path), text)
	if err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	if err := createPrivate(r.path(credPath(path)), sealed); err != nil {
		return fmt.Errorf("setup: writing %s: %w", credPath(path), err)
	}
	return r.o.Say(did + " in " + credPath(path) + ", encrypted (" + p.WithKey + ").")
}

// loadEncrypted has the unit load encrypted keys (the drop-in; the unit step
// reloads systemd).
func (r *run) loadEncrypted() error {
	if r.j.Done["keys"] != "" {
		return nil
	}
	p, dropIn := r.j.Answers.protection(), r.path(keyprotect.DropInPath)
	loaded, err := exists(dropIn)
	if err != nil {
		return err
	}
	for _, path := range []string{RootKEK, BackupKey} {
		at, err := r.keyFile(path)
		switch {
		case err != nil:
			return err
		case p != nil && at != credPath(path):
			return fmt.Errorf("setup: %s is a plain key file, and this setup encrypts the keys: move it away if it is not a key you need, then run setup again", path)
		case p == nil && at != path && !loaded:
			return fmt.Errorf("setup: %s is an encrypted key of an earlier installation, and the unit does not load it: move it away if it is not a key you need, then run setup again", at)
		case p == nil && at == path && loaded:
			return fmt.Errorf("setup: %s, left by an earlier installation, has the unit load encrypted keys, and this setup keeps plain ones: remove that file, then run setup again", keyprotect.DropInPath)
		}
	}
	next := credPath(RootKEK + "-next")
	if is, err := exists(r.path(next)); err != nil {
		return err
	} else if is {
		return fmt.Errorf("setup: %s is the encrypted key of an earlier installation's rotation: move it away if it is not a key you need, then run setup again", next)
	}
	if p == nil {
		return nil
	}
	want, err := p.DropIn()
	if err != nil {
		return err
	}
	if got, err := os.ReadFile(dropIn); err == nil && bytes.Equal(got, want) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dropIn), 0o755); err != nil {
		return err
	}
	// systemd reads only names that end in .conf.
	staged := dropIn + ".setup"
	if err := writeStaged(staged, want, 0o644); err != nil {
		return err
	}
	if err := os.Rename(staged, dropIn); err != nil {
		return err
	}
	return errors.Join(syncDir(filepath.Dir(dropIn)), syncDir(filepath.Dir(filepath.Dir(dropIn))))
}
