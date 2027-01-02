// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/varlatch/varlatch/go/lib/keyprotect"
	"github.com/varlatch/varlatch/go/lib/preread"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/kek"
)

// Replaced in tests, which have neither systemd-creds nor root's files.
var (
	openCredential  = keyprotect.Decrypt
	sealCredential  = keyprotect.Policy.Encrypt
	hasTPM          = keyprotect.HasTPM
	credentialOwner = 0
)

// A host command has no unit credentials. Unseal while still root, before
// becoming the data directory owner. Preserve individual errors for the
// reader: a missing next key is normal, and an unavailable backup key
// must not strand the Root KEK. Doctor and escrow recovery must work even
// after a TPM reset.
//
// What is kept here is what a command reports and loads. A command that
// changes the key files reads them again under its lock (keyPromotion).
func prepareProtected(cfg *config.Config, sub string, rest []string) (func(), error) {
	if fileOnly(append([]string{sub}, rest...)) {
		return nil, nil
	}
	paths := []string{cfg.RootKEKFile, cfg.NextRootKEKFile()}
	leftovers := leftoverCopies(cfg)
	switch sub {
	case "doctor", "status", "config", "bootstrap-status", "release-check", "upgrade-request", "changes":
		return nil, nil
	case "kek":
		switch rest[0] {
		case "restore", "combine", "promote", "protect":
			return nil, nil
		case "verify", "split", "export":
			a, msg := parseKekArgs(rest[1:])
			path := a.values["--file"]
			if path == "" {
				path = cfg.RootKEKFile
			}
			if msg != "" || !slices.Contains(append(paths, leftovers...), path) {
				return nil, nil // an escrow copy: a plain file
			}
			paths = []string{path}
		case "rotate":
			paths = append(paths, leftovers...)
		}
	case "backup":
		paths = append(paths, cfg.BackupKeyFile)
	}
	if err := guardSecretsHook(); err != nil {
		return nil, fmt.Errorf("cannot keep keys out of core dumps: %w", err)
	}
	dir, err := openKeyDir(filepath.Dir(cfg.RootKEKFile), nil)
	if err != nil {
		return nil, err
	}
	defer dir.close()
	var forget []func()
	for _, path := range paths {
		material, err := readProtected(dir, filepath.Base(path))
		if sub == "schema" && rest[0] == "upgrade" && path == cfg.RootKEKFile && err != nil {
			return nil, err
		}
		forget = append(forget, preread.KeepKey(path, material, err))
	}
	return func() {
		for _, clearKey := range forget {
			clearKey()
		}
	}, nil
}

func readProtected(dir *keyDir, name string) ([]byte, error) {
	f, err := dir.read(name)
	if err != nil {
		return nil, err
	}
	if !f.present {
		return nil, &os.PathError{Op: "open", Path: dir.full(name), Err: os.ErrNotExist}
	}
	defer f.clear()
	return openProtected(dir, name, f)
}

// credentialName is the name sealed into the credential file called file. A
// copy staged for root-kek.cred is sealed as root-kek already: its rename
// must be all that is left to do.
func credentialName(file string) string {
	name, _, _ := strings.Cut(file, ".cred")
	return name
}

// openProtected decrypts f, read at name. The caller clears the key.
func openProtected(dir *keyDir, name string, f keyFileRead) ([]byte, error) {
	if f.uid != credentialOwner || f.mode != 0o600 {
		return nil, fmt.Errorf("%s must be owned by root with mode 0600", dir.full(name))
	}
	raw, err := openCredential(context.Background(), credentialName(name), f.raw)
	if err != nil {
		// A missing systemd-creds binary is not a missing key.
		return nil, fmt.Errorf("cannot open %s: %v (check systemd credentials and your off-host escrow)", dir.full(name), err)
	}
	return raw, nil
}

// sealFor is key as the file for the credential called name holds it: the
// usual line of hex, encrypted the way the installation's other keys are.
func sealFor(cfg *config.Config, name string, key []byte) ([]byte, error) {
	line := []byte(hex.EncodeToString(key) + "\n")
	defer clear(line)
	return sealCredential(*cfg.KeyProtection, context.Background(), name, line)
}

// managedKeyPath is whether path names one of the installation's own key
// files, encrypted or plain: an escrow copy there would be mistaken for one.
func managedKeyPath(cfg *config.Config, path string) bool {
	for _, key := range []string{cfg.RootKEKFile, cfg.NextRootKEKFile(), cfg.BackupKeyFile} {
		if sameFilePath(path, key) || sameFilePath(path, strings.TrimSuffix(key, ".cred")) {
			return true
		}
	}
	return false
}

// protectedKeyHelp is where an operator reads how to put a key back on a
// protected installation: a plain file, or a credential sealed under another
// name, does not work there.
const protectedKeyHelp = "Its key files are encrypted, so a plain copy does not work: follow \"Putting a key back on a protected installation\" in docs/operations/key-rotation.md"

// protectedNextAction replaces the advice of status where a key has to be put
// back: it says which version goes into which file, since a credential works
// only under its own name.
func protectedNextAction(st *kek.Status) {
	put := func(version int64, file, then string) {
		st.NextAction = fmt.Sprintf("%s does not hold version %d: put version %d back there%s. %s", file, version, version, then, protectedKeyHelp)
	}
	activeLost := st.PrimaryVersion != st.ActiveVersion && st.NextVersion != st.ActiveVersion
	switch {
	case activeLost && st.PrimaryVersion != 0 && st.InFlightVersion == 0 && (st.NextPresent || st.DropInPresent):
		// Switched, or an abort that was interrupted: finish installs it.
		put(st.ActiveVersion, st.NextFile, ", then run `varlatchd admin kek rotate finish`")
	case activeLost || st.PrimaryVersion == 0:
		// Neither varlatchd nor `backup run`, which finish may need first,
		// starts while root-kek does not open, whatever root-kek-next holds.
		put(st.ActiveVersion, st.PrimaryFile, " (whatever root-kek-next holds, leave it alone), then run `varlatchd admin kek rotate status` again")
	case st.InFlightVersion != 0 && st.NextVersion != st.InFlightVersion && st.NextVersion != st.ActiveVersion:
		// Once rewrapping began, going back needs the new key too.
		then := ""
		if st.RotationState == "idle" && st.InFlightState == "pending" {
			then = ", or run `varlatchd admin kek rotate abort`"
		}
		put(st.InFlightVersion, st.NextFile, then)
	}
}

// openRotationNeedsActive refuses to go on with, or abort, a rotation that has
// not switched while no file holds the active version: varlatchd would not
// start again.
func openRotationNeedsActive(cfg *config.Config, st kek.Status) string {
	if cfg.KeyProtection == nil || st.InFlightVersion == 0 || st.PrimaryVersion == st.ActiveVersion || st.NextVersion == st.ActiveVersion {
		return ""
	}
	return neitherHoldsActive(cfg, st.ActiveVersion)
}

// warnUnopened names each encrypted key a rotation command could not open.
// Status itself only says that no file holds the version.
func warnUnopened(cfg *config.Config, stderr io.Writer) {
	if cfg.KeyProtection == nil {
		return
	}
	for _, path := range []string{cfg.RootKEKFile, cfg.NextRootKEKFile()} {
		kf := kek.ReadKeyFileNoFollow(path)
		if kf.ReadErr != nil {
			fmt.Fprintf(stderr, "Warning: %v\n", kf.ReadErr)
		}
		kf.Clear()
	}
}
