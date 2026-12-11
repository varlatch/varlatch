// SPDX-License-Identifier: AGPL-3.0-or-later

package watcher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/lib/watch"
)

// Pairing (ADR-0072 Decision 1): `varlatch admin watcher pair` redeems a
// Watcher Pairing Code, as root, beside varlatchd.conf, holding the
// pairing lock (LockPairing) throughout:
//
//  1. the code's pending record is written with the redemption ID and the
//     attempt before each attempt is sent (one record per code, so a
//     pairing whose answer was lost can be taken up again whatever ran
//     since);
//  2. an attempt whose answer was lost (no answer, a timeout) is sent
//     again with the same redemption ID and a higher attempt, here or by
//     pair run again with the same code (the record says where it was);
//  3. the answer is checked: it repeats neither the code nor the
//     credential (the link printed, the reference kept);
//  4. the credential file is written (replacing the previous one, whose
//     generation the redemption revoked);
//  5. install names it in varlatchd.conf (watcher = on);
//  6. this pairing's own pending record is removed.

// Pending is the pending pairing record. It never holds the Watcher
// Pairing Code, only its SHA-256.
type Pending struct {
	Endpoint       string `json:"endpoint"`
	InstallationID string `json:"installationId"`
	RedemptionID   string `json:"redemptionId"`
	CodeSHA256     string `json:"codeSha256"`
	// Attempt is the last attempt sent (written before it is sent).
	Attempt int64 `json:"attempt"`
}

// PairOptions are one pairing's.
type PairOptions struct {
	// ConfigDir is varlatchd.conf's directory: trusted (root's or this
	// user's, writable by no one else). The credential file and the
	// pending record go there.
	ConfigDir      string
	Endpoint       string
	InstallationID string
	// Code is the Watcher Pairing Code (from standard input).
	Code   []byte
	Client *watch.Client
	// UID and GID are the credential file's owner and group (root and the
	// service's group on a systemd host; -1 keeps the process's).
	UID, GID int
	// Install names the credential file in varlatchd.conf (step 4).
	Install func(credentialFile string) error
	// Attempts is how many attempts one run sends at most (3 by default).
	Attempts int
}

// PairResult is what a pairing did.
type PairResult struct {
	CredentialFile string
	Generation     int64
	Repaired       bool
	PortalURL      string
	// Resumed is whether a pending pairing was taken up again.
	Resumed bool
}

// ErrCode is a Watcher Pairing Code that is not of its form.
var ErrCode = errors.New("the Watcher Pairing Code is not of its form (vlwp_ and 43 characters)")

// Pair redeems o.Code and installs the credential.
func Pair(ctx context.Context, o PairOptions) (PairResult, error) {
	code := string(bytes.TrimSpace(o.Code))
	if !watch.ValidPairingCode(code) {
		return PairResult{}, ErrCode
	}
	sum := sha256.Sum256([]byte(code))
	codeSum := hex.EncodeToString(sum[:])
	d, err := backup.OpenTrusted(o.ConfigDir)
	if err != nil {
		return PairResult{}, fmt.Errorf("%w; nothing was sent", err)
	}
	defer d.Close()
	p := Pending{Endpoint: o.Client.Origin(), InstallationID: o.InstallationID, CodeSHA256: codeSum}
	name := pendingName(codeSum)
	resumed := false
	if old, err := readPending(d, name); err != nil {
		return PairResult{}, err
	} else if old != nil && old.Endpoint == p.Endpoint && old.InstallationID == p.InstallationID &&
		subtle.ConstantTimeCompare([]byte(old.CodeSHA256), []byte(codeSum)) == 1 {
		p.RedemptionID, p.Attempt, resumed = old.RedemptionID, old.Attempt, true
	}
	if p.RedemptionID == "" {
		if p.RedemptionID, err = watch.NewRedemptionID(); err != nil {
			return PairResult{}, err
		}
	}
	attempts := o.Attempts
	if attempts < 1 {
		attempts = 3
	}
	var red watch.Redeemed
	for i := 0; ; i++ {
		p.Attempt++
		if err := writePending(d, name, p); err != nil {
			return PairResult{}, fmt.Errorf("the pending pairing record could not be written (%w); nothing was sent", err)
		}
		red, err = o.Client.Redeem(ctx, watch.Redemption{PairingCode: code, RedemptionID: p.RedemptionID, Attempt: p.Attempt, InstallationID: o.InstallationID})
		if err == nil {
			break
		}
		var f *watch.Failure
		lost := errors.As(err, &f) && (f.Kind == watch.KindRetry || f.Kind == watch.KindMalformed || watch.Is(err, watch.PairingStaleAttempt))
		if !lost || i+1 >= attempts || ctx.Err() != nil {
			if watch.Is(err, watch.PairingInvalid) || watch.Is(err, watch.PairingSuperseded) {
				_, _ = removeOwnPending(d, name, p.RedemptionID)
			}
			return PairResult{Resumed: resumed}, err
		}
	}
	// Nothing the service sent is printed or kept if it repeats a secret. The
	// redemption stands at the service; its credential is not installed.
	if watch.Echoes(red.PortalURL, code, red.WatcherCredential) || watch.Echoes(red.InstallationRef, code, red.WatcherCredential) {
		clear([]byte(red.WatcherCredential))
		return PairResult{Resumed: resumed}, ErrEcho
	}
	c := Credential{WatcherCredential: red.WatcherCredential, Endpoint: o.Client.Origin(), InstallationRef: red.InstallationRef, Generation: red.Generation, Pairing: p.RedemptionID}
	b, _ := json.Marshal(c)
	defer clear(b)
	if err := d.Write(CredentialFileName, b, clouddir.FileMode(), o.UID, o.GID); err != nil {
		return PairResult{Resumed: resumed}, fmt.Errorf("the Watcher Credential file could not be written (%w): run pair again with the same code", err)
	}
	path := filepath.Join(d.Path(), CredentialFileName)
	if o.Install != nil {
		if err := o.Install(path); err != nil {
			return PairResult{Resumed: resumed}, err
		}
	}
	if _, err := removeOwnPending(d, name, p.RedemptionID); err != nil {
		return PairResult{Resumed: resumed}, err
	}
	return PairResult{CredentialFile: path, Generation: red.Generation, Repaired: red.Repaired, PortalURL: red.PortalURL, Resumed: resumed}, nil
}

// ErrEcho is a redemption answer that repeats the Watcher Pairing Code or
// the Watcher Credential where it would be printed or kept.
var ErrEcho = errors.New("the watcher service's answer repeats a secret where it would be printed or kept; nothing was installed or printed: get a new Watcher Pairing Code in the portal")

func readPending(d *backup.Dir, name string) (*Pending, error) {
	raw, _, err := d.Read(name, maxFileBytes)
	if err != nil || raw == nil {
		return nil, err
	}
	var p Pending
	if decodeExact(raw, &p) != nil || !watch.ValidRedemptionID(p.RedemptionID) || p.Attempt < 1 || p.Attempt >= watch.MaxSafeInteger {
		return nil, fmt.Errorf("the pending pairing record %s is not valid; remove it to start the pairing again", filepath.Join(d.Path(), name))
	}
	return &p, nil
}

func writePending(d *backup.Dir, name string, p Pending) error {
	b, _ := json.Marshal(p)
	return d.Write(name, b, 0o600, -1, -1)
}

// removeOwnPending removes the pending record name when it is the
// redemption's own: another pairing's record is never removed.
func removeOwnPending(d *backup.Dir, name, redemptionID string) (bool, error) {
	return d.RemoveIf(name, maxFileBytes, func(_ fs.FileInfo, raw []byte) bool {
		var p Pending
		return decodeExact(raw, &p) == nil && p.RedemptionID == redemptionID
	})
}

// unpairRecord is the unpair record: a credential file outside the fixed
// place (a hand-set watcher_credential_file) that unpair removes.
type unpairRecord struct {
	CredentialFile string `json:"credentialFile"`
}

// BeginUnpair is unpair's first step, before varlatchd.conf loses the
// watcher's settings: a credential file outside the fixed place is recorded,
// so an unpair stopped after that edit still finds it when run again
// (FinishUnpair).
func BeginUnpair(configDir, path string) error {
	if path == "" || filepath.Clean(path) == filepath.Join(filepath.Clean(configDir), CredentialFileName) {
		return nil
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s is not an absolute path", path)
	}
	d, err := backup.OpenTrusted(configDir)
	if err != nil {
		return err
	}
	defer d.Close()
	b, _ := json.Marshal(unpairRecord{CredentialFile: filepath.Clean(path)})
	return d.Write(UnpairFileName, b, 0o600, -1, -1)
}

// FinishUnpair removes, beside varlatchd.conf, the credential file at its
// fixed place, the one at path, and the one the unpair record names (each
// only when it is a trusted, valid credential file: anything else is left
// and returned in kept), then the pending records and the unpair record.
// It can run again after any interruption. removed is whether a
// credential file was removed.
func FinishUnpair(configDir, path string) (removed bool, kept []string, err error) {
	d, err := backup.OpenTrusted(configDir)
	if err != nil {
		return false, nil, err
	}
	defer d.Close()
	paths := []string{filepath.Join(d.Path(), CredentialFileName)}
	if path != "" {
		paths = append(paths, filepath.Clean(path))
	}
	if raw, _, err := d.Read(UnpairFileName, maxFileBytes); err != nil {
		return false, nil, err
	} else if raw != nil {
		var r unpairRecord
		if decodeExact(raw, &r) != nil || !filepath.IsAbs(r.CredentialFile) {
			return false, nil, fmt.Errorf("the unpair record %s is not valid; remove it and run unpair again", filepath.Join(d.Path(), UnpairFileName))
		}
		paths = append(paths, filepath.Clean(r.CredentialFile))
	}
	seen := map[string]bool{}
	for _, p := range paths {
		if seen[p] {
			continue
		}
		seen[p] = true
		gone, present, err := removeCredential(p)
		if err != nil {
			return removed, kept, err
		}
		removed = removed || gone
		if present && !gone {
			kept = append(kept, p)
		}
	}
	names, err := pendingNames(d.Path())
	if err != nil {
		return removed, kept, err
	}
	for _, name := range names {
		if _, err := d.RemoveIf(name, maxFileBytes, func(fs.FileInfo, []byte) bool { return true }); err != nil {
			return removed, kept, err
		}
	}
	_, err = d.RemoveIf(UnpairFileName, maxFileBytes, func(fs.FileInfo, []byte) bool { return true })
	return removed, kept, err
}

// removeCredential removes the file at path when it is a valid credential
// file in a trusted directory (its owner and content checked first).
// present is whether a file was there.
func removeCredential(path string) (removed, present bool, err error) {
	d, err := backup.OpenTrusted(filepath.Dir(path))
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	defer d.Close()
	name := filepath.Base(path)
	present = d.Exists(name)
	removed, err = d.RemoveIf(name, maxFileBytes, func(_ fs.FileInfo, raw []byte) bool {
		_, err := ParseCredential(raw)
		return err == nil
	})
	return removed, present, err
}

// pendingNames are the pending records' names in dir.
func pendingNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if pendingNamePattern.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	return names, nil
}
