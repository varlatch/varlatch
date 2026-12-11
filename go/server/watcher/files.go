// SPDX-License-Identifier: AGPL-3.0-or-later

package watcher

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/lib/watch"
)

// The watcher's files:
//   - the Watcher Credential's file (CredentialFileName, beside
//     varlatchd.conf): root's, the service's group, 0640, written by pair;
//     read by varlatchd at each beat (readRootFile): root's, and every
//     directory on its way root's and writable by no one else, never under
//     the data directory, bound to the endpoint's origin; a missing or bad
//     file stops nothing but the beats;
//   - the pending pairing records (PendingPrefix, one per Pairing Code,
//     beside varlatchd.conf): root's, 0600, written before each redemption
//     attempt, holding the redemption ID and the attempt, never the
//     Pairing Code (its SHA-256, which also names the record);
//   - the unpair record (UnpairFileName, beside varlatchd.conf): root's,
//     0600, naming a credential file outside the fixed place, so an
//     interrupted unpair still removes it;
//   - the pairing lock (LockFileName, beside varlatchd.conf), which pair
//     and unpair hold;
//   - the "pair again" record (StateFileName, in the data directory):
//     varlatchd's, 0600, written on REPAIR_NEEDED, INVALID_CREDENTIAL or
//     CREDENTIAL_REVOKED, for the credential it was answered for, so a
//     restart reads it the same; a beat accepted or a new pairing ends it.
const (
	CredentialFileName = "watcher-credential.json"
	PendingPrefix      = "watcher-pairing-"
	UnpairFileName     = "watcher-unpair.json"
	LockFileName       = "watcher-pairing.lock"
	StateFileName      = "watcher-state.json"
	maxFileBytes       = 4 << 10
)

// pendingNamePattern is a pending record's name: PendingPrefix and the
// first 16 hex digits of its code's SHA-256.
var pendingNamePattern = regexp.MustCompile(`^watcher-pairing-[0-9a-f]{16}\.json$`)

func pendingName(codeSHA256 string) string { return PendingPrefix + codeSHA256[:16] + ".json" }

// TrustedUID is the user, beside root, whose files and directories the
// credential's read takes as root's: root (0) on a host, the one user of a
// managed container; the tests' own user, which they set it to.
var TrustedUID = clouddir.OwnerUID

// rootOwned is whether uid is root (or TrustedUID).
func rootOwned(uid int) bool { return uid == 0 || uid == TrustedUID() }

// ErrBusy is a pair or unpair that waited for another to end, and gave up.
var ErrBusy = errors.New("another varlatch admin watcher pair or unpair is running on this host; nothing was changed: run it again once that one has ended")

// Within reports whether path is dir or under it (both cleaned, as
// written: no link is resolved).
func Within(dir, path string) bool {
	if dir == "" || path == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Credential is the Watcher Credential's file. Only WatcherCredential is
// secret.
type Credential struct {
	WatcherCredential string `json:"watcherCredential"`
	Endpoint          string `json:"endpoint"`
	InstallationRef   string `json:"installationRef"`
	Generation        int64  `json:"generation"`
	// Pairing is the redemption ID that wrote the file.
	Pairing string `json:"pairing"`
}

// ErrCredentialFile is a credential file that is not valid. Its text
// names no value of the file.
var ErrCredentialFile = errors.New("the Watcher Credential file is not valid: pair again")

// ErrCredentialMissing is a credential file that is not there.
var ErrCredentialMissing = errors.New("the Watcher Credential file is missing: pair again")

// ErrCredentialMismatch is a file for another watcher service.
var ErrCredentialMismatch = errors.New("the Watcher Credential file is for another watcher service address: pair again")

// decodeExact reads raw into v: one JSON object, no member unknown, none
// twice, nothing after it.
func decodeExact(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return errors.New("not valid")
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("not valid")
	}
	return backup.DecodeExact(raw, v)
}

// ParseCredential reads a credential file's content strictly.
func ParseCredential(raw []byte) (Credential, error) {
	var c Credential
	if decodeExact(raw, &c) != nil || !watch.ValidCredential(c.WatcherCredential) || !watch.ValidInstallationRef(c.InstallationRef) ||
		c.Generation < 1 || !watch.ValidRedemptionID(c.Pairing) {
		return Credential{}, ErrCredentialFile
	}
	if _, err := watch.Origin(c.Endpoint); err != nil {
		return Credential{}, ErrCredentialFile
	}
	return c, nil
}

// ReadCredential reads the credential file at path for endpoint: never under
// dataDir (the service account's), root's along its whole way and writable by
// no one else (readRootFile), bound to endpoint's origin. The problem with
// its mode, if any, is returned beside it (a warning).
func ReadCredential(path, endpoint string, serviceGID int, dataDir string) (Credential, string, error) {
	if Within(dataDir, path) {
		return Credential{}, "", fmt.Errorf("the Watcher Credential file %s is under the data directory %s, which varlatchd's service account writes: keep it beside varlatchd.conf, where varlatch admin watcher pair puts it", path, dataDir)
	}
	raw, info, err := readRootFile(path, maxFileBytes)
	defer clear(raw)
	if err != nil {
		return Credential{}, "", fmt.Errorf("the Watcher Credential file %s cannot be used: %w", path, err)
	}
	if raw == nil {
		return Credential{}, "", ErrCredentialMissing
	}
	c, err := ParseCredential(raw)
	if err != nil {
		return Credential{}, "", err
	}
	want, err := watch.Origin(endpoint)
	got, gerr := watch.Origin(c.Endpoint)
	if err != nil || gerr != nil || want != got {
		return Credential{}, "", ErrCredentialMismatch
	}
	return c, modeProblem(path, info, serviceGID), nil
}

// modeProblem is what is wrong with the credential file's mode, "" when
// nothing is: root:<service group> 0640, or the service user's 0600.
func modeProblem(path string, info fs.FileInfo, serviceGID int) string {
	p := backup.CredentialsModeProblem(path, info, serviceGID)
	return strings.Replace(p, "the bucket key file", "the Watcher Credential file", 1)
}

// fingerprint names a credential without holding it: what the "pair
// again" record is kept for.
func (c Credential) fingerprint() string {
	sum := sha256.Sum256([]byte(c.Pairing + "\x00" + c.WatcherCredential))
	return hex.EncodeToString(sum[:8])
}

// stateRecord is the "pair again" record.
type stateRecord struct {
	// Code is the answer that ended the credential.
	Code watch.Code `json:"code"`
	// Credential is the fingerprint of the credential it was answered for.
	Credential string `json:"credential"`
	Since      string `json:"since"`
}

// readState reads the "pair again" record in dir; nil when there is none
// or it is not valid (a bad record is rewritten or removed, never acted
// on).
func readState(dir string) *stateRecord { return readStateOf(dir, -1) }

// readStateOf is readState that also takes a record owned by service, the
// data directory's owner (root's offline status reads the service
// account's record so).
func readStateOf(dir string, service int) *stateRecord {
	raw, err := backup.ReadServiceFile(filepath.Join(dir, StateFileName), maxFileBytes, service)
	if err != nil || raw == nil {
		return nil
	}
	// Each field one of its own values: a damaged or miswritten record is not
	// one, and its content never reaches doctor, the health response or an
	// audit event.
	var r stateRecord
	if decodeExact(raw, &r) != nil || !pairAgainCode(string(r.Code)) || !fingerprintPattern.MatchString(r.Credential) {
		return nil
	}
	if _, err := time.Parse(time.RFC3339, r.Since); err != nil {
		return nil
	}
	return &r
}

func writeState(dir string, r stateRecord) error {
	b, _ := json.Marshal(r)
	return backup.WriteFileIn(filepath.Join(dir, StateFileName), b, 0o600, -1, -1)
}

func removeState(dir string) error {
	d, err := backup.OpenTrusted(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	_, err = d.RemoveIf(StateFileName, maxFileBytes, func(fs.FileInfo, []byte) bool { return true })
	return err
}
