// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// Pairing (ADR-0040): `varlatch admin backup pair` redeems a Pairing Code by
// protocol v1's rules and installs the result in a fixed order, each step
// atomic, so that every state a crash leaves lets varlatchd start and serve,
// and pair run again finishes:
//
//  1. the new credential file's name is recorded in the pending record;
//  2. the file is written there, never over anything;
//  3. the destinations file is replaced with the entry naming it (the
//     switch: before it the old entry and file are a matched pair, after
//     it the new ones are);
//  4. in the hosted-only layout, varlatchd.conf names the entry;
//  5. the previous credential file is removed;
//  6. the pending record is deleted;
//  7. the running varlatchd takes the change.
//
// With --credential-out (an image's host, where the key mount is
// read-only), only steps 1, 2 and 6 run, on the file the operator names.

// Pending is the pending-pairing record: root's, 0600, in the trusted state
// directory beside varlatchd.conf (or beside the credential-out file). It
// never holds the Pairing Code, only its SHA-256.
type Pending struct {
	Name           string `json:"name"`
	Endpoint       string `json:"endpoint"`
	InstallationID string `json:"installationId"`
	RedemptionID   string `json:"redemptionId"`
	CodeSHA256     string `json:"codeSha256"`
	// Attempt is the last attempt sent (written before it is sent).
	Attempt int64 `json:"attempt"`
	// Previous is the credential file the entry named when the pairing
	// began, resolved; "" for a first pairing. PreviousPairing and
	// PreviousGeneration are what that file held then: it is removed only
	// when it still holds them.
	Previous           string `json:"previous"`
	PreviousPairing    string `json:"previousPairing,omitempty"`
	PreviousGeneration int64  `json:"previousGeneration,omitempty"`
	// Next is the new credential file (step 1), in the credential
	// directory; "" until a redemption succeeded. NextGeneration is the
	// generation written there.
	Next           string `json:"next"`
	NextGeneration int64  `json:"nextGeneration,omitempty"`
	// Temp is a temporary file an install created and has not removed
	// yet (the fallback without unnamed files); TempID is its identity when
	// it was created: recovery removes only that file.
	Temp   string         `json:"temp,omitempty"`
	TempID *backup.FileID `json:"tempId,omitempty"`
	// CredentialOut is the exact file an image's pairing writes; a resumed
	// pairing must name the same one.
	CredentialOut string `json:"credentialOut,omitempty"`
}

func parsePending(raw []byte, path string) (*Pending, error) {
	var p Pending
	if err := decodeStrictFile(raw, &p); err != nil || p.RedemptionID == "" || p.Attempt < 0 {
		return nil, fmt.Errorf("the pending pairing record %s is not valid; remove it to start the pairing again", path)
	}
	return &p, nil
}

// ReadPending reads the pending record at path, nil when there is none,
// through its trusted directory.
func ReadPending(path string) (*Pending, error) {
	d, err := backup.OpenTrusted(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	raw, err := readRecordIn(d, filepath.Base(path))
	if raw == nil || err != nil {
		return nil, err
	}
	return parsePending(raw, path)
}

func decodeStrictFile(raw []byte, v any) error {
	if _, err := parseAnswer(raw); err != nil {
		return err
	}
	return backup.DecodeExact(raw, v)
}

// PairHost is what a pairing changes on a host (varlatchd's admin command
// implements it); nil with CredentialOut.
type PairHost interface {
	// DestinationsFile is the destinations file's absolute path (it need
	// not exist). New credential files go in its directory.
	DestinationsFile() string
	// Entry is the hosted entry named name, nil when there is none.
	Entry(name string) (*backup.HostedDestination, error)
	// Additional is whether a new entry named name goes beside a named S3
	// destination ("additional": true) or is the named one; an error
	// refuses the layout before anything is sent.
	Additional(name string) (bool, error)
	// Install replaces the destinations file with h in it (step 3),
	// through dir: the open, trusted directory the credential file was
	// written in (the destinations file's). When the destinations file's
	// path no longer leads to dir, it refuses before writing anything, and
	// the pending record stays for pair run again.
	Install(dir *backup.Dir, h backup.HostedDestination) error
	// Select makes varlatchd.conf name h, in the hosted-only layout when
	// it does not already (step 4).
	Select(h backup.HostedDestination) error
	// Activate makes the running varlatchd take the change (step 7),
	// reloading the selection when reload. running is false when no
	// varlatchd runs.
	Activate(reload bool) (running bool, err error)
}

// PairOptions are one pairing's.
type PairOptions struct {
	// StateDir holds the lock and the pending record: varlatchd.conf's
	// directory, or the credential-out file's. It must be trusted
	// (TrustedDir), as must the directory credential files go in.
	StateDir       string
	Name           string
	Endpoint       string
	InstallationID string
	Release        string
	ArchiveStore   *backup.ArchiveStore
	// Code reads the Pairing Code, only when a redemption is needed.
	Code func() ([]byte, error)
	// Control is the endpoint's client.
	Control *Control
	// CredentialOut is the file an image's operator names; Host is nil.
	CredentialOut string
	Host          PairHost
	// Mode and GID are the credential file's (0640 and the service's
	// group on a systemd host; 0600 and -1 with CredentialOut).
	Mode fs.FileMode
	GID  int
	// hooks for tests: called after each step; an error stops there.
	after func(step string) error
}

// PairResult is what a pairing did.
type PairResult struct {
	Entry      backup.HostedDestination
	Generation int64
	Repaired   bool
	// PortalURL is the portal's address, built from the endpoint's origin
	// and the slot's installationRef (never the service's text).
	PortalURL   string
	Resumed     bool
	Running     bool
	ActivateErr error
	// Left is a file at a recorded name pair left alone: not its own.
	Left []string
}

// ErrDetachPending refuses a pairing while an unpair is unfinished.
var ErrDetachPending = errors.New("an unpair is unfinished (hosted-detach.json): run sudo varlatch admin backup unpair first")

// reserved are the state directory's own files: never a credential's.
var reserved = []string{backup.PairingFile, backup.DetachFile, backup.PairingLockFile}

// reservedName is whether base is, or on a case-insensitive volume may be,
// one of pairing's own files: compared with Unicode case folding, and any
// hidden name.
func reservedName(base string) bool {
	if strings.HasPrefix(base, ".") {
		return true
	}
	for _, r := range reserved {
		if strings.EqualFold(base, r) {
			return true
		}
	}
	return false
}

// aliasOfReserved is the state directory's own file that name in cred
// leads to (the same file: another spelling of its name on this volume),
// "" when it leads to none.
func (r *pairing) aliasOfReserved(name string) string {
	id, ok := r.cred.ID(name)
	if !ok {
		return ""
	}
	for _, own := range reserved {
		if got, ok := r.state.ID(own); ok && got.Dev == id.Dev && got.Ino == id.Ino {
			return own
		}
	}
	return ""
}

// pairing is one run of Pair: its directories, open and trusted.
type pairing struct {
	o       PairOptions
	state   *backup.Dir
	cred    *backup.Dir
	out     string
	pending string
	res     *PairResult
	after   func(string) error
}

// save writes the pending record.
func (r *pairing) save(p *Pending) error {
	return writeRecordIn(r.state, backup.PairingFile, p, -1)
}

// cleanTemp removes the temporary file a pairing recorded, only while the
// recorded name still leads to the file it created (its device, inode and
// owner); anything else at that name is left and reported. The record no
// longer names it either way.
func (r *pairing) cleanTemp(p *Pending) error {
	if p.Temp == "" {
		return nil
	}
	if !in(r.cred, p.Temp) {
		return fmt.Errorf("the pending record names %s, outside %s", p.Temp, r.cred.Path())
	}
	removed := false
	if p.TempID != nil {
		var err error
		if removed, err = r.cred.RemoveSame(filepath.Base(p.Temp), *p.TempID, maxCredentialFileBytes); err != nil {
			return err
		}
	}
	if !removed && exists(p.Temp) {
		r.res.Left = append(r.res.Left, p.Temp)
	}
	p.Temp, p.TempID = "", nil
	return nil
}

// cleanNext removes what a pairing recorded and never switched to: its
// temporary file (cleanTemp) and its new file (only one holding this
// redemption's credential of the recorded generation). Anything else at
// those names is left.
func (r *pairing) cleanNext(p *Pending) error {
	if err := r.cleanTemp(p); err != nil {
		return err
	}
	if p.Next != "" {
		if !in(r.cred, p.Next) {
			return fmt.Errorf("the pending record names %s, outside %s", p.Next, r.cred.Path())
		}
		removed, err := r.cred.RemoveIf(filepath.Base(p.Next), maxCredentialFileBytes, func(_ fs.FileInfo, raw []byte) bool {
			c, err := ParseCredentialFile(raw)
			return err == nil && c.Pairing == p.RedemptionID && c.Generation == p.NextGeneration
		})
		if err != nil {
			return err
		}
		if !removed && exists(p.Next) {
			r.res.Left = append(r.res.Left, p.Next)
		}
		p.Next, p.NextGeneration = "", 0
	}
	return nil
}

// Pair runs one pairing, or resumes an interrupted one.
func Pair(ctx context.Context, o PairOptions) (PairResult, error) {
	var res PairResult
	if !backup.HostedNamePattern.MatchString(o.Name) {
		return res, fmt.Errorf("the destination name %q is not 1 to 32 of a-z, 0-9 and -", o.Name)
	}
	if !backup.ValidInstallationID(o.InstallationID) {
		return res, fmt.Errorf("the Installation ID %q is not valid", o.InstallationID)
	}
	origin, err := httpsOrigin(o.Endpoint)
	if err != nil {
		return res, fmt.Errorf("the endpoint: %w", err)
	}
	r := &pairing{o: o, res: &res, after: o.after}
	if r.after == nil {
		r.after = func(string) error { return nil }
	}
	credDir := ""
	if o.CredentialOut != "" {
		if r.out, err = filepath.Abs(o.CredentialOut); err != nil {
			return res, err
		}
		credDir = filepath.Dir(r.out)
		if reservedName(filepath.Base(r.out)) {
			return res, fmt.Errorf("%s is a name pairing keeps for itself: choose another --credential-out", r.out)
		}
	} else {
		credDir = filepath.Dir(o.Host.DestinationsFile())
	}
	if r.state, err = backup.OpenTrusted(o.StateDir); err != nil {
		return res, err
	}
	defer r.state.Close()
	if abs, _ := filepath.Abs(credDir); filepath.Clean(abs) == r.state.Path() {
		r.cred = r.state
	} else {
		if r.cred, err = backup.OpenTrusted(credDir); err != nil {
			return res, err
		}
		defer r.cred.Close()
	}
	unlock, err := lockIn(r.state)
	if err != nil {
		return res, err
	}
	defer unlock()
	r.pending = filepath.Join(r.state.Path(), backup.PairingFile)
	if o.Host != nil {
		if raw, err := readRecordIn(r.state, backup.DetachFile); err != nil {
			return res, err
		} else if raw != nil {
			return res, ErrDetachPending
		}
	}
	var p *Pending
	if raw, err := readRecordIn(r.state, backup.PairingFile); err != nil {
		return res, err
	} else if raw != nil {
		if p, err = parsePending(raw, r.pending); err != nil {
			return res, err
		}
	}
	if p != nil && (p.Name != o.Name || p.Endpoint != origin || p.InstallationID != o.InstallationID || p.CredentialOut != r.out) {
		return res, fmt.Errorf("an interrupted pairing of %s to %s (%s) is pending: run pair again with the same --name, --endpoint, Installation ID and --credential-out, or remove %s", p.Name, p.Endpoint, p.InstallationID, r.pending)
	}
	// The exact output path, checked before any redemption: a file there
	// is refused, unless it is this pending pairing's own, unswitched file
	// (removed below only when it proves to be).
	if r.out != "" && r.cred.Exists(filepath.Base(r.out)) && !(p != nil && p.Next == r.out) {
		return res, fmt.Errorf("%s exists: the credential is written only to a new file", r.out)
	}
	// Already switched: finish steps 4 to 7, no code needed.
	if p != nil && p.Next != "" && o.Host != nil {
		if e, err := o.Host.Entry(o.Name); err != nil {
			return res, err
		} else if e != nil && e.CredentialPath(o.Host.DestinationsFile()) == p.Next {
			res.Resumed = true
			return r.finish(p, *e)
		}
	}
	var additional bool
	if o.Host != nil {
		if additional, err = o.Host.Additional(o.Name); err != nil {
			return res, err
		}
	}
	code, err := o.Code()
	if err != nil {
		return res, err
	}
	defer clear(code)
	sum := sha256.Sum256(code)
	codeSum := hex.EncodeToString(sum[:])
	if p != nil {
		res.Resumed = p.CodeSHA256 == codeSum
		// What this redemption wrote and never switched to goes: the
		// redemption ID proves who wrote it, not that its credential is
		// still the slot's current one, so a new attempt writes a new file
		// (the ADR's crash table).
		if err := r.cleanNext(p); err != nil {
			return res, err
		}
		if r.out != "" && r.cred.Exists(filepath.Base(r.out)) {
			return res, fmt.Errorf("%s exists and is not this pairing's: the credential is written only to a new file", r.out)
		}
		if !res.Resumed {
			p = nil // another code: a new redemption
		}
	}
	if p == nil {
		p = &Pending{Name: o.Name, Endpoint: origin, InstallationID: o.InstallationID, CodeSHA256: codeSum, CredentialOut: r.out}
		if p.RedemptionID, err = redemptionID(); err != nil {
			return res, err
		}
		if o.Host != nil {
			if e, err := o.Host.Entry(o.Name); err != nil {
				return res, err
			} else if e != nil {
				p.Previous = e.CredentialPath(o.Host.DestinationsFile())
				// Recorded for removal only when the file is bound to the
				// entry that names it: a misconfigured entry may name
				// another slot's file, which is left.
				if d, err := backup.OpenTrusted(filepath.Dir(p.Previous)); err == nil {
					if c, ok := credentialIn(d, filepath.Base(p.Previous)); ok && c.BoundTo(*e) == nil {
						p.PreviousPairing, p.PreviousGeneration = c.Pairing, c.Generation
					}
					d.Close()
				}
			}
		}
	}
	// One request in flight, its attempt written before it is sent.
	fresh := p.Attempt == 0
	p.Attempt++
	if err := r.save(p); err != nil {
		return res, err
	}
	if err := r.after("attempt"); err != nil {
		return res, err
	}
	// The exact output path once the record exists: on a volume that folds
	// names another way, it may now lead to the record itself. Nothing is
	// redeemed then.
	if r.out != "" && r.cred.Exists(filepath.Base(r.out)) {
		why := "exists"
		if own := r.aliasOfReserved(filepath.Base(r.out)); own != "" {
			why = "is " + own + " on this volume"
		}
		if fresh {
			r.state.Unlink(backup.PairingFile)
		}
		return res, fmt.Errorf("%s %s: choose another --credential-out; nothing was redeemed", r.out, why)
	}
	red, err := o.Control.Redeem(ctx, RedeemRequest{PairingCode: string(code), RedemptionID: p.RedemptionID, Attempt: p.Attempt, InstallationID: o.InstallationID, Release: o.Release})
	if err != nil {
		return res, err
	}
	res.Generation, res.Repaired, res.PortalURL = red.Generation, red.Repaired, red.PortalURL
	cred := CredentialFile{DeliveryCredential: red.DeliveryCredential, Endpoint: origin, InstallationRef: red.InstallationRef, Generation: red.Generation, Pairing: p.RedemptionID}
	// Steps 1 and 2: a new name, recorded, then the file put there without
	// replacing anything; a name that exists is left alone.
	for tries := 0; ; tries++ {
		base := filepath.Base(r.out)
		if r.out == "" {
			if base, err = CredentialFileName(o.Name, red.Generation); err != nil {
				return res, err
			}
		}
		p.Next, p.NextGeneration = filepath.Join(r.cred.Path(), base), red.Generation
		if err := r.save(p); err != nil {
			return res, err
		}
		if err := r.after("record"); err != nil {
			return res, err
		}
		// A temporary file still recorded goes first: a new one is never
		// recorded over it.
		if err := r.cleanTemp(p); err != nil {
			return res, err
		}
		err := InstallCredentialFile(r.cred, base, cred, o.Mode, o.GID, func(temp string, id backup.FileID) error {
			if temp != "" && p.Temp != "" {
				return fmt.Errorf("the pending record still names the temporary file %s", p.Temp)
			}
			p.Temp, p.TempID = temp, nil
			if temp != "" {
				p.TempID = &id
			}
			return r.save(p)
		})
		if errors.Is(err, ErrNameTaken) && r.out == "" && tries < 8 {
			res.Left = append(res.Left, p.Next)
			continue
		}
		if errors.Is(err, ErrNameTaken) {
			return res, fmt.Errorf("%s exists: the credential is written only to a new file", p.Next)
		}
		if err != nil {
			return res, err
		}
		break
	}
	if err := r.after("file"); err != nil {
		return res, err
	}
	entry := backup.HostedDestination{Name: o.Name, Additional: additional, Endpoint: origin, InstallationID: o.InstallationID,
		InstallationRef: red.InstallationRef, DeliveryCredentialFile: filepath.Base(p.Next), ArchiveStore: o.ArchiveStore}
	if r.out != "" {
		res.Entry = entry
		return res, r.state.Unlink(backup.PairingFile)
	}
	if err := o.Host.Install(r.cred, entry); err != nil {
		return res, err
	}
	if err := r.after("switch"); err != nil {
		return res, err
	}
	return r.finish(p, entry)
}

// finish is steps 4 to 7, once the entry names the new file.
func (r *pairing) finish(p *Pending, entry backup.HostedDestination) (PairResult, error) {
	res := r.res
	res.Entry = entry
	if res.PortalURL == "" {
		res.PortalURL = PortalURL(entry.Origin(), entry.InstallationRef)
	}
	if !entry.Additional {
		if err := r.o.Host.Select(entry); err != nil {
			return *res, err
		}
	}
	if err := r.after("select"); err != nil {
		return *res, err
	}
	// The previous file goes only when it still holds what this pairing
	// recorded of it.
	if p.Previous != "" && p.Previous != p.Next {
		removed := false
		if p.PreviousPairing != "" {
			var err error
			removed, err = removeCredential(p.Previous, func(c CredentialFile) bool {
				return c.Pairing == p.PreviousPairing && c.Generation == p.PreviousGeneration
			})
			if err != nil {
				return *res, err
			}
		}
		if !removed && exists(p.Previous) {
			res.Left = append(res.Left, p.Previous)
		}
	}
	if err := r.after("previous"); err != nil {
		return *res, err
	}
	if err := r.state.Unlink(backup.PairingFile); err != nil {
		return *res, err
	}
	if err := r.state.Sync(); err != nil {
		return *res, err
	}
	if err := r.after("pending"); err != nil {
		return *res, err
	}
	res.Running, res.ActivateErr = r.o.Host.Activate(!entry.Additional)
	return *res, nil
}

// redemptionID is a new redemption's ID: 32 random bytes, base64url.
func redemptionID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ReadCode reads a Pairing Code: the first line, trimmed, of a vlbp_ form.
func ReadCode(raw []byte) ([]byte, error) {
	line, _, _ := strings.Cut(string(raw), "\n")
	line = strings.TrimSpace(line)
	if !pairingCodePattern.MatchString(line) {
		return nil, errors.New("the Pairing Code is not a vlbp_ code (paste it from the portal on standard input)")
	}
	return []byte(line), nil
}
