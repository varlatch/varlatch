// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// Unpairing ("On the host"): `varlatch admin backup unpair` detaches the
// destination before it removes anything:
//
//  0. the detach record, synced, in the trusted state directory beside
//     varlatchd.conf (never a place varlatchd.conf decides): from then on
//     it, not the entry, says what is being detached, which destinations
//     file it is in, and whether it was the named one; varlatchd never
//     delivers to what it names;
//  1. in the hosted-only layout, varlatchd.conf without backup_destination
//     and backup_destinations_file (both: with only the first gone, its
//     default would select an entry named offsite);
//  2. the running varlatchd deselects the destination, and the delivery in
//     flight, if any, ends. If a varlatchd runs and this fails, unpair
//     stops here and removes nothing;
//  3. the destination's progress records are marked unpaired, each keeping
//     its prior state;
//  4. the destinations file without the entry;
//  5. the credential file the record names, only when it is a regular
//     file bound to the record's identity;
//  6. client-side replication to it turned off, and its credential
//     removed;
//  7. the detach record deleted.
//
// It does not revoke the credential at the service: protocol v1 has no call
// for that.

// UnpairHost is what an unpair changes on a host.
type UnpairHost interface {
	// DestinationsFile is the destinations file varlatchd.conf names now
	// (or the default): where a new unpair finds the entry. A resumed one
	// uses the file its record kept.
	DestinationsFile() string
	Entry(file, name string) (*backup.HostedDestination, error)
	// Deselect removes the selection from varlatchd.conf when it names
	// name in the destinations file file, the record's (step 1); whether
	// it changed the file. When varlatchd.conf names name in another
	// destinations file, it changes nothing and refuses
	// (backup.ErrDetachMismatch).
	Deselect(file, name string) (bool, error)
	// Detach is steps 2 and 3, one call: through the running varlatchd
	// (which must answer when it runs), else offline. reload asks it to
	// read the selection again. It returns how many of the destination's
	// records were queued, accepted or pending.
	Detach(r backup.DetachRecord, reload bool) (UnpairCounts, error)
	// Remove replaces the record's destinations file without the entry the
	// record names (step 4), read and rewritten in one trusted directory,
	// only while that entry is the destination recorded
	// (backup.Destinations.RemoveRecorded); no entry is nothing to do.
	Remove(r backup.DetachRecord) error
	// CleanReplica is step 6. A run after an interruption repeats it.
	CleanReplica(r backup.DetachRecord) error
}

// UnpairCounts are the destination's records that were still under way.
type UnpairCounts struct {
	Queued   int `json:"queued"`
	Accepted int `json:"accepted"`
	Pending  int `json:"pending"`
}

// UnpairResult is what an unpair did.
type UnpairResult struct {
	Record  backup.DetachRecord
	Resumed bool
	Counts  UnpairCounts
	// Left is a credential file left alone: not a regular file bound to
	// the destination, or not in a trusted directory.
	Left string
}

// ErrNotPaired is an unpair with nothing to detach.
var ErrNotPaired = errors.New("no hosted destination of that name is configured, and no unpair is unfinished")

// Unpair detaches the hosted destination name, or finishes an
// interrupted unpair (from its record, even when the entry is gone).
// stateDir is varlatchd.conf's directory and config its absolute path:
// the record is bound to it, and a resume for another configuration is
// refused. Both the state directory and the destinations file's
// directory must be trusted, checked at every run. gid is the service's
// group (the record is root:<gid> 0640; -1 keeps 0600).
func Unpair(stateDir, config, name string, host UnpairHost, gid int, after func(step string) error) (UnpairResult, error) {
	var res UnpairResult
	if after == nil {
		after = func(string) error { return nil }
	}
	if !filepath.IsAbs(config) {
		return res, fmt.Errorf("the configuration path %q is not absolute", config)
	}
	state, err := backup.OpenTrusted(stateDir)
	if err != nil {
		return res, err
	}
	defer state.Close()
	unlock, err := lockIn(state)
	if err != nil {
		return res, err
	}
	defer unlock()
	recordPath := filepath.Join(state.Path(), backup.DetachFile)
	raw, err := readRecordIn(state, backup.DetachFile)
	if err != nil {
		return res, err
	}
	var rec *backup.DetachRecord
	if raw != nil {
		var r backup.DetachRecord
		if decodeStrictFile(raw, &r) != nil || r.Name == "" || r.Endpoint == "" || r.InstallationRef == "" ||
			!filepath.IsAbs(r.DestinationsFile) || !filepath.IsAbs(r.DeliveryCredentialFile) || r.Config == "" {
			return res, fmt.Errorf("the detach record %s is not valid", recordPath)
		}
		rec = &r
		res.Resumed = true
		if rec.Config != config {
			return res, fmt.Errorf("the unfinished unpair recorded in %s is for %s, not %s: run unpair with --config %s", recordPath, rec.Config, config, rec.Config)
		}
		if rec.Name != name {
			return res, fmt.Errorf("an unfinished unpair of %s is recorded (%s): run unpair --name %s to finish it", rec.Name, recordPath, rec.Name)
		}
		if err := backup.TrustedDir(filepath.Dir(rec.DestinationsFile)); err != nil {
			return res, err
		}
	} else {
		file, err := filepath.Abs(host.DestinationsFile())
		if err != nil {
			return res, err
		}
		if err := backup.TrustedDir(filepath.Dir(file)); err != nil {
			return res, err
		}
		e, err := host.Entry(file, name)
		if err != nil {
			return res, err
		}
		if e == nil {
			return res, ErrNotPaired
		}
		cred, err := filepath.Abs(e.CredentialPath(file))
		if err != nil {
			return res, err
		}
		rec = &backup.DetachRecord{Name: e.Name, Endpoint: e.Origin(), InstallationRef: e.InstallationRef,
			DeliveryCredentialFile: cred, DestinationsFile: file, HostedOnly: !e.Additional, Config: config}
		// root:<service group> 0640: varlatchd reads it. No secret is in it.
		if err := writeRecordIn(state, backup.DetachFile, rec, gid); err != nil {
			return res, err
		}
	}
	res.Record = *rec
	if err := after("record"); err != nil {
		return res, err
	}
	// The entry at the recorded name, if there is one still, must be the
	// destination recorded: a replacement (another endpoint or
	// installation) is neither deselected nor removed.
	if e, err := host.Entry(rec.DestinationsFile, rec.Name); err != nil {
		return res, err
	} else if e != nil && !rec.Bound(*e) {
		return res, fmt.Errorf("%w (%s in %s)", backup.ErrDetachMismatch, rec.Name, rec.DestinationsFile)
	}
	changed, err := host.Deselect(rec.DestinationsFile, rec.Name)
	if err != nil {
		return res, err
	}
	if err := after("deselect"); err != nil {
		return res, err
	}
	// In the hosted-only layout the running selection is read again on
	// every attempt: a retry after step 1 finds varlatchd.conf already
	// changed, and the daemon may not have taken it.
	if res.Counts, err = host.Detach(*rec, changed || rec.HostedOnly); err != nil {
		// Steps 0 and 1 are done: never "nothing was changed". Status and
		// doctor show the unfinished unpair.
		return res, fmt.Errorf("the unpair of %s is unfinished: nothing is delivered to it any more (its detach record is written), but varlatchd did not detach it (%w), so its entry and Delivery Credential file are not removed yet; run sudo varlatch admin backup unpair --name %s again to resume it (after restarting varlatchd if it keeps failing)", rec.Name, err, rec.Name)
	}
	if err := after("detach"); err != nil {
		return res, err
	}
	if err := host.Remove(*rec); err != nil {
		return res, err
	}
	if err := after("entry"); err != nil {
		return res, err
	}
	removed, err := removeCredential(rec.DeliveryCredentialFile, func(c CredentialFile) bool {
		o, err := httpsOrigin(c.Endpoint)
		return err == nil && o == rec.Endpoint && c.InstallationRef == rec.InstallationRef
	})
	if err != nil {
		return res, err
	}
	if !removed && exists(rec.DeliveryCredentialFile) {
		res.Left = rec.DeliveryCredentialFile
	}
	if err := after("file"); err != nil {
		return res, err
	}
	if err := host.CleanReplica(*rec); err != nil {
		return res, err
	}
	if err := after("replica"); err != nil {
		return res, err
	}
	if err := state.Unlink(backup.DetachFile); err != nil {
		return res, err
	}
	return res, state.Sync()
}
