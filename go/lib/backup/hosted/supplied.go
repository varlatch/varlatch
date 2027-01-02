// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"errors"
	"fmt"
	"time"
)

// The verification record of a web upgrade on a hosted-only installation
// (ADR-0040): the snapshot run checks the pre-upgrade archive's hosted copy
// with a read credential the Installation Admin pasted, and records the
// result in that archive's progress record (its remote check, source
// supplied-credential, with the request ID). Root's host helper never
// receives the credential: before the stop it reads that record itself, as
// untrusted input, and goes ahead only when it is about this request, the
// archive its run made, that archive's confirmed version, the bytes root
// kept, and this run.

// The sources of a remote check (RemoteCheck.Source).
const (
	// SourceCredentialFile is a token or key given at invocation, in a
	// file root read.
	SourceCredentialFile = "credential-file"
	// SourceSupplied is a web upgrade's pasted credential.
	SourceSupplied = "supplied-credential"
)

// MaxProgressBytes bounds a progress record: root's read of it too.
const MaxProgressBytes = maxProgressBytes

// ParseProgress reads a progress record's bytes exactly: an unknown
// member, a member twice or a value of the wrong type refuses it.
func ParseProgress(raw []byte) (*Progress, error) {
	var p Progress
	if len(raw) > maxProgressBytes {
		return nil, errors.New("the progress record is larger than one can be")
	}
	if err := decodeStrictFile(raw, &p); err != nil || !uuidPattern.MatchString(p.ArchiveID) {
		return nil, errors.New("the progress record is not valid")
	}
	return &p, nil
}

// SuppliedWant is what root expects of the verification record: its own
// request, the archive its run returned, the SHA-256 it computed over its
// kept copy, and its clock at the run's start and now.
type SuppliedWant struct {
	RequestID string
	ArchiveID string
	SHA256    string
	Start     time.Time
	Now       time.Time
}

// ErrNotVerified is a verification record that does not let the upgrade
// go ahead.
var ErrNotVerified = errors.New("the hosted copy of the pre-upgrade archive was not verified for this request")

// Check is root's re-check of the record p ("The gate, re-checked by root"):
// every condition, or the upgrade is refused before the stop. The record
// carries ms precision, so the run's start is taken at the ms.
func (w SuppliedWant) Check(p *Progress) error {
	refuse := func(why string) error { return fmt.Errorf("%w: %s", ErrNotVerified, why) }
	if p == nil {
		return refuse("there is no verification record")
	}
	r := p.Remote
	switch {
	case p.ArchiveID != w.ArchiveID:
		return refuse("the record is another archive's")
	case r == nil:
		return refuse("the record holds no remote check")
	case r.Source != SourceSupplied:
		return refuse("the remote check is not the pasted credential's")
	case r.RequestID != w.RequestID:
		return refuse("the remote check is another request's")
	case p.Confirmed == nil || r.VersionID == "" || r.VersionID != p.Confirmed.VersionID:
		return refuse("the remote check is not of the confirmed version")
	case !sha256Pattern.MatchString(w.SHA256) || r.SHA256 != w.SHA256:
		return refuse("the remote check is not of the bytes root kept")
	case !r.Passed():
		return refuse(fmt.Sprintf("the hosted copy failed its check (integrity %t, compatibility %t, Root KEK match %t)", r.Integrity, r.Compatibility, r.KeyMatch))
	}
	at, err := time.Parse(time.RFC3339Nano, r.CheckedAt)
	switch {
	case err != nil:
		return refuse("the remote check's time cannot be read")
	case at.Before(w.Start.Truncate(time.Millisecond)):
		return refuse("the remote check is older than this run")
	case at.After(w.Now):
		return refuse("the remote check is dated after the helper's clock")
	}
	return nil
}
