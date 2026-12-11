// SPDX-License-Identifier: Apache-2.0

package upgrade

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// A web upgrade on a hosted-only installation (ADR-0040; ADR-0065). The
// upgrade gate is unchanged: an actual retrieval and restore check of the
// pre-upgrade archive. The Delivery Credential cannot read, so the
// Installation Admin pasted a read credential, which varlatchd holds and root
// never receives. Root passes the request's ID to the snapshot run
// (`--request`), which claims the credential and records its check in the
// archive's hosted progress record; then root reads that record itself, as
// untrusted input, from a name it derives itself, and goes ahead only when it
// is about this request, the archive its run made, that archive's confirmed
// version, the SHA-256 of root's own kept copy, and a pass from this run.

// Supplied is that check of one request.
type Supplied struct {
	RequestID string
	// IdentityKey names the named hosted destination's progress records:
	// from the destinations file, root's (HostedOnly).
	IdentityKey string
}

// archiveIDPattern is an archive ID: a lowercase UUID (version 4).
var archiveIDPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)

var identityKeyPattern = regexp.MustCompile(`^[a-f0-9]{16}$`)

// Check re-reads the verification record of archiveID in dataDir's backup
// directory against root's own facts: the SHA-256 of its kept copy (sum),
// its clock at the run's start and now. Anything else refuses the upgrade
// before the stop.
func (s *Supplied) Check(dataDir, archiveID, sum string, start, now time.Time) error {
	if !archiveIDPattern.MatchString(archiveID) {
		return fmt.Errorf("%w: the run named no archive ID root accepts", hosted.ErrNotVerified)
	}
	if !identityKeyPattern.MatchString(s.IdentityKey) {
		return fmt.Errorf("%w: no hosted destination identity", hosted.ErrNotVerified)
	}
	raw, err := readRecord(dataDir, archiveID+".hosted-"+s.IdentityKey+".json")
	if err != nil {
		return fmt.Errorf("%w: its record cannot be read: %v", hosted.ErrNotVerified, err)
	}
	p, err := hosted.ParseProgress(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", hosted.ErrNotVerified, err)
	}
	return hosted.SuppliedWant{RequestID: s.RequestID, ArchiveID: archiveID, SHA256: sum, Start: start, Now: now}.Check(p)
}

// errRecord is a record that is not a regular file of the data
// directory's owner, with one link, of at most MaxProgressBytes.
var errRecord = errors.New("not a regular file of the data directory's owner with one link and at most 16 KiB")

// HostedOnly reads varlatchd.conf at configPath, as varlatchd reads it,
// for the backup selection (backup.ConfiguredHostedOnly): whether
// backup_destination names a hosted entry of backup_destinations_file (the
// hosted-only layout), and that entry's identity key. Both files are
// root's.
func HostedOnly(configPath string) (identityKey string, hostedOnly bool, err error) {
	return backup.ConfiguredHostedOnly(configPath)
}
