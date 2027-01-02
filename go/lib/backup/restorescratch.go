// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"errors"
	"os"
	"path/filepath"
)

// What an offline restore makes in the data directory and does not keep.
// A restore that is killed leaves what it had: a whole plain copy of the
// installation's database. None of it is ever used again, not even to
// resume: a restore run again makes its own anew.
const (
	// RestoreWork is a restore of an archive given as a file.
	RestoreWork = ".restore-work"
	// RestoreCheckWork is restore --check, which runs beside a varlatchd,
	// without the data directory's lock (LockRestoreCheck).
	RestoreCheckWork = ".restore-check"
	// RestoreChoiceWork holds the copies a restore chooses among.
	RestoreChoiceWork = ".restore-choice-work"
	// RestoreReplicaWork is a restore of one replica point.
	RestoreReplicaWork = ".restore-replica-work"
	// RestoreDownloadWork holds the copies a hosted restore downloaded.
	RestoreDownloadWork = ".restore-download-work"
	// RestoreStaged is the database on its way into place.
	RestoreStaged = "varlatch.db.restore"
)

// RestoreScratch is all of it: the one list of what a restore may leave.
var RestoreScratch = []string{RestoreWork, RestoreCheckWork, RestoreChoiceWork, RestoreReplicaWork, RestoreDownloadWork, RestoreStaged}

// ErrRestoreCheckRunning means another restore --check has the scratch
// directory.
var ErrRestoreCheckRunning = errors.New("another check of an archive is running on this data directory")

// RemoveRestoreScratch removes what any restore left in a data directory,
// except the scratch of a check that runs. The caller holds the directory's
// lock, so no restore runs but its own, whose copy it no longer needs. A
// link in scratch's place is removed, never followed.
func RemoveRestoreScratch(dir string) error {
	var errs []error
	for _, name := range RestoreScratch {
		path := filepath.Join(dir, name)
		if name == RestoreCheckWork {
			errs = append(errs, removeStaleCheck(path))
			continue
		}
		errs = append(errs, os.RemoveAll(path))
	}
	return errors.Join(errs...)
}
