// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/migration/manifest"
)

// reverseTestBuild lets a reverse migration start from a varlatchd whose
// data does not go back to the TypeScript release: true in the test builds
// that reverse this release's varlatchd on purpose (the rehearsal and
// reversetest tags, reverseguard_testbuild.go: G5's reverse cases and the
// rehearsals that reverse)
// and in this package's own tests (reverseguard_init_test.go). A release
// build never sets it.
var reverseTestBuild bool

// reverseRefusal is why this varlatchd starts no reverse migration (ADR-0068
// Decision 8): its schema holds data a reverse does not carry back to the
// TypeScript release (manifest.LastReversibleSchema; from schema 11 the
// viewer role, which the TypeScript membership CHECK refuses). It is held
// before a reverse barrier opens and before any reverse export, live or on
// a stopped varlatchd's database, whatever the migration's journal says (a
// journal an older varlatch opened records no end of its window). nil when
// the data goes back.
func reverseRefusal() error {
	if db.SchemaVersion <= manifest.LastReversibleSchema || reverseTestBuild {
		return nil
	}
	return fmt.Errorf("this varlatchd's database is of schema %d, whose data a reverse migration does not carry back to the TypeScript release (schema %d and earlier only): no reverse migration starts from it", db.SchemaVersion, manifest.LastReversibleSchema)
}

// stampIrreversibleWindow records in dataDir's journal that an open
// migration has no rollback window, when this varlatchd's data does not go
// back (reverseRefusal) and the journal does not say so yet: windowEnded,
// this release and now. It is the Go side's record, as an upgrade's is
// (EndRollbackWindow): immutable once written (admin migrate state --write
// keeps it and refuses another), and the one varlatch migrate copies into
// the source's journal. Every varlatch reads it before it would start a
// reverse, an older one included. Done by the journal's writers that hold
// the data directory's lock: admin migrate open (in the varlatchd that
// holds it, or offline under it) and an offline admin migrate state
// --write. A read never writes it. The record is not what keeps the
// reverse from such data: reverseRefusal is, whatever the journal says.
func stampIrreversibleWindow(dataDir string) error {
	if reverseRefusal() == nil {
		return nil
	}
	raw, err := windowToStamp(dataDir)
	if err != nil || raw == nil {
		return err
	}
	b, err := withWindow(raw, windowEnded{Release: buildinfo.Version, At: time.Now().UTC().Format(time.RFC3339Nano)})
	if err != nil {
		return err
	}
	owner := -1
	if st, err := os.Stat(dataDir); err == nil {
		owner = statOwner(st)
	}
	return writeDurably(filepath.Join(dataDir, JournalFile), append(b, '\n'), owner)
}

// windowToStamp is dataDir's journal when it is open and records no end of
// its window (stampIrreversibleWindow writes one), nil otherwise.
func windowToStamp(dataDir string) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Join(dataDir, JournalFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	h, err := parseJournal(raw)
	if err != nil || h.Phase != "open" {
		return nil, err
	}
	if w, err := journalWindow(raw); err != nil || w != nil {
		return nil, err
	}
	return raw, nil
}
