// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build crashpoint

package replication

import (
	"os"

	"github.com/varlatch/varlatch/go/lib/storage"
)

const (
	CrashSealMid           = "replica_seal_mid"
	CrashSealBeforeJournal = "replica_seal_before_journal"
	CrashSealBeforeState   = "replica_seal_before_state"
	CrashBaseMidSnapshot   = "replica_base_mid_snapshot"
	CrashBaseMidSeal       = "replica_base_mid_seal"
	CrashBaseBeforeState   = "replica_base_before_state"
	CrashBetweenTicks      = "replica_between_ticks"
	CrashJournalMidWrite   = "replica_journal_mid_write"
)

func crashPoint(db *storage.DB, point string) {
	if point != "" {
		storage.CrashPoint(db, point)
	}
}

func baseSealPace(db *storage.DB, rawBytes int64) func(int64) error {
	return func(done int64) error {
		if done > rawBytes {
			storage.CrashPoint(db, CrashBaseMidSeal)
		}
		return nil
	}
}

// writeJournalRecord writes a full journal record, splitting at the midpoint
// when VARLATCH_CRASHPOINT_PAUSE targets CrashJournalMidWrite so SIGKILL leaves
// a genuine torn record on disk.
func writeJournalRecord(f *os.File, buf []byte) error {
	if os.Getenv("VARLATCH_CRASHPOINT_PAUSE") == CrashJournalMidWrite && len(buf) > 8 {
		mid := len(buf) / 2
		if _, err := f.Write(buf[:mid]); err != nil {
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
		storage.CrashPoint(nil, CrashJournalMidWrite)
		_, err := f.Write(buf[mid:])
		return err
	}
	_, err := f.Write(buf)
	if err == nil {
		storage.CrashPoint(nil, CrashJournalMidWrite)
	}
	return err
}
