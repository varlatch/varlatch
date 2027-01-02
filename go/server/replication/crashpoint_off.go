// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !crashpoint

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

func crashPoint(*storage.DB, string) {}

func baseSealPace(*storage.DB, int64) func(int64) error { return nil }

func writeJournalRecord(f *os.File, buf []byte) error {
	_, err := f.Write(buf)
	return err
}
