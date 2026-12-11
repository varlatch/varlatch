// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage/wal"
)

// The WAL a clean stop removed is excused once, and only after the startup
// comparison: an unexplained cycle before it or after it is still a gap.
func TestVerifiedRestartExcusesOneMissingWAL(t *testing.T) {
	open := func(t *testing.T) (*DB, *CaptureAnomaly) {
		path := filepath.Join(t.TempDir(), "restart.db")
		db, err := Open(bg, Options{Path: path, PassiveEvery: time.Hour, Capture: &CaptureOptions{Enabled: true}})
		if err != nil {
			t.Fatal(err)
		}
		initTestTable(t, db)
		saved := db.CaptureCursor()
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		var seen CaptureAnomaly
		db, err = Open(bg, Options{Path: path, PassiveEvery: time.Hour, Capture: &CaptureOptions{
			Enabled: true, Resume: &saved,
			OnResult: func(_ wal.Result, _ error, a CaptureAnomaly) bool { seen |= a; return false },
		}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		if _, err := db.CaptureCatchUp(); err != nil {
			t.Fatal(err)
		}
		if got := db.CaptureCursor(); got != saved {
			t.Fatalf("cursor = %s, want the saved %s", got, saved)
		}
		return db, &seen
	}
	commit := func(t *testing.T, db *DB) {
		t.Helper()
		if err := db.Write(bg, func(tx *Tx) error {
			_, err := tx.ExecContext(bg, "INSERT INTO kv (v) VALUES (x'01')")
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("not verified", func(t *testing.T) {
		db, seen := open(t)
		commit(t, db)
		if *seen&AnomalyCycleGap == 0 {
			t.Fatalf("anomaly = %b, want a cycle gap", *seen)
		}
	})
	t.Run("verified", func(t *testing.T) {
		db, seen := open(t)
		if !db.MarkCaptureVerified(db.CaptureGeneration()) {
			t.Fatal("not marked")
		}
		commit(t, db)
		commit(t, db)
		if *seen != AnomalyNone {
			t.Fatalf("anomaly = %b, want none", *seen)
		}
		// As if the capture had missed whole cycles since.
		c := db.capture.(*SyncWALCapture)
		c.mu.Lock()
		c.capturer.Cursor.Salt1++
		c.capturer.Cursor.CkptSeq += 7
		c.mu.Unlock()
		commit(t, db)
		if *seen&AnomalyCycleGap == 0 {
			t.Fatalf("anomaly = %b, want a cycle gap", *seen)
		}
	})
}
