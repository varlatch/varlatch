// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage/wal"
)

// TestTempOnlyNoFalseBreakAndDDLCorruptBreaks verifies:
//   - A standalone batch writing only to an existing TEMP table must not raise
//     a false chain break on a quiet database.
//   - Corrupting the WAL commit frame appended by a DDL batch (CREATE INDEX)
//     must fail closed with AnomalyError.
func TestTempOnlyNoFalseBreakAndDDLCorruptBreaks(t *testing.T) {
	t.Run("temp_only_batch_no_false_break", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "s3-temp.db")
		var anomalies atomic.Uint32
		rec := &pageRecorder{}
		db, err := Open(context.Background(), Options{
			Path:         dbPath,
			PassiveEvery: 10 * time.Second,
			Capture: &CaptureOptions{
				Enabled:  true,
				Consumer: rec,
				OnResult: func(_ wal.Result, _ error, a CaptureAnomaly) bool {
					anomalies.Or(uint32(a))
					return false
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		initTestTable(t, db)
		if !db.CaptureEnabled() {
			t.Fatal("capture disabled unexpectedly during initTestTable")
		}
		if err := db.Write(context.Background(), func(tx *Tx) error {
			if _, err := tx.ExecContext(bg, `CREATE TEMP TABLE scratch (id INTEGER PRIMARY KEY, val TEXT)`); err != nil {
				return err
			}
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (1, ?)`, []byte("baseline"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if anomalies.Load() != 0 {
			t.Fatalf("unexpected baseline anomaly: %d", anomalies.Load())
		}
		commitsBefore := db.CaptureStats().CommitsCaptured

		// Standalone write touching only the existing TEMP table: main WAL has no new commit.
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO temp.scratch (id, val) VALUES (1, 'only-temp')`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if got := CaptureAnomaly(anomalies.Load()); got != AnomalyNone {
			t.Fatalf("TEMP-only write raised false chain break: anomaly=%d", got)
		}
		if got := db.CaptureStats().CommitsCaptured; got != commitsBefore {
			t.Fatalf("TEMP-only write changed CommitsCaptured %d -> %d", commitsBefore, got)
		}
	})

	t.Run("ddl_create_index_corrupt_commit_frame_breaks", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "s3-ddl.db")
		var anomalies atomic.Uint32
		db, err := Open(context.Background(), Options{
			Path:         dbPath,
			PassiveEvery: 10 * time.Second,
			Capture: &CaptureOptions{
				Enabled: true,
				OnResult: func(_ wal.Result, _ error, a CaptureAnomaly) bool {
					anomalies.Or(uint32(a))
					return false
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		initTestTable(t, db)
		if !db.CaptureEnabled() {
			t.Fatal("capture disabled unexpectedly during initTestTable")
		}
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (1, ?)`, []byte("seed-for-index"))
			return err
		}); err != nil {
			t.Fatal(err)
		}

		// Corrupt the newly appended commit frame right after CREATE INDEX commits.
		var once sync.Once
		db.testHookBeforeCommitCapture = func() {
			once.Do(func() {
				raw, rerr := os.ReadFile(dbPath + "-wal")
				if rerr == nil && len(raw) > 100 {
					raw[len(raw)-50] ^= 0xff
					_ = os.WriteFile(dbPath+"-wal", raw, 0o600)
				}
			})
		}
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `CREATE INDEX idx_kv_v ON kv(v)`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if CaptureAnomaly(anomalies.Load())&AnomalyError == 0 {
			t.Fatalf("corrupt WAL commit frame after CREATE INDEX did not break chain: anomalies=%d", anomalies.Load())
		}
	})
}

// TestAbandonedFrameAfterNoOpAndSnapshotBaseFinalBoundary verifies:
//   - An abandoned unpublished foreign transaction (changing a low page and
//     ending with a high page whose bytes match the live snapshot) written
//     after a no-op SELECT batch is never delivered to PageConsumer.
//   - An abandoned unpublished foreign commit frame appended at the final
//     SnapshotBase step boundary is never delivered, does not advance
//     EndCommit, and leaves the base snapshot exact.
func TestAbandonedFrameAfterNoOpAndSnapshotBaseFinalBoundary(t *testing.T) {
	t.Run("abandoned_frame_after_noop_batch_not_delivered", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "s4-noop.db")
		rec := &pageRecorder{}
		db, err := Open(context.Background(), Options{
			Path:         dbPath,
			PassiveEvery: 10 * time.Second,
			Capture: &CaptureOptions{
				Enabled:  true,
				Consumer: rec,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		initTestTable(t, db)
		if !db.CaptureEnabled() {
			t.Fatal("capture disabled unexpectedly during initTestTable")
		}
		for i := 1; i <= 4; i++ {
			if err := db.Write(context.Background(), func(tx *Tx) error {
				_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (?, ?)`, i, bytes.Repeat([]byte{byte(i)}, 3000))
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}

		var pageCount uint32
		var highPageBytes []byte
		if err := db.Reader().QueryRow(`PRAGMA page_count`).Scan(&pageCount); err != nil {
			t.Fatal(err)
		}
		if pageCount < 3 {
			t.Fatalf("expected at least 3 pages, got %d", pageCount)
		}
		if err := db.Reader().QueryRow(`SELECT data FROM sqlite_dbpage WHERE pgno = ?`, pageCount).Scan(&highPageBytes); err != nil {
			t.Fatal(err)
		}

		commitsBefore := len(rec.slice(0, 1000))
		forgedLowPage := bytes.Repeat([]byte{0xde}, len(highPageBytes))
		var once sync.Once
		db.testHookBeforeCommitCapture = func() {
			once.Do(func() {
				// Simulate a foreign writer that wrote a 2-frame transaction changing
				// page 2 and restoring the highest page to its exact live bytes,
				// then died before publishing the WAL index.
				appendSyntheticWALCommitFrame(t, dbPath+"-wal", 2, 0, forgedLowPage)
				appendSyntheticWALCommitFrame(t, dbPath+"-wal", pageCount, pageCount, highPageBytes)
			})
		}
		// Run a SELECT-only no-op batch.
		if err := db.Write(context.Background(), func(tx *Tx) error {
			var n int
			return tx.QueryRowContext(bg, `SELECT COUNT(*) FROM kv`).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		db.testHookBeforeCommitCapture = nil

		gotCommits := rec.slice(int64(commitsBefore), 1000)
		if len(gotCommits) != 0 {
			t.Fatalf("abandoned foreign transaction after no-op batch delivered %d commits, want 0", len(gotCommits))
		}
		for _, cm := range gotCommits {
			for _, data := range cm.Pages {
				if bytes.Equal(data, forgedLowPage) {
					t.Fatal("forged low page from abandoned foreign transaction reached PageConsumer")
				}
			}
		}
	})

	t.Run("abandoned_frame_at_snapshot_base_final_boundary_not_delivered", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "s4-snap-boundary.db")
		rec := &pageRecorder{}
		db, err := Open(context.Background(), Options{
			Path:         dbPath,
			PassiveEvery: 10 * time.Second,
			Capture: &CaptureOptions{
				Enabled:  true,
				Consumer: rec,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		initTestTable(t, db)
		if !db.CaptureEnabled() {
			t.Fatal("capture disabled unexpectedly during initTestTable")
		}
		for i := 1; i <= 4; i++ {
			if err := db.Write(context.Background(), func(tx *Tx) error {
				_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (?, ?)`, i, bytes.Repeat([]byte{byte(i)}, 2000))
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}

		var pageCount uint32
		if err := db.Reader().QueryRow(`PRAGMA page_count`).Scan(&pageCount); err != nil {
			t.Fatal(err)
		}
		commitsBefore := len(rec.slice(0, 1000))
		abandonedMarker := bytes.Repeat([]byte{0xcd}, 4096)
		var once sync.Once
		db.testHookAfterSnapshotStep = func() {
			once.Do(func() {
				appendSyntheticWALCommitFrame(t, dbPath+"-wal", 2, pageCount, abandonedMarker)
			})
		}

		dest := filepath.Join(dir, "snap-base.db")
		base, err := db.SnapshotBase(context.Background(), dest, Unpaced, nil, nil)
		db.testHookAfterSnapshotStep = nil
		if err != nil {
			t.Fatalf("SnapshotBase failed: %v", err)
		}
		if base.EndCommit != base.StartCommit {
			t.Fatalf("abandoned tail at SnapshotBase final boundary advanced EndCommit %d -> %d", base.StartCommit, base.EndCommit)
		}
		gotCommits := rec.slice(int64(commitsBefore), 1000)
		if len(gotCommits) != 0 {
			t.Fatalf("abandoned tail at SnapshotBase final boundary delivered %d commits, want 0", len(gotCommits))
		}
		// Verify the pinned snapshot file matches the live database.
		snapDB, err := sql.Open("sqlite", fileURI(dest, "_pragma=query_only(1)"))
		if err != nil {
			t.Fatal(err)
		}
		defer snapDB.Close()
		var cnt int
		if err := snapDB.QueryRow(`SELECT COUNT(*) FROM kv`).Scan(&cnt); err != nil || cnt != 4 {
			t.Fatalf("snapshot base content check failed: cnt=%d err=%v", cnt, err)
		}
	})
}

// TestDisableBarrierDuringInFlightStagingLimitStop verifies that calling
// SetCaptureEnabled(false) while a staging-limit stop result is paused before
// delivery invalidates the pending delivery so OnResult never runs after
// SetCaptureEnabled(false) returns.
func TestDisableBarrierDuringInFlightStagingLimitStop(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "s5-staging-disable.db")
	var disabled atomic.Bool
	var staleStopDelivered atomic.Int64

	db, err := Open(context.Background(), Options{
		Path:         dbPath,
		PassiveEvery: 10 * time.Second,
		Capture: &CaptureOptions{
			Enabled:         true,
			MaxStagingBytes: 24 << 10,
			OnResult: func(_ wal.Result, _ error, a CaptureAnomaly) bool {
				if disabled.Load() {
					staleStopDelivered.Add(1)
				}
				return false
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	initTestTable(t, db)
	if !db.CaptureEnabled() {
		t.Fatal("capture disabled unexpectedly during initTestTable")
	}

	sc := db.capture.(*SyncWALCapture)
	paused := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	sc.testHookBeforeDeliver = func() {
		once.Do(func() {
			close(paused)
			<-release
		})
	}

	writeDone := make(chan error, 1)
	go func() {
		writeDone <- db.Write(context.Background(), func(tx *Tx) error {
			// Exceed the 8 KiB staging cap in one committed transaction.
			for i := 1; i <= 10; i++ {
				if _, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (?, ?)`, i, bytes.Repeat([]byte{byte(i)}, 3000)); err != nil {
					return err
				}
			}
			return nil
		})
	}()
	<-paused

	// Capture has already cleared enabled internally due to AnomalyStagingLimit.
	// Operator calls SetCaptureEnabled(false) and expects no callback afterwards.
	disabled.Store(true)
	db.SetCaptureEnabled(false)
	close(release)
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if staleStopDelivered.Load() != 0 {
		t.Fatalf("stale staging-limit OnResult callback ran %d times after SetCaptureEnabled(false) returned", staleStopDelivered.Load())
	}
}

// TestResumedChainEmptyWALAndFailedStartupRequireVerification verifies that
// resuming a persisted chain without a trusted connection-local baseline sets
// NeedsVerification, including when the WAL was truncated empty offline or when
// the startup lock or scan fails.
func TestResumedChainEmptyWALAndFailedStartupRequireVerification(t *testing.T) {
	t.Run("persisted_cursor_offline_foreign_commit_and_truncate", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "s8-empty-wal.db")
		db1, err := Open(context.Background(), Options{
			Path:         dbPath,
			PassiveEvery: 10 * time.Second,
			Capture:      &CaptureOptions{Enabled: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		initTestTable(t, db1)
		if err := db1.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (1, ?)`, []byte("before-stop"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		savedCursor := db1.CaptureCursor()
		if !savedCursor.Valid {
			t.Fatal("expected valid saved cursor before close")
		}
		if err := db1.Close(); err != nil {
			t.Fatal(err)
		}

		// While owner is offline, another connection commits and checkpoints with TRUNCATE.
		ext, err := sql.Open("sqlite", fileURI(dbPath, "_pragma=busy_timeout(5000)"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ext.Exec(`INSERT INTO kv (k, v) VALUES (2, ?)`, []byte("offline-foreign")); err != nil {
			_ = ext.Close()
			t.Fatal(err)
		}
		var busy, logF, ckptF int
		if err := ext.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logF, &ckptF); err != nil {
			_ = ext.Close()
			t.Fatal(err)
		}
		if err := ext.Close(); err != nil {
			t.Fatal(err)
		}

		// Reopen with the persisted cursor on the now-empty WAL.
		db2, err := Open(context.Background(), Options{
			Path:         dbPath,
			PassiveEvery: 10 * time.Second,
			Capture: &CaptureOptions{
				Enabled: true,
				Resume:  &savedCursor,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer db2.Close()

		if !db2.CaptureStats().NeedsVerification {
			t.Fatalf("resumed persisted cursor on empty WAL left NeedsVerification=false despite offline foreign commit + TRUNCATE")
		}
	})

	t.Run("resumed_chain_failed_startup_lock_and_failed_scan", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "s8-fail-startup.db")
		db1, err := Open(context.Background(), Options{
			Path:         dbPath,
			PassiveEvery: 10 * time.Second,
			Capture:      &CaptureOptions{Enabled: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		initTestTable(t, db1)
		savedCursor := db1.CaptureCursor()
		if err := db1.Close(); err != nil {
			t.Fatal(err)
		}

		// Case 1: failed startup lock (nil connection / BEGIN IMMEDIATE cannot run).
		capLockFail := NewSyncWALCapture(dbPath, CaptureOptions{
			Enabled: true,
			Resume:  &savedCursor,
		})
		defer capLockFail.Close()
		if _, err := capLockFail.CatchUp(nil); err == nil {
			t.Fatal("expected CatchUp(nil) to fail")
		}
		if !capLockFail.Stats().NeedsVerification {
			t.Fatal("failed startup lock on resumed chain left NeedsVerification=false")
		}

		// Case 2: failed startup scan (corrupt WAL header).
		if err := os.WriteFile(dbPath+"-wal", bytes.Repeat([]byte{0xff}, 64), 0o600); err != nil {
			t.Fatal(err)
		}
		rawDB, err := sql.Open("sqlite", fileURI(dbPath, "_pragma=busy_timeout(5000)"))
		if err != nil {
			t.Fatal(err)
		}
		defer rawDB.Close()
		conn, err := rawDB.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		capScanFail := NewSyncWALCapture(dbPath, CaptureOptions{
			Enabled: true,
			Resume:  &savedCursor,
		})
		defer capScanFail.Close()
		if _, err := capScanFail.CatchUp(conn); err == nil {
			t.Fatal("expected CatchUp on corrupt WAL header to fail")
		}
		if !capScanFail.Stats().NeedsVerification {
			t.Fatal("failed startup scan on resumed chain left NeedsVerification=false")
		}
	})
}
