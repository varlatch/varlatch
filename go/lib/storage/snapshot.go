// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage/wal"
	"modernc.org/sqlite"
)

// A snapshot's default pacing: 256 pages every 100 ms, about 10 MiB/s with
// 4 KiB pages. That is the throughput of the ADR-0059 benchmark's 1,024
// pages every 400 ms, in steps a quarter as long. Each step holds the
// writer, so writes that queue behind one wait a quarter as long: in G9's
// measurements on the experiments server (2026-11-19, 1.7 times W1's
// writes), a 53 MB snapshot in 1,024-page steps had a p95 of 132.5 ms.
const (
	defaultStepPages = 256
	defaultStepPause = 100 * time.Millisecond
)

// SnapshotOptions paces a snapshot. Zero values take the defaults (256
// pages every 100 ms).
type SnapshotOptions struct {
	StepPages int
	Pause     time.Duration
}

// Unpaced copies in large steps with no pause: for a database that nobody
// is served from (a stopped server's, one behind a migration's barrier),
// where the pacing would only be waiting.
var Unpaced = SnapshotOptions{StepPages: 4096, Pause: time.Nanosecond}

// SnapshotStats describes a finished snapshot.
type SnapshotStats struct {
	Pages    int
	Steps    int
	Restarts int // steps after which more pages remained than before
	Duration time.Duration
	// Truncate is the TRUNCATE checkpoint run after the snapshot.
	Truncate CheckpointResult
}

type backuper interface {
	NewBackup(dstURI string) (*sqlite.Backup, error)
}

// activeBackup is a snapshot's backup object. Only the writer goroutine
// touches it: in the snapshot's ops and in dropWriter, which ends it before
// discarding the connection it reads from.
type activeBackup struct {
	b       *sqlite.Backup
	aborted bool
}

var (
	errSnapshotAborted = errors.New("storage: snapshot aborted: a failed write batch replaced the connection it read from")
	// ErrCaptureDisabled is returned by SnapshotBase when WAL capture is not enabled.
	ErrCaptureDisabled = errors.New("storage: SnapshotBase requires enabled capture")
	// ErrCaptureInterrupted is returned by SnapshotBase when capture is disabled,
	// reset, or hits an anomaly between start and the final backup step.
	ErrCaptureInterrupted = errors.New("storage: SnapshotBase aborted: capture generation interrupted")
)

// Snapshot writes a consistent copy of the database to dest, a new file
// (mode 0600) that must not exist yet (ADR-0059 Decision 7). It uses
// SQLite's online backup API stepped on the writer's own connection, in
// paced steps between write batches: writes made between steps go into the
// copy instead of restarting it, and no step holds the writer for long.
// TRUNCATE checkpoints wait while it runs, and one runs when it finishes.
// The copy is fsynced before Snapshot returns. On error or cancellation,
// dest is removed.
func (db *DB) Snapshot(ctx context.Context, dest string, o SnapshotOptions) (SnapshotStats, error) {
	return db.runSnapshot(ctx, dest, o, false, nil, nil, nil)
}

func (db *DB) runSnapshot(ctx context.Context, dest string, o SnapshotOptions, pinSnapshot bool, beforeFile func() error, onPinnedFinal func(c *sql.Conn, page1 []byte, pageCount, backupPages int) error, afterFinalUnpin func(c *sql.Conn, backupPages int) error) (SnapshotStats, error) {
	if o.StepPages <= 0 {
		o.StepPages = defaultStepPages
	}
	if o.Pause <= 0 {
		o.Pause = defaultStepPause
	}
	db.mu.RLock()
	if db.closed {
		db.mu.RUnlock()
		return SnapshotStats{}, ErrClosed
	}
	db.snapshots.Add(1)
	db.mu.RUnlock()
	defer db.snapshots.Done()

	if beforeFile != nil {
		if err := beforeFile(); err != nil {
			return SnapshotStats{}, err
		}
	}

	// Create the file ourselves: exclusive, and private from the start.
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return SnapshotStats{}, fmt.Errorf("storage: snapshot: %w", err)
	}
	_ = f.Close()

	db.ckptMu.Lock()
	defer db.ckptMu.Unlock()

	st, err := db.snapshot(ctx, dest, o, pinSnapshot, onPinnedFinal, afterFinalUnpin)
	if err != nil {
		_ = os.Remove(dest)
		return st, err
	}
	st.Truncate, _ = db.checkpointLocked(bg, "TRUNCATE", TriggerSnapshot)
	db.m.snapshot(st.Duration)
	return st, nil
}

// SnapshotBaseResult is returned by SnapshotBase: the snapshot file at dest
// plus the commit range [StartCommit, EndCommit) to overlay, the live page 1
// read from sqlite_dbpage on the writer connection at EndCommit, the page
// count, and the WAL cursor at EndCommit.
type SnapshotBaseResult struct {
	Stats       SnapshotStats
	StartCommit int64
	EndCommit   int64
	PageCount   int
	Page1       []byte
	Cursor      wal.Cursor
}

// SnapshotBase builds a replication base snapshot: verifies capture is enabled,
// records StartCommit and capture generation (plus optional onStart) on the
// writer connection, pins one source read snapshot before stepping each backup
// step so the final backup copy and final metadata (Page1, PageCount, onEnd)
// observe the exact same SQLite snapshot, and then runs the write-lock capture
// check to prove no foreign commit intervened. If capture is disabled, reset,
// or broken during the base, SnapshotBase fails and removes dest.
func (db *DB) SnapshotBase(ctx context.Context, dest string, o SnapshotOptions, onStart, onEnd func(*sql.Conn) error) (SnapshotBaseResult, error) {
	if db.capture == nil {
		return SnapshotBaseResult{}, errors.New("storage: SnapshotBase requires capture")
	}
	var out SnapshotBaseResult
	var startGen uint64
	var startAnomalies int64
	beforeFile := func() error {
		var cbErr error
		ran, err := db.onWriterConn(func(c *sql.Conn) error {
			if !db.capture.Enabled() {
				cbErr = ErrCaptureDisabled
				return nil
			}
			if _, cerr := db.capture.CatchUp(c); cerr != nil {
				cbErr = ErrCaptureInterrupted
				return nil
			}
			if !db.capture.Enabled() {
				cbErr = ErrCaptureDisabled
				return nil
			}
			startGen = db.capture.Generation()
			st := db.capture.Stats()
			startAnomalies, out.StartCommit = st.Anomalies, st.CommitsCaptured
			if onStart != nil {
				cbErr = onStart(c)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if !ran {
			return ErrClosed
		}
		return cbErr
	}
	onPinnedFinal := func(c *sql.Conn, page1 []byte, pageCount, backupPages int) error {
		if pageCount != backupPages {
			return ErrCaptureInterrupted
		}
		out.Page1 = append([]byte(nil), page1...)
		out.PageCount = pageCount
		if onEnd != nil {
			return onEnd(c)
		}
		return nil
	}
	afterFinalUnpin := func(c *sql.Conn, _ int) error {
		_, cerr := db.capture.CatchUp(c)
		st := db.capture.Stats()
		if cerr != nil || !db.capture.Enabled() || db.capture.Generation() != startGen || st.Anomalies != startAnomalies {
			return ErrCaptureInterrupted
		}
		out.EndCommit, out.Cursor = st.CommitsCaptured, db.capture.Cursor()
		return nil
	}
	st, err := db.runSnapshot(ctx, dest, o, true, beforeFile, onPinnedFinal, afterFinalUnpin)
	out.Stats = st
	return out, err
}

func (db *DB) snapshot(ctx context.Context, dest string, o SnapshotOptions, pinSnapshot bool, onPinnedFinal func(c *sql.Conn, page1 []byte, pageCount, backupPages int) error, afterFinalUnpin func(c *sql.Conn, backupPages int) error) (SnapshotStats, error) {
	var st SnapshotStats
	t0 := time.Now()
	var ab *activeBackup
	// The copy is a temporary file: no journal, and one fsync at the end
	// instead of one per step.
	err := db.onWriter(ctx, func(dc any) error {
		bk, ok := unwrapConn(dc).(backuper)
		if !ok {
			return fmt.Errorf("storage: driver connection %T has no backup API", dc)
		}
		b, err := bk.NewBackup(fileURI(dest, "_pragma=synchronous(OFF)", "_pragma=journal_mode(OFF)"))
		if err != nil {
			return err
		}
		ab = &activeBackup{b: b}
		db.backup = ab
		return nil
	})
	if err != nil {
		return st, fmt.Errorf("storage: snapshot: %w", err)
	}
	finished := false
	finish := func() error {
		if finished {
			return nil
		}
		finished = true
		return db.onWriter(bg, func(any) error {
			if db.backup == ab {
				db.backup = nil
			}
			if ab.aborted {
				return errSnapshotAborted
			}
			return ab.b.Finish()
		})
	}

	last := -1
	for {
		var more bool
		var remaining, pages int
		var stepErr error
		ran, werr := db.onWriterConn(func(c *sql.Conn) error {
			if ab.aborted {
				stepErr = errSnapshotAborted
				return nil
			}
			pinned := false
			var page1 []byte
			unpin := func() {
				if pinned {
					_, _ = c.ExecContext(bg, "ROLLBACK")
					pinned = false
				}
			}
			defer unpin()
			if pinSnapshot {
				if _, err := c.ExecContext(bg, "BEGIN DEFERRED"); err != nil {
					stepErr = err
					return nil
				}
				pinned = true
				if err := c.QueryRowContext(bg, "SELECT data FROM sqlite_dbpage WHERE pgno = 1").Scan(&page1); err != nil {
					stepErr = err
					return nil
				}
			}
			var err error
			more, err = ab.b.Step(int32(o.StepPages))
			remaining, pages = ab.b.Remaining(), ab.b.PageCount()
			if err != nil {
				stepErr = err
				return nil
			}
			if pinSnapshot {
				crashPoint(db, "replica_base_mid_snapshot")
			}
			if !more {
				if db.testHookAfterSnapshotStep != nil {
					db.testHookAfterSnapshotStep()
				}
				if db.backup == ab {
					db.backup = nil
				}
				finished = true
				if ferr := ab.b.Finish(); ferr != nil {
					stepErr = ferr
					return nil
				}
				if onPinnedFinal != nil {
					var pc int
					if err := c.QueryRowContext(bg, "PRAGMA page_count").Scan(&pc); err != nil {
						stepErr = err
						return nil
					}
					if err := onPinnedFinal(c, page1, pc, pages); err != nil {
						stepErr = err
						return nil
					}
				}
				unpin()
				if afterFinalUnpin != nil {
					stepErr = afterFinalUnpin(c, pages)
				}
			}
			return nil
		})
		st.Steps++
		st.Pages = pages
		if werr != nil {
			_ = finish()
			return st, fmt.Errorf("storage: snapshot step: %w", werr)
		}
		if !ran {
			return st, ErrClosed
		}
		if stepErr != nil {
			_ = finish()
			return st, fmt.Errorf("storage: snapshot step: %w", stepErr)
		}
		if last >= 0 && more && remaining > last {
			st.Restarts++
		}
		last = remaining
		if !more {
			break
		}
		if db.isClosed() {
			_ = finish()
			return st, ErrClosed
		}
		select {
		case <-ctx.Done():
			_ = finish()
			return st, ctx.Err()
		case <-time.After(o.Pause):
		}
	}
	if err := finish(); err != nil {
		return st, fmt.Errorf("storage: snapshot finish: %w", err)
	}
	if db.testHookBeforeSnapshotSync != nil {
		db.testHookBeforeSnapshotSync()
	}
	if err := syncFile(dest); err != nil {
		return st, fmt.Errorf("storage: snapshot sync: %w", err)
	}
	st.Duration = time.Since(t0)
	return st, nil
}

func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
