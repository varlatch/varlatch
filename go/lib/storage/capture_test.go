// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage/wal"
)

type capturedCommit struct {
	Pages  map[uint32][]byte
	DBSize uint32
}

type pageRecorder struct {
	mu      sync.Mutex
	commits []capturedCommit
	stopErr error
}

func (r *pageRecorder) OnCommitPages(pages []wal.PageRef, dbSize uint32) error {
	pm := make(map[uint32][]byte, len(pages))
	for _, p := range pages {
		cp := make([]byte, len(p.Data))
		copy(cp, p.Data)
		pm[p.Pgno] = cp
	}
	r.mu.Lock()
	r.commits = append(r.commits, capturedCommit{Pages: pm, DBSize: dbSize})
	err := r.stopErr
	r.mu.Unlock()
	return err
}

func (r *pageRecorder) slice(from, to int64) []capturedCommit {
	r.mu.Lock()
	defer r.mu.Unlock()
	if from < 0 {
		from = 0
	}
	if int(to) > len(r.commits) {
		to = int64(len(r.commits))
	}
	out := make([]capturedCommit, to-from)
	copy(out, r.commits[from:to])
	return out
}

func initTestTable(t *testing.T, db *DB) {
	t.Helper()
	err := db.Write(context.Background(), func(tx *Tx) error {
		_, err := tx.ExecContext(bg, `CREATE TABLE IF NOT EXISTS kv (k INTEGER PRIMARY KEY, v BLOB NOT NULL) STRICT`)
		return err
	})
	if err != nil {
		t.Fatalf("create table: %v", err)
	}
}

func readLivePages(c *sql.Conn) ([][]byte, error) {
	rows, err := c.QueryContext(bg, "SELECT pgno, data FROM sqlite_dbpage ORDER BY pgno")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pages [][]byte
	for rows.Next() {
		var pg int
		var data []byte
		if err := rows.Scan(&pg, &data); err != nil {
			return nil, err
		}
		if pg != len(pages)+1 {
			return nil, fmt.Errorf("sqlite_dbpage: got page %d after %d", pg, len(pages))
		}
		pages = append(pages, append([]byte(nil), data...))
	}
	return pages, rows.Err()
}

// TestQuietServer1000WALCyclesZeroFalseBreaks verifies the strict WAL-cycle
// frame-count check and the ckptSeq +2/+N consecutive-empty-TRUNCATE rule
// across >= 1,000 WAL cycles mixing quiet ticks, consecutive empty TRUNCATEs,
// PASSIVE checkpoints, spilled rollbacks, writes, and clean restarts.
func TestQuietServer1000WALCyclesZeroFalseBreaks(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "quiet.db")

	var anomalyCount atomic.Int64
	var lastAnomaly atomic.Uint32
	onResult := func(_ wal.Result, _ error, a CaptureAnomaly) bool {
		if a != AnomalyNone {
			anomalyCount.Add(1)
			lastAnomaly.Store(uint32(a))
		}
		return false
	}

	openDB := func(resume *wal.Cursor) *DB {
		db, err := Open(context.Background(), Options{
			Path:         dbPath,
			PassiveEvery: 10 * time.Second, // driven explicitly in the loop
			Capture: &CaptureOptions{
				Enabled:  true,
				OnResult: onResult,
				Resume:   resume,
			},
		})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		return db
	}

	db := openDB(nil)
	initTestTable(t, db)

	rng := rand.New(rand.NewPCG(75, 1000))
	var totalCycles, totalBenign, totalGaps, totalForeignWrites, totalTruncRaces, totalErrs int64
	var keySeq int64 = 1

	collectStats := func(d *DB) {
		st := d.CaptureStats()
		totalCycles += st.WALCycles
		totalBenign += st.BenignEmptyTruncateJumps
		totalGaps += st.CycleGaps
		totalForeignWrites += st.ForeignWrites
		totalTruncRaces += st.TruncatesBetweenCommitAndCapture
		totalErrs += st.CaptureErrors
	}

	const targetCycles = 1000
	for totalCycles+db.CaptureStats().WALCycles < targetCycles {
		action := rng.IntN(100)
		switch {
		case action < 45:
			// Normal commit (1 to 3 rows).
			n := 1 + rng.IntN(3)
			payload := bytes.Repeat([]byte{byte(keySeq)}, 64+rng.IntN(512))
			err := db.Write(context.Background(), func(tx *Tx) error {
				for i := 0; i < n; i++ {
					k := keySeq
					keySeq++
					if _, err := tx.ExecContext(bg, `INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)`, k%200, payload); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("write: %v", err)
			}
			// Complete a checkpoint so the next write starts a fresh WAL cycle.
			if rng.IntN(2) == 0 {
				if _, err := db.checkpointLocked(context.Background(), "PASSIVE", TriggerInterval); err != nil {
					t.Fatalf("passive: %v", err)
				}
			} else {
				db.ckptMu.Lock()
				_, err := db.checkpointLocked(context.Background(), "TRUNCATE", TriggerSize)
				db.ckptMu.Unlock()
				if err != nil {
					t.Fatalf("truncate: %v", err)
				}
			}

		case action < 75:
			// Quiet period with 2 to 4 consecutive empty TRUNCATE checkpoints
			// (raises SQLite ckptSeq by +2, +3, +4 with zero commits between).
			nTrunc := 2 + rng.IntN(3)
			for i := 0; i < nTrunc; i++ {
				db.ckptMu.Lock()
				_, err := db.checkpointLocked(context.Background(), "TRUNCATE", TriggerSize)
				db.ckptMu.Unlock()
				if err != nil {
					t.Fatalf("empty truncate %d: %v", i, err)
				}
			}
			// Follow with a commit to trigger the new WAL cycle and check ckptSeq.
			k := keySeq
			keySeq++
			if err := db.Write(context.Background(), func(tx *Tx) error {
				_, err := tx.ExecContext(bg, `INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)`, k%200, []byte("after-quiet"))
				return err
			}); err != nil {
				t.Fatalf("write after quiet: %v", err)
			}

		case action < 90:
			// Spilled rollback (own error rolls back savepoint) + PASSIVE checkpoint.
			big := bytes.Repeat([]byte{0x5a}, 64<<10)
			wantErr := errors.New("intentional rollback")
			err := db.Write(context.Background(), func(tx *Tx) error {
				if _, err := tx.ExecContext(bg, `INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)`, 999, big); err != nil {
					return err
				}
				return wantErr
			})
			if !errors.Is(err, wantErr) {
				t.Fatalf("rollback write err = %v, want %v", err, wantErr)
			}
			if _, err := db.checkpointLocked(context.Background(), "PASSIVE", TriggerInterval); err != nil {
				t.Fatalf("passive after rollback: %v", err)
			}

		default:
			// Clean restart: Close() truncates & unlinks WAL; reopen with saved
			// cursor, run CaptureCatchUp, then ResetCaptureCursor (no WAL exists
			// after a clean shutdown, matching startup after digest match).
			cur := db.CaptureCursor()
			collectStats(db)
			if err := db.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			db = openDB(&cur)
			if _, err := db.CaptureCatchUp(); err != nil {
				t.Fatalf("CaptureCatchUp: %v", err)
			}
			if st, err := os.Stat(dbPath + "-wal"); errors.Is(err, os.ErrNotExist) || (err == nil && st.Size() < 32) {
				db.ResetCaptureCursor()
			}
		}
	}

	collectStats(db)
	if err := db.Close(); err != nil {
		t.Fatalf("final Close: %v", err)
	}

	t.Logf("quiet-server stress: cycles=%d benignEmptyTruncateJumps=%d gaps=%d foreignWrites=%d truncRaces=%d errs=%d anomalies=%d",
		totalCycles, totalBenign, totalGaps, totalForeignWrites, totalTruncRaces, totalErrs, anomalyCount.Load())

	if totalCycles < targetCycles {
		t.Fatalf("totalCycles = %d, want >= %d", totalCycles, targetCycles)
	}
	if totalBenign == 0 {
		t.Fatal("expected benign empty TRUNCATE ckptSeq jumps > 0")
	}
	if totalGaps != 0 || totalForeignWrites != 0 || totalTruncRaces != 0 || totalErrs != 0 || anomalyCount.Load() != 0 {
		t.Fatalf("false breaks detected: gaps=%d foreignWrites=%d truncRaces=%d errs=%d anomalies=%d (last=%d)",
			totalGaps, totalForeignWrites, totalTruncRaces, totalErrs, anomalyCount.Load(), lastAnomaly.Load())
	}
}

func TestWALCycleForeignWriterAndForeignCheckpointBreak(t *testing.T) {
	t.Run("foreign_writer_breaks_chain", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "fw.db")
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

		// Foreign process writes directly to SQLite behind storage.DB's back.
		raw, err := sql.Open("sqlite", fileURI(dbPath, "_pragma=busy_timeout(5000)"))
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		if _, err := raw.Exec(`INSERT INTO kv (k, v) VALUES (77, X'deadbeef')`); err != nil {
			t.Fatal(err)
		}
		// Now DB checkpoints (copies foreign frames too) and writes a new commit -> WAL restarts.
		if _, err := db.checkpointLocked(context.Background(), "PASSIVE", TriggerInterval); err != nil {
			t.Fatal(err)
		}
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (78, X'cafe')`)
			return err
		}); err != nil {
			t.Fatal(err)
		}

		st := db.CaptureStats()
		if st.ForeignWrites == 0 || CaptureAnomaly(anomalies.Load())&AnomalyForeignWrite == 0 {
			t.Fatalf("foreign writer not detected: stats=%+v anomalies=%d", st, anomalies.Load())
		}
	})

	t.Run("foreign_writer_before_truncate_breaks_chain", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "fwt.db")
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

		raw, err := sql.Open("sqlite", fileURI(dbPath, "_pragma=busy_timeout(5000)"))
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		if _, err := raw.Exec(`INSERT INTO kv (k, v) VALUES (88, X'feedface')`); err != nil {
			t.Fatal(err)
		}

		// DB runs TRUNCATE directly: AfterCheckpoint compares PRAGMA data_version against saved baseline.
		db.ckptMu.Lock()
		_, err = db.checkpointLocked(context.Background(), "TRUNCATE", TriggerSize)
		db.ckptMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}

		st := db.CaptureStats()
		if st.ForeignWrites == 0 || CaptureAnomaly(anomalies.Load())&AnomalyForeignWrite == 0 {
			t.Fatalf("foreign writer before TRUNCATE not detected: stats=%+v anomalies=%d", st, anomalies.Load())
		}
	})

	t.Run("foreign_checkpoint_breaks_chain", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "fc.db")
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
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (1, X'1122')`)
			return err
		}); err != nil {
			t.Fatal(err)
		}

		// Foreign process checkpoints (TRUNCATE twice -> jumps ckptSeq +2)
		// without storage.DB ever running TRUNCATE.
		raw, err := sql.Open("sqlite", fileURI(dbPath, "_pragma=busy_timeout(5000)"))
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		var busy, logF, ckptF int
		if err := raw.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logF, &ckptF); err != nil {
			t.Fatal(err)
		}
		if err := raw.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logF, &ckptF); err != nil {
			t.Fatal(err)
		}

		// Next DB write restarts the WAL: must catch unexplained ckptSeq gap.
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (2, X'3344')`)
			return err
		}); err != nil {
			t.Fatal(err)
		}

		st := db.CaptureStats()
		got := CaptureAnomaly(anomalies.Load())
		if got&(AnomalyForeignWrite|AnomalyCycleGap) == 0 {
			t.Fatalf("foreign double-TRUNCATE not detected: stats=%+v anomalies=%d", st, got)
		}
	})
}

func TestSnapshotBasePage1AndOverlayByteIdentical(t *testing.T) {
	for _, busy := range []bool{false, true} {
		name := "quiet"
		if busy {
			name = "under_load"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			dbPath := filepath.Join(dir, "base.db")
			rec := &pageRecorder{}
			db, err := Open(context.Background(), Options{
				Path:         dbPath,
				PassiveEvery: 50 * time.Millisecond,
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

			// Seed initial data (~150 pages).
			seedVal := bytes.Repeat([]byte("a"), 3000)
			for i := 0; i < 150; i++ {
				if err := db.Write(context.Background(), func(tx *Tx) error {
					_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (?, ?)`, i, seedVal)
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}

			stopLoad := make(chan struct{})
			var wg sync.WaitGroup
			if busy {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := 0; ; i++ {
						select {
						case <-stopLoad:
							return
						default:
						}
						v := bytes.Repeat([]byte{byte(i + 1)}, 3000)
						_ = db.Write(context.Background(), func(tx *Tx) error {
							_, err := tx.ExecContext(bg, `INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)`, 150+i%60, v)
							return err
						})
					}
				}()
			}

			snapPath := filepath.Join(dir, "snap.db")
			var livePages [][]byte
			res, err := db.SnapshotBase(context.Background(), snapPath, SnapshotOptions{StepPages: 16, Pause: 2 * time.Millisecond}, nil, func(c *sql.Conn) error {
				var rerr error
				livePages, rerr = readLivePages(c)
				return rerr
			})
			if busy {
				close(stopLoad)
				wg.Wait()
			}
			if err != nil {
				t.Fatalf("SnapshotBase: %v", err)
			}
			if len(livePages) != res.PageCount {
				t.Fatalf("PageCount=%d, livePages=%d", res.PageCount, len(livePages))
			}

			// Reconstruct overlaid base: snapshot + commits [StartCommit, EndCommit) + Page1 from sqlite_dbpage.
			rawSnap, err := os.ReadFile(snapPath)
			if err != nil {
				t.Fatal(err)
			}
			ps := len(res.Page1)
			rebuilt := make([]byte, res.PageCount*ps)
			copy(rebuilt, rawSnap[:min(len(rawSnap), len(rebuilt))])
			for _, cm := range rec.slice(res.StartCommit, res.EndCommit) {
				for pg, img := range cm.Pages {
					if int(pg) >= 1 && int(pg) <= res.PageCount {
						copy(rebuilt[int(pg-1)*ps:int(pg)*ps], img)
					}
				}
			}
			// Overlay authoritative page 1 from sqlite_dbpage.
			copy(rebuilt[:ps], res.Page1)

			for i, want := range livePages {
				got := rebuilt[i*ps : (i+1)*ps]
				if !bytes.Equal(got, want) {
					t.Fatalf("page %d differs from live database at EndCommit (busy=%v)", i+1, busy)
				}
			}

			// Verify rebuilt file passes PRAGMA integrity_check.
			rebuiltPath := filepath.Join(dir, "rebuilt.db")
			if err := os.WriteFile(rebuiltPath, rebuilt, 0o600); err != nil {
				t.Fatal(err)
			}
			chk, err := sql.Open("sqlite", fileURI(rebuiltPath, "immutable=1"))
			if err != nil {
				t.Fatal(err)
			}
			defer chk.Close()
			var ok string
			if err := chk.QueryRow(`PRAGMA integrity_check`).Scan(&ok); err != nil || ok != "ok" {
				t.Fatalf("integrity_check = (%q, %v), want ok", ok, err)
			}
		})
	}
}

func TestCaptureAndBatchHistogramsLockFree(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(context.Background(), Options{
		Path: filepath.Join(dir, "hist.db"),
		Capture: &CaptureOptions{
			Enabled: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	initTestTable(t, db)

	for i := 0; i < 5; i++ {
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (?, ?)`, i, []byte("v"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}

	m := db.Metrics()
	if len(m.CaptureDuration.Buckets) != 16 || len(m.BatchDuration.Buckets) != 16 {
		t.Fatalf("bucket counts = (%d, %d), want (16, 16)", len(m.CaptureDuration.Buckets), len(m.BatchDuration.Buckets))
	}
	if m.CaptureDuration.Buckets[0].LeUs != 50 || m.CaptureDuration.Buckets[14].LeUs != 100000 || m.CaptureDuration.Buckets[15].LeUs != -1 {
		t.Fatalf("unexpected bucket bounds: first=%+v penult=%+v last=%+v",
			m.CaptureDuration.Buckets[0], m.CaptureDuration.Buckets[14], m.CaptureDuration.Buckets[15])
	}
	if m.CaptureDuration.Count < 6 || m.BatchDuration.Count < 6 {
		t.Fatalf("histogram counts too low: capture=%d batch=%d", m.CaptureDuration.Count, m.BatchDuration.Count)
	}
	var sumCap, sumBatch uint64
	for i := range m.CaptureDuration.Buckets {
		sumCap += m.CaptureDuration.Buckets[i].Count
		sumBatch += m.BatchDuration.Buckets[i].Count
	}
	if sumCap != m.CaptureDuration.Count || sumBatch != m.BatchDuration.Count {
		t.Fatalf("bucket sums (%d,%d) != counts (%d,%d)", sumCap, sumBatch, m.CaptureDuration.Count, m.BatchDuration.Count)
	}

	// Turning capture off freezes CaptureDuration while BatchDuration continues.
	db.SetCaptureEnabled(false)
	capCountBefore := db.Metrics().CaptureDuration.Count
	batchCountBefore := db.Metrics().BatchDuration.Count
	if err := db.Write(context.Background(), func(tx *Tx) error {
		_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (99, ?)`, []byte("off"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	afterOff := db.Metrics()
	if afterOff.CaptureDuration.Count != capCountBefore {
		t.Fatalf("CaptureDuration incremented while off: %d -> %d", capCountBefore, afterOff.CaptureDuration.Count)
	}
	if afterOff.BatchDuration.Count != batchCountBefore+1 {
		t.Fatalf("BatchDuration did not increment: %d -> %d", batchCountBefore, afterOff.BatchDuration.Count)
	}

	// Re-enabling capture resumes CaptureDuration recording without restart.
	db.SetCaptureEnabled(true)
	if err := db.Write(context.Background(), func(tx *Tx) error {
		_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (100, ?)`, []byte("on"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if db.Metrics().CaptureDuration.Count != capCountBefore+1 {
		t.Fatalf("CaptureDuration did not resume after re-enable: %d -> %d", capCountBefore, db.Metrics().CaptureDuration.Count)
	}

	// Runtime lock-free proof: holding db.m.mu MUST NOT block observeCapture or observeBatch.
	db.m.mu.Lock()
	done := make(chan struct{})
	go func() {
		db.m.observeCapture(250 * time.Microsecond)
		db.m.observeBatch(1500 * time.Microsecond)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		db.m.mu.Unlock()
		t.Fatal("observeCapture/observeBatch blocked on metrics.mu")
	}
	db.m.mu.Unlock()

	// Verify nanosecond boundary comparison (no microsecond truncation).
	var nh atomicHistogram
	nh.observe(50 * time.Microsecond)
	nh.observe(50*time.Microsecond + time.Nanosecond)
	nh.observe(100 * time.Millisecond)
	nh.observe(100*time.Millisecond + time.Nanosecond)
	nsSnap := nh.snapshot()
	if nsSnap.Buckets[0].Count != 1 || nsSnap.Buckets[1].Count != 1 {
		t.Fatalf("50us boundary buckets = (%d, %d), want (1, 1)", nsSnap.Buckets[0].Count, nsSnap.Buckets[1].Count)
	}
	if nsSnap.Buckets[14].Count != 1 || nsSnap.Buckets[15].Count != 1 {
		t.Fatalf("100ms boundary buckets = (%d, %d), want (1, 1)", nsSnap.Buckets[14].Count, nsSnap.Buckets[15].Count)
	}

	// Zero-allocation proof on the writer hot path.
	allocs := testing.AllocsPerRun(100, func() {
		db.m.observeCapture(120 * time.Microsecond)
		db.m.observeBatch(600 * time.Microsecond)
	})
	if allocs != 0 {
		t.Fatalf("histogram observe allocated %.1f times/run, want 0", allocs)
	}

	// AST static proof: atomicHistogram has no mutex fields and observe/observeCapture/observeBatch
	// never call Lock or RLock (kills any mutant that adds a private mutex).
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "metrics.go", nil, 0)
	if err != nil {
		t.Fatalf("parse metrics.go: %v", err)
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || ts.Name.Name != "atomicHistogram" {
					continue
				}
				st := ts.Type.(*ast.StructType)
				for _, field := range st.Fields.List {
					if sel, ok := field.Type.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Mutex" || sel.Sel.Name == "RWMutex") {
						t.Fatalf("atomicHistogram contains lock field %s.%s", sel.X, sel.Sel.Name)
					}
				}
			}
		case *ast.FuncDecl:
			if d.Name.Name != "observe" && d.Name.Name != "observeCapture" && d.Name.Name != "observeBatch" {
				continue
			}
			ast.Inspect(d.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Lock" || sel.Sel.Name == "RLock" || sel.Sel.Name == "TryLock") {
					t.Fatalf("writer-path histogram function %s calls %s()", d.Name.Name, sel.Sel.Name)
				}
				return true
			})
		}
	}
}

type mockWALCapture struct {
	commits     atomic.Int64
	beforeCkpts atomic.Int64
	afterCkpts  atomic.Int64
	closed      atomic.Bool
	enabled     atomic.Bool
}

func (m *mockWALCapture) OnCommitted(*sql.Conn, int64) (time.Duration, bool) {
	if !m.enabled.Load() {
		return 0, false
	}
	m.commits.Add(1)
	return 75 * time.Microsecond, true
}
func (m *mockWALCapture) BeforeCheckpoint(context.Context, string) error {
	m.beforeCkpts.Add(1)
	return nil
}
func (m *mockWALCapture) AfterCheckpoint(CheckpointResult, error) { m.afterCkpts.Add(1) }
func (m *mockWALCapture) CatchUp(*sql.Conn) (wal.Result, error)   { return wal.Result{}, nil }
func (m *mockWALCapture) Cursor() wal.Cursor                      { return wal.Cursor{} }
func (m *mockWALCapture) ResetCursor()                            {}
func (m *mockWALCapture) Stats() CaptureStats                     { return CaptureStats{CommitsCaptured: m.commits.Load()} }
func (m *mockWALCapture) Generation() uint64                      { return 1 }
func (m *mockWALCapture) SetEnabled(v bool)                       { m.enabled.Store(v) }
func (m *mockWALCapture) Enabled() bool                           { return m.enabled.Load() }
func (m *mockWALCapture) Close() error                            { m.closed.Store(true); return nil }

func TestCustomWALCaptureEngineSeam(t *testing.T) {
	mock := &mockWALCapture{}
	mock.enabled.Store(true)

	db, err := Open(context.Background(), Options{
		Path:         filepath.Join(t.TempDir(), "seam.db"),
		PassiveEvery: 10 * time.Second,
		Capture:      &CaptureOptions{Engine: mock},
	})
	if err != nil {
		t.Fatal(err)
	}
	initTestTable(t, db)
	if _, err := db.checkpointLocked(context.Background(), "PASSIVE", TriggerInterval); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if mock.commits.Load() == 0 || mock.beforeCkpts.Load() == 0 || mock.afterCkpts.Load() == 0 || !mock.closed.Load() {
		t.Fatalf("WALCapture seam hooks not invoked: commits=%d before=%d after=%d closed=%v",
			mock.commits.Load(), mock.beforeCkpts.Load(), mock.afterCkpts.Load(), mock.closed.Load())
	}
}

// TestQuietServerPinnedReaderSchedule verifies zero false breaks when a pinned
// reader blocks TRUNCATE checkpoints and delays WAL restarts across writes and
// PASSIVE checkpoints.
func TestQuietServerPinnedReaderSchedule(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pinned.db")
	var anomalies atomic.Int64
	db, err := Open(context.Background(), Options{
		Path:         dbPath,
		PassiveEvery: 10 * time.Second,
		Capture: &CaptureOptions{
			Enabled: true,
			OnResult: func(_ wal.Result, _ error, a CaptureAnomaly) bool {
				if a != AnomalyNone {
					anomalies.Add(1)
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

	for round := 0; round < 3; round++ {
		rtx, err := db.Reader().BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		var cnt int
		if err := rtx.QueryRow(`SELECT COUNT(*) FROM kv`).Scan(&cnt); err != nil {
			_ = rtx.Rollback()
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			k := round*10 + i
			if err := db.Write(context.Background(), func(tx *Tx) error {
				_, err := tx.ExecContext(bg, `INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)`, k, bytes.Repeat([]byte{byte(k)}, 256))
				return err
			}); err != nil {
				_ = rtx.Rollback()
				t.Fatal(err)
			}
		}
		if _, err := db.checkpointLocked(context.Background(), "PASSIVE", TriggerInterval); err != nil {
			_ = rtx.Rollback()
			t.Fatal(err)
		}
		// TRUNCATE while reader is pinned must return Busy=true and cause no anomaly.
		db.ckptMu.Lock()
		tr, err := db.checkpointLocked(context.Background(), "TRUNCATE", TriggerSize)
		db.ckptMu.Unlock()
		if err != nil {
			_ = rtx.Rollback()
			t.Fatal(err)
		}
		if !tr.Busy {
			_ = rtx.Rollback()
			t.Fatalf("round %d: expected TRUNCATE Busy=true while reader pinned", round)
		}
		_ = rtx.Rollback()

		// Now release allows TRUNCATE to succeed and next write starts a clean cycle.
		db.ckptMu.Lock()
		tr2, err := db.checkpointLocked(context.Background(), "TRUNCATE", TriggerSize)
		db.ckptMu.Unlock()
		if err != nil || tr2.Busy {
			t.Fatalf("round %d: TRUNCATE after reader release = (%+v, %v), want not busy", round, tr2, err)
		}
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)`, 1000+round, []byte("post-unpin"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	st := db.CaptureStats()
	t.Logf("pinned-reader schedule: cycles=%d anomalies=%d foreignWrites=%d gaps=%d",
		st.WALCycles, anomalies.Load(), st.ForeignWrites, st.CycleGaps)
	if st.WALCycles < 3 || anomalies.Load() != 0 || st.ForeignWrites != 0 || st.CycleGaps != 0 {
		t.Fatalf("pinned-reader schedule failed: stats=%+v anomalies=%d", st, anomalies.Load())
	}
}

// TestQuietServerForcedSpillSchedule configures a small writer page cache so
// rolled-back savepoints genuinely spill uncommitted frames into the WAL file,
// verifying zero false breaks across subsequent commits and checkpoints.
func TestQuietServerForcedSpillSchedule(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "spill.db")
	var anomalies atomic.Int64
	var sawUncommitted atomic.Int64
	db, err := Open(context.Background(), Options{
		Path:           dbPath,
		PassiveEvery:   10 * time.Second,
		WriterCacheKiB: 32, // 8 pages: forces multi-page writes to spill to WAL before rollback
		Capture: &CaptureOptions{
			Enabled: true,
			OnResult: func(res wal.Result, _ error, a CaptureAnomaly) bool {
				if res.UncommittedAt > 0 {
					sawUncommitted.Add(1)
				}
				if a != AnomalyNone {
					anomalies.Add(1)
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

	rollbackErr := errors.New("forced spill rollback")
	blob := bytes.Repeat([]byte{0x5c}, 4000)
	var maxWALGrowth int64
	for round := 0; round < 5; round++ {
		walBefore := db.walSize()
		err := db.Write(context.Background(), func(tx *Tx) error {
			for i := 0; i < 64; i++ {
				if _, err := tx.ExecContext(bg, `INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)`, 1000+i, blob); err != nil {
					return err
				}
			}
			return rollbackErr
		})
		if !errors.Is(err, rollbackErr) {
			t.Fatalf("round %d: err=%v, want %v", round, err, rollbackErr)
		}
		if growth := db.walSize() - walBefore; growth > maxWALGrowth {
			maxWALGrowth = growth
		}
		if _, err := db.checkpointLocked(context.Background(), "PASSIVE", TriggerInterval); err != nil {
			t.Fatal(err)
		}
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)`, round, []byte("committed"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		db.ckptMu.Lock()
		_, err = db.checkpointLocked(context.Background(), "TRUNCATE", TriggerSize)
		db.ckptMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	st := db.CaptureStats()
	t.Logf("forced-spill schedule: cycles=%d sawUncommitted=%d maxWALGrowth=%d anomalies=%d foreignWrites=%d",
		st.WALCycles, sawUncommitted.Load(), maxWALGrowth, anomalies.Load(), st.ForeignWrites)
	if sawUncommitted.Load() == 0 && maxWALGrowth == 0 {
		t.Fatal("expected forced-spill rollbacks to spill uncommitted frames into WAL")
	}
	if st.WALCycles < 4 || anomalies.Load() != 0 || st.ForeignWrites != 0 {
		t.Fatalf("forced-spill schedule failed: stats=%+v anomalies=%d", st, anomalies.Load())
	}
}

// TestQuietServerForcedCheckpointSchedules verifies quiet-server PASSIVE
// checkpoint ordering schedules produce zero false breaks under the write-lock
// capture proof, while the pinned-reader foreign-write + foreign-PASSIVE
// schedule breaks cleanly via PRAGMA data_version.
func TestQuietServerForcedCheckpointSchedules(t *testing.T) {
	t.Run("passive_cycle_b_before_capture_b", func(t *testing.T) {
		dir := t.TempDir()
		var anomalies atomic.Int64
		db, err := Open(context.Background(), Options{
			Path:         filepath.Join(dir, "sched2.db"),
			PassiveEvery: 10 * time.Second,
			Capture: &CaptureOptions{
				Enabled: true,
				OnResult: func(_ wal.Result, _ error, a CaptureAnomaly) bool {
					if a != AnomalyNone {
						anomalies.Add(1)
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

		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (1, ?)`, []byte("cycleA"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.checkpointLocked(context.Background(), "PASSIVE", TriggerInterval); err != nil {
			t.Fatal(err)
		}

		// Force a PASSIVE checkpoint on cycle B to run AFTER COMMIT B (which
		// restarted WAL A -> B) and BEFORE capture B runs under the write lock.
		var once sync.Once
		db.testHookBeforeCommitCapture = func() {
			once.Do(func() {
				if _, err := db.checkpointLocked(context.Background(), "PASSIVE", TriggerInterval); err != nil {
					t.Errorf("passive cycle B: %v", err)
				}
			})
		}
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (2, ?)`, []byte("cycleB"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		db.testHookBeforeCommitCapture = nil

		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (3, ?)`, []byte("cycleC"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		st := db.CaptureStats()
		if st.WALCycles < 2 || anomalies.Load() != 0 || st.ForeignWrites != 0 {
			t.Fatalf("passive_cycle_b_before_capture_b failed: stats=%+v anomalies=%d", st, anomalies.Load())
		}
	})

	// the pinned-reader schedule with separate owned and foreign PASSIVE
	// checkpoints. Reader pins A at N while owned PASSIVE backfills N; foreign
	// writer appends M frames to A; reader releases; foreign PASSIVE backfills
	// N+M; next owned write restarts A -> B with ckptSeq +1. Capture MUST break.
	t.Run("s1_pinned_reader_foreign_write_foreign_passive_breaks", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "s1-pinned.db")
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
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (1, ?)`, []byte("own-N"))
			return err
		}); err != nil {
			t.Fatal(err)
		}

		// Pin reader at N while owned PASSIVE backfills N.
		rtx, err := db.Reader().BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		var cnt int
		if err := rtx.QueryRow(`SELECT COUNT(*) FROM kv`).Scan(&cnt); err != nil {
			_ = rtx.Rollback()
			t.Fatal(err)
		}
		if _, err := db.checkpointLocked(context.Background(), "PASSIVE", TriggerInterval); err != nil {
			_ = rtx.Rollback()
			t.Fatal(err)
		}

		// Foreign writer appends M frames to cycle A.
		ext, err := sql.Open("sqlite", fileURI(dbPath, "_pragma=busy_timeout(5000)", "_pragma=wal_autocheckpoint(0)"))
		if err != nil {
			_ = rtx.Rollback()
			t.Fatal(err)
		}
		defer ext.Close()
		if _, err := ext.Exec(`INSERT INTO kv (k, v) VALUES (2, ?)`, []byte("foreign-M")); err != nil {
			_ = rtx.Rollback()
			t.Fatal(err)
		}

		// Release reader pin; foreign PASSIVE backfills N+M.
		_ = rtx.Rollback()
		var busy, logF, ckptF int
		if err := ext.QueryRow(`PRAGMA wal_checkpoint(PASSIVE)`).Scan(&busy, &logF, &ckptF); err != nil {
			t.Fatal(err)
		}

		// Next owned write restarts cycle A -> B with ckptSeq +1.
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (3, ?)`, []byte("own-B"))
			return err
		}); err != nil {
			t.Fatal(err)
		}

		st := db.CaptureStats()
		if st.ForeignWrites == 0 || CaptureAnomaly(anomalies.Load())&AnomalyForeignWrite == 0 {
			t.Fatalf("pinned-reader foreign write + foreign PASSIVE did not break chain: stats=%+v anomalies=%d", st, anomalies.Load())
		}
	})
}

// TestTruncateForeignCommitAfterPreflightBreaksChain forces a second SQLite
// connection to commit to a different data page AFTER pre-TRUNCATE preflight
// and BEFORE PRAGMA wal_checkpoint(TRUNCATE) acquires its lock.
func TestTruncateForeignCommitAfterPreflightBreaksChain(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "s2.db")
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

	// Populate multiple pages so a foreign write hits a distinct data page.
	if err := db.Write(context.Background(), func(tx *Tx) error {
		for i := 1; i <= 20; i++ {
			if _, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (?, ?)`, i, bytes.Repeat([]byte{byte(i)}, 1000)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	ext, err := sql.Open("sqlite", fileURI(dbPath, "_pragma=busy_timeout(5000)"))
	if err != nil {
		t.Fatal(err)
	}
	defer ext.Close()

	// Force a foreign commit to row 15 right after preflight and before PRAGMA wal_checkpoint(TRUNCATE).
	var hookErr error
	db.testHookAfterTruncatePreflight = func() {
		_, hookErr = ext.Exec(`UPDATE kv SET v = ? WHERE k = 15`, bytes.Repeat([]byte{0xfe}, 1000))
	}

	db.ckptMu.Lock()
	r, err := db.checkpointLocked(context.Background(), "TRUNCATE", TriggerSize)
	db.ckptMu.Unlock()
	if err != nil {
		t.Fatalf("TRUNCATE: %v", err)
	}
	if hookErr != nil {
		t.Fatalf("foreign commit in preflight gap failed: %v", hookErr)
	}
	if !r.ForeignWrite {
		t.Fatalf("expected ForeignWrite=true after foreign commit in preflight gap: r=%+v", r)
	}
	if CaptureAnomaly(anomalies.Load())&AnomalyForeignWrite == 0 {
		t.Fatalf("expected AnomalyForeignWrite on foreign commit in TRUNCATE gap, got %d", anomalies.Load())
	}
}

// TestDisableBarrierWhileResultInFlightAndConsumerStop (reasserting
// SetEnabled(true) is a no-op preserving continuity, SetEnabled(false) drops
// stale callbacks, non-reentrant consumer and result-handler stops never
// deadlock) and live MaxStagingBytes overrun.
func TestDisableBarrierWhileResultInFlightAndConsumerStop(t *testing.T) {
	t.Run("disable_while_result_in_flight_drops_stale_callback", func(t *testing.T) {
		dir := t.TempDir()
		var disabled atomic.Bool
		var staleSeen atomic.Int64

		db, err := Open(context.Background(), Options{
			Path:         filepath.Join(dir, "s5-barrier.db"),
			PassiveEvery: 10 * time.Second,
			Capture: &CaptureOptions{
				Enabled: true,
				OnResult: func(_ wal.Result, _ error, _ CaptureAnomaly) bool {
					if disabled.Load() {
						staleSeen.Add(1)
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
				_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (1, ?)`, []byte("in-flight"))
				return err
			})
		}()
		<-paused

		// Operator disables capture while old generation's result is paused before delivery.
		disabled.Store(true)
		db.SetCaptureEnabled(false)
		close(release)
		if err := <-writeDone; err != nil {
			t.Fatal(err)
		}
		if staleSeen.Load() != 0 {
			t.Fatalf("stale-generation OnResult fired %d times after SetCaptureEnabled(false)", staleSeen.Load())
		}
	})

	t.Run("reassert_enable_while_in_flight_preserves_continuity", func(t *testing.T) {
		dir := t.TempDir()
		var deliveredCommits atomic.Int64

		db, err := Open(context.Background(), Options{
			Path:         filepath.Join(dir, "s5-reassert.db"),
			PassiveEvery: 10 * time.Second,
			Capture: &CaptureOptions{
				Enabled: true,
				OnResult: func(res wal.Result, _ error, a CaptureAnomaly) bool {
					if a == AnomalyNone {
						deliveredCommits.Add(int64(res.CommitCount))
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
		beforeDelivered := deliveredCommits.Load()
		beforeGen := db.capture.Generation()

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
				_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (1, ?)`, []byte("reassert"))
				return err
			})
		}()
		<-paused

		// Reassert SetCaptureEnabled(true) while already enabled: must be a no-op!
		db.SetCaptureEnabled(true)
		if gotGen := db.capture.Generation(); gotGen != beforeGen {
			close(release)
			t.Fatalf("already-enabled SetCaptureEnabled(true) bumped generation %d -> %d", beforeGen, gotGen)
		}
		close(release)
		if err := <-writeDone; err != nil {
			t.Fatal(err)
		}
		if deliveredCommits.Load() != beforeDelivered+1 {
			t.Fatalf("in-flight commit dropped after reasserting enable: %d -> %d", beforeDelivered, deliveredCommits.Load())
		}
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (2, ?)`, []byte("next"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if deliveredCommits.Load() != beforeDelivered+2 {
			t.Fatalf("post-reassert continuity broken: delivered=%d, want %d", deliveredCommits.Load(), beforeDelivered+2)
		}
	})

	t.Run("result_handler_non_reentrant_stop_without_deadlock", func(t *testing.T) {
		dir := t.TempDir()
		var calls atomic.Int64
		db, err := Open(context.Background(), Options{
			Path:         filepath.Join(dir, "s5-handler-stop.db"),
			PassiveEvery: 10 * time.Second,
			Capture: &CaptureOptions{
				Enabled: true,
				OnResult: func(res wal.Result, _ error, _ CaptureAnomaly) bool {
					if res.CommitCount > 0 {
						calls.Add(1)
						return true // non-reentrant stop signal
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
		if db.CaptureEnabled() {
			t.Fatal("expected capture to stop when OnResult returned stop=true")
		}
		if calls.Load() != 1 {
			t.Fatalf("OnResult called %d times, want 1", calls.Load())
		}
	})

	t.Run("non_reentrant_consumer_stop_disables_without_deadlock", func(t *testing.T) {
		dir := t.TempDir()
		rec := &pageRecorder{stopErr: errors.New("tick cap reached")}
		var gotAnomaly atomic.Uint32
		db, err := Open(context.Background(), Options{
			Path:         filepath.Join(dir, "s5-stop.db"),
			PassiveEvery: 10 * time.Second,
			Capture: &CaptureOptions{
				Enabled:  true,
				Consumer: rec,
				OnResult: func(_ wal.Result, _ error, a CaptureAnomaly) bool {
					gotAnomaly.Or(uint32(a))
					return false
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		initTestTable(t, db)

		if db.CaptureEnabled() {
			t.Fatal("expected capture to disable itself after consumer returned stop error")
		}
		if CaptureAnomaly(gotAnomaly.Load())&AnomalyConsumerStop == 0 {
			t.Fatalf("expected AnomalyConsumerStop, got %d", gotAnomaly.Load())
		}
	})

	t.Run("live_staging_budget_overrun_breaks_chain", func(t *testing.T) {
		dir := t.TempDir()
		var gotAnomaly atomic.Uint32
		db, err := Open(context.Background(), Options{
			Path:         filepath.Join(dir, "s4-live.db"),
			PassiveEvery: 10 * time.Second,
			Capture: &CaptureOptions{
				Enabled:         true,
				MaxStagingBytes: 16 << 10, // 16 KiB raw frame cap
				OnResult: func(_ wal.Result, _ error, a CaptureAnomaly) bool {
					gotAnomaly.Or(uint32(a))
					return false
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		initTestTable(t, db)

		big := bytes.Repeat([]byte{0x77}, 3000)
		if err := db.Write(context.Background(), func(tx *Tx) error {
			for i := 0; i < 16; i++ {
				if _, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (?, ?)`, i, big); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if db.CaptureEnabled() {
			t.Fatal("expected capture to stop after raw staging budget overrun")
		}
		if CaptureAnomaly(gotAnomaly.Load())&AnomalyStagingLimit == 0 {
			t.Fatalf("expected AnomalyStagingLimit, got %d", gotAnomaly.Load())
		}
	})
}

// TestSnapshotBaseCommitDuringFsyncAndDisabledCapture checks that disabled
// capture is refused, mid-snapshot capture disable fails and cleans up dest,
// and an owned commit + capture disable during fsync does not skew EndCommit /
// Page1 / PageCount from the final backup step.
func TestSnapshotBaseCommitDuringFsyncAndDisabledCapture(t *testing.T) {
	dir := t.TempDir()
	rec := &pageRecorder{}
	db, err := Open(context.Background(), Options{
		Path:         filepath.Join(dir, "s6.db"),
		PassiveEvery: 10 * time.Second,
		Capture: &CaptureOptions{
			Enabled:  false,
			Consumer: rec,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	initTestTable(t, db)

	// 1. Disabled capture fails immediately with ErrCaptureDisabled.
	disabledDest := filepath.Join(dir, "disabled.db")
	if _, err := db.SnapshotBase(context.Background(), disabledDest, Unpaced, nil, nil); !errors.Is(err, ErrCaptureDisabled) {
		t.Fatalf("SnapshotBase with disabled capture err = %v, want ErrCaptureDisabled", err)
	}
	if _, err := os.Stat(disabledDest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disabled dest should not exist, stat err = %v", err)
	}

	// Enable capture and populate enough pages for multi-step backup.
	db.SetCaptureEnabled(true)
	if err := db.Write(context.Background(), func(tx *Tx) error {
		for i := 1; i <= 40; i++ {
			if _, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (?, ?)`, i, bytes.Repeat([]byte{byte(i)}, 1500)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Disabling capture mid-snapshot fails with ErrCaptureInterrupted and removes dest.
	interruptedDest := filepath.Join(dir, "interrupted.db")
	_, err = db.SnapshotBase(context.Background(), interruptedDest, SnapshotOptions{StepPages: 2, Pause: 5 * time.Millisecond}, func(*sql.Conn) error {
		go func() {
			time.Sleep(10 * time.Millisecond)
			db.SetCaptureEnabled(false)
		}()
		return nil
	}, nil)
	if !errors.Is(err, ErrCaptureInterrupted) {
		t.Fatalf("mid-snapshot disable err = %v, want ErrCaptureInterrupted", err)
	}
	if _, statErr := os.Stat(interruptedDest); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("interrupted dest not removed: %v", statErr)
	}

	// 3. Re-enable capture; force an owned write + SetCaptureEnabled(false) DURING
	// fsync (after the final backup step). EndCommit, Page1, and PageCount must
	// match the final backup step's snapshot, NOT the post-step fsync write.
	db.SetCaptureEnabled(true)
	if err := db.Write(context.Background(), func(tx *Tx) error {
		_, err := tx.ExecContext(bg, `UPDATE kv SET v = ? WHERE k = 2`, bytes.Repeat([]byte{0x22}, 1500))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	var liveAtEnd [][]byte
	var fsyncWriteErr error
	db.testHookBeforeSnapshotSync = func() {
		// Disable capture and mutate page 2 during fsync; neither must leak into
		// SnapshotBase's already-captured EndCommit/Page1/PageCount.
		db.SetCaptureEnabled(false)
		fsyncWriteErr = db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `UPDATE kv SET v = ? WHERE k = 2`, bytes.Repeat([]byte{0xee}, 1500))
			return err
		})
	}
	dest := filepath.Join(dir, "fsync-race.db")
	res, err := db.SnapshotBase(context.Background(), dest, Unpaced, nil, func(c *sql.Conn) error {
		var rerr error
		liveAtEnd, rerr = readLivePages(c)
		return rerr
	})
	db.testHookBeforeSnapshotSync = nil
	if err != nil {
		t.Fatalf("SnapshotBase during fsync race: %v", err)
	}
	if fsyncWriteErr != nil {
		t.Fatalf("fsync-time write failed: %v", fsyncWriteErr)
	}

	snapBytes, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	ps := len(res.Page1)
	rebuilt := make([]byte, res.PageCount*ps)
	copy(rebuilt, snapBytes[:min(len(snapBytes), len(rebuilt))])
	for _, cm := range rec.slice(res.StartCommit, res.EndCommit) {
		for pgno, data := range cm.Pages {
			off := int(pgno-1) * ps
			if off+ps <= len(rebuilt) {
				copy(rebuilt[off:off+ps], data)
			}
		}
	}
	copy(rebuilt[0:ps], res.Page1)

	expected := bytes.Join(liveAtEnd, nil)
	if !bytes.Equal(rebuilt, expected) {
		t.Fatalf("rebuilt base after fsync-time write does not match EndCommit live DB")
	}
}

// TestCaptureCatchUpAfterCloseReturnsErrClosed checks that when an external
// reader leaves the WAL in place across Close(), CaptureCatchUp returns
// ErrClosed without reopening the WAL or calling the consumer.
func TestCaptureCatchUpAfterCloseReturnsErrClosed(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "s7.db")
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
	initTestTable(t, db)

	// External reader pins the WAL so Close's TRUNCATE is busy and leaves -wal.
	ext, err := sql.Open("sqlite", fileURI(dbPath, "_pragma=busy_timeout(200)"))
	if err != nil {
		t.Fatal(err)
	}
	defer ext.Close()
	rtx, err := ext.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	var cnt int
	if err := rtx.QueryRow(`SELECT COUNT(*) FROM kv`).Scan(&cnt); err != nil {
		_ = rtx.Rollback()
		t.Fatal(err)
	}
	if err := db.Write(context.Background(), func(tx *Tx) error {
		_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (1, ?)`, []byte("pinned-close"))
		return err
	}); err != nil {
		_ = rtx.Rollback()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		_ = rtx.Rollback()
		t.Fatal(err)
	}
	_ = rtx.Rollback()

	before := len(rec.slice(0, 1000))
	if _, err := db.CaptureCatchUp(); !errors.Is(err, ErrClosed) {
		t.Fatalf("CaptureCatchUp after Close err = %v, want ErrClosed", err)
	}
	if after := len(rec.slice(0, 1000)); after != before {
		t.Fatalf("consumer called after Close: commits %d -> %d", before, after)
	}
}

// TestStartupCatchUpBeforeDestructiveSizeCheckpoint checks that reopening a
// DB whose WAL is already above WALBound completes startup catch-up before the
// checkpointer can run a destructive size TRUNCATE.
func TestStartupCatchUpBeforeDestructiveSizeCheckpoint(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "s13.db")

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

	// Pin an external reader so db1.Close leaves the WAL (> 4 KiB) intact.
	ext, err := sql.Open("sqlite", fileURI(dbPath, "_pragma=busy_timeout(200)"))
	if err != nil {
		t.Fatal(err)
	}
	rtx, err := ext.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	var cnt int
	_ = rtx.QueryRow(`SELECT COUNT(*) FROM kv`).Scan(&cnt)

	for i := 1; i <= 5; i++ {
		if err := db1.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (?, ?)`, i, bytes.Repeat([]byte{byte(i)}, 2000))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Copy db + -wal while live (simulating a crash leaving a large uncheckpointed
	// WAL on disk, since closing the last SQLite connection cleanly removes -wal).
	crashDir := t.TempDir()
	crashPath := filepath.Join(crashDir, "s13-crash.db")
	for _, suf := range []string{"", "-wal"} {
		data, err := os.ReadFile(dbPath + suf)
		if err != nil {
			t.Fatalf("read %s: %v", suf, err)
		}
		if err := os.WriteFile(crashPath+suf, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", suf, err)
		}
	}
	_ = db1.Close()
	_ = rtx.Rollback()
	_ = ext.Close()

	// Reopen crashPath with tiny PassiveEvery and tiny WALBound so size TRUNCATE
	// triggers right after checkpointLoop starts; startup catch-up must have
	// already captured all 5 resumed commits before TRUNCATE runs.
	rec := &pageRecorder{}
	var anomalies atomic.Int64
	db2, err := Open(context.Background(), Options{
		Path:         crashPath,
		PassiveEvery: 10 * time.Millisecond,
		WALBound:     1024,
		Capture: &CaptureOptions{
			Enabled:  true,
			Resume:   &savedCursor,
			Consumer: rec,
			OnResult: func(_ wal.Result, _ error, a CaptureAnomaly) bool {
				if a != AnomalyNone {
					anomalies.Add(1)
				}
				return false
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !db2.CaptureStats().NeedsVerification {
		_ = db2.Close()
		t.Fatal("expected startup catch-up on resumed WAL to set NeedsVerification=true")
	}
	time.Sleep(60 * time.Millisecond)
	_ = db2.Close()

	if got := len(rec.slice(0, 100)); got != 5 {
		t.Fatalf("startup catch-up captured %d commits before size TRUNCATE, want 5", got)
	}
	if anomalies.Load() != 0 {
		t.Fatalf("startup catch-up saw %d anomalies", anomalies.Load())
	}
}

// TestMultiprocessReaderPinSurvivesCaptureToggle checks that because WAL
// capture never opens or closes -shm, toggling capture off/on or resetting
// capture never drops SQLite's process-wide POSIX locks on -shm. A reader
// snapshot pinned in this process remains protected against a checkpointer and
// writer running in a separate OS process.
func TestMultiprocessReaderPinSurvivesCaptureToggle(t *testing.T) {
	if dbPath := os.Getenv("VARLATCH_S2_CHILD_DB"); dbPath != "" {
		// Child process: attempt TRUNCATE checkpoint and write new data.
		ext, err := sql.Open("sqlite", fileURI(dbPath, "_pragma=busy_timeout(200)", "_pragma=wal_autocheckpoint(0)"))
		if err != nil {
			t.Fatalf("child open: %v", err)
		}
		defer ext.Close()
		var busy, logF, ckptF int
		if err := ext.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logF, &ckptF); err != nil {
			t.Fatalf("child TRUNCATE: %v", err)
		}
		if busy == 0 {
			t.Fatalf("child TRUNCATE succeeded (busy=0, log=%d, ckpt=%d) despite parent pinned reader!", logF, ckptF)
		}
		// Overwrite row 1 with new data in WAL; parent's pinned reader must still see old value.
		if _, err := ext.Exec(`UPDATE kv SET v = ? WHERE k = 1`, bytes.Repeat([]byte{0xdd}, 4000)); err != nil {
			t.Fatalf("child update: %v", err)
		}
		// Second TRUNCATE must still be blocked by parent's pinned reader.
		if err := ext.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logF, &ckptF); err != nil {
			t.Fatalf("child TRUNCATE 2: %v", err)
		}
		if busy == 0 {
			t.Fatalf("child TRUNCATE 2 succeeded (busy=0) despite parent pinned reader!")
		}
		return
	}

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "s2-mp.db")
	db, err := Open(context.Background(), Options{
		Path:         dbPath,
		PassiveEvery: 10 * time.Second,
		Capture:      &CaptureOptions{Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	initTestTable(t, db)

	origVal := bytes.Repeat([]byte{0xaa}, 4000)
	if err := db.Write(context.Background(), func(tx *Tx) error {
		_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (1, ?)`, origVal)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Pin a read snapshot in parent process.
	rtx, err := db.Reader().BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rtx.Rollback()
	var gotBefore []byte
	if err := rtx.QueryRow(`SELECT v FROM kv WHERE k = 1`).Scan(&gotBefore); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBefore, origVal) {
		t.Fatal("initial pinned read mismatch")
	}

	// Toggle capture off, reset cursor, and re-enable multiple times (which
	// closes and reopens capture's WAL fd, and would drop POSIX locks if -shm
	// were ever opened and closed).
	for i := 0; i < 3; i++ {
		db.SetCaptureEnabled(false)
		db.ResetCaptureCursor()
		db.SetCaptureEnabled(true)
	}

	// Spawn a separate OS process that attempts TRUNCATE and overwrites row 1.
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestMultiprocessReaderPinSurvivesCaptureToggle$", "-test.v")
	cmd.Env = append(os.Environ(), "VARLATCH_S2_CHILD_DB="+dbPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("multiprocess child failed: %v\n%s", err, out)
	}

	// Verify parent's pinned snapshot still reads origVal intact.
	var gotAfter []byte
	if err := rtx.QueryRow(`SELECT v FROM kv WHERE k = 1`).Scan(&gotAfter); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotAfter, origVal) {
		t.Fatalf("parent pinned snapshot corrupted after capture toggle + child checkpoint")
	}
}

func appendSyntheticWALCommitFrame(t *testing.T, walPath string, pgno, dbSize uint32, pageData []byte) {
	t.Helper()
	raw, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("read wal: %v", err)
	}
	if len(raw) < 32 {
		t.Fatalf("wal too short: %d", len(raw))
	}
	magic := binary.BigEndian.Uint32(raw[0:4])
	bigEndian := magic == 0x377f0683
	ps := int(binary.BigEndian.Uint32(raw[8:12]))
	if ps == 1 {
		ps = 65536
	}
	salt1 := binary.BigEndian.Uint32(raw[16:20])
	salt2 := binary.BigEndian.Uint32(raw[20:24])
	frameSz := 24 + ps
	if len(pageData) != ps {
		t.Fatalf("pageData len=%d != pageSize=%d", len(pageData), ps)
	}
	// Find the cumulative checksum at the last valid frame of this cycle.
	s1 := binary.BigEndian.Uint32(raw[24:28])
	s2 := binary.BigEndian.Uint32(raw[28:32])
	cksum := func(b []byte, a, bsum uint32) (uint32, uint32) {
		for i := 0; i+8 <= len(b); i += 8 {
			if bigEndian {
				a += binary.BigEndian.Uint32(b[i:]) + bsum
				bsum += binary.BigEndian.Uint32(b[i+4:]) + a
			} else {
				a += binary.LittleEndian.Uint32(b[i:]) + bsum
				bsum += binary.LittleEndian.Uint32(b[i+4:]) + a
			}
		}
		return a, bsum
	}
	off := 32
	for off+frameSz <= len(raw) {
		fr := raw[off : off+frameSz]
		if binary.BigEndian.Uint32(fr[8:12]) != salt1 || binary.BigEndian.Uint32(fr[12:16]) != salt2 {
			break
		}
		a, b := cksum(fr[0:8], s1, s2)
		a, b = cksum(fr[24:], a, b)
		if a != binary.BigEndian.Uint32(fr[16:20]) || b != binary.BigEndian.Uint32(fr[20:24]) {
			break
		}
		s1, s2 = a, b
		off += frameSz
	}
	fh := make([]byte, 24)
	binary.BigEndian.PutUint32(fh[0:4], pgno)
	binary.BigEndian.PutUint32(fh[4:8], dbSize)
	binary.BigEndian.PutUint32(fh[8:12], salt1)
	binary.BigEndian.PutUint32(fh[12:16], salt2)
	s1, s2 = cksum(fh[0:8], s1, s2)
	s1, s2 = cksum(pageData, s1, s2)
	binary.BigEndian.PutUint32(fh[16:20], s1)
	binary.BigEndian.PutUint32(fh[20:24], s2)

	f, err := os.OpenFile(walPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(append(fh, pageData...), int64(off)); err != nil {
		t.Fatal(err)
	}
}

// TestAbandonedForeignCommitFrameAndOversizedResumeCursor verifies:
//   - corrupting or truncating the WAL right after a real commit breaks
//     the chain with AnomalyError.
//   - an abandoned checksum-valid foreign commit frame appended beyond our
//     commit in -wal (without updating SQLite) is never delivered as ours and
//     breaks the chain; an oversized resume cursor fails closed.
func TestAbandonedForeignCommitFrameAndOversizedResumeCursor(t *testing.T) {
	t.Run("s3_corrupt_wal_after_commit_breaks_chain", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "s3.db")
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
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (1, ?)`, []byte("seed"))
			return err
		}); err != nil {
			t.Fatal(err)
		}

		// Right after commit #2 and before capture runs, corrupt the newly appended commit frame.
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
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (2, ?)`, []byte("corrupted"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if CaptureAnomaly(anomalies.Load())&AnomalyError == 0 {
			t.Fatalf("corrupt WAL after commit did not raise AnomalyError: anomalies=%d", anomalies.Load())
		}
	})

	t.Run("s4_abandoned_foreign_commit_frame_not_delivered", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "s4-abandoned.db")
		rec := &pageRecorder{}
		var anomalies atomic.Uint32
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
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (1, ?)`, []byte("seed"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		commitsBefore := len(rec.slice(0, 100))

		// Append a checksum-valid commit frame right after our commit (simulating
		// a foreign writer that wrote a commit frame and abandoned before updating
		// SQLite). Because capture caps scanning at SQLite's published WAL endpoint,
		// the abandoned frame is never read or delivered and the chain stays intact.
		abandonedMarker := bytes.Repeat([]byte{0xab}, 4096)
		var once sync.Once
		db.testHookBeforeCommitCapture = func() {
			once.Do(func() {
				appendSyntheticWALCommitFrame(t, dbPath+"-wal", 2, 2, abandonedMarker)
			})
		}
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (2, ?)`, []byte("own-commit"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		db.testHookBeforeCommitCapture = nil

		// Exactly our 1 own commit is delivered; the abandoned extra commit is never delivered.
		gotCommits := rec.slice(int64(commitsBefore), 100)
		if len(gotCommits) != 1 {
			t.Fatalf("delivered %d commits (abandoned foreign commit leaked!), want 1", len(gotCommits))
		}
		for _, cm := range gotCommits {
			for _, data := range cm.Pages {
				if bytes.Equal(data, abandonedMarker) {
					t.Fatal("abandoned foreign commit frame payload was delivered to PageConsumer")
				}
			}
		}
		if got := CaptureAnomaly(anomalies.Load()); got != AnomalyNone {
			t.Fatalf("unexpected anomaly after endpoint-capped skip of abandoned tail: anomalies=%d", got)
		}
	})

	t.Run("s4_oversized_resume_cursor_breaks_chain", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "s4-resume.db")
		db1, err := Open(context.Background(), Options{
			Path:         dbPath,
			PassiveEvery: 10 * time.Second,
			Capture:      &CaptureOptions{Enabled: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		initTestTable(t, db1)
		oversized := db1.CaptureCursor()
		oversized.Frames += 5 // beyond actual WAL frame end

		// Copy live db + -wal to simulate reopening with an oversized persisted cursor.
		crashDir := t.TempDir()
		crashPath := filepath.Join(crashDir, "s4-resume.db")
		for _, suf := range []string{"", "-wal"} {
			data, err := os.ReadFile(dbPath + suf)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(crashPath+suf, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		_ = db1.Close()

		var anomalies atomic.Uint32
		db2, err := Open(context.Background(), Options{
			Path:         crashPath,
			PassiveEvery: 10 * time.Second,
			Capture: &CaptureOptions{
				Enabled: true,
				Resume:  &oversized,
				OnResult: func(_ wal.Result, _ error, a CaptureAnomaly) bool {
					anomalies.Or(uint32(a))
					return false
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer db2.Close()
		if CaptureAnomaly(anomalies.Load())&AnomalyError == 0 {
			t.Fatalf("oversized resume cursor did not fail closed: anomalies=%d", anomalies.Load())
		}
	})
}

// TestSnapshotBaseForeignCommitAtFinalStepBoundary forces a foreign
// connection to insert new pages right at the final-step boundary (after
// backup Step finishes and before final metadata/Finish). Verifies the pinned
// read transaction prevents metadata drift AND the write-lock proof rejects
// SnapshotBase with ErrCaptureInterrupted and removes dest.
func TestSnapshotBaseForeignCommitAtFinalStepBoundary(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "s6-boundary.db")
	db, err := Open(context.Background(), Options{
		Path:         dbPath,
		PassiveEvery: 10 * time.Second,
		Capture:      &CaptureOptions{Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	initTestTable(t, db)
	for i := 1; i <= 10; i++ {
		if err := db.Write(context.Background(), func(tx *Tx) error {
			_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (?, ?)`, i, bytes.Repeat([]byte{byte(i)}, 2000))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}

	ext, err := sql.Open("sqlite", fileURI(dbPath, "_pragma=busy_timeout(5000)"))
	if err != nil {
		t.Fatal(err)
	}
	defer ext.Close()

	var foreignErr error
	var foreignFired atomic.Bool
	db.testHookAfterSnapshotStep = func() {
		if foreignFired.CompareAndSwap(false, true) {
			// Insert multiple pages from a foreign connection right at the final-step boundary.
			_, foreignErr = ext.Exec(`INSERT INTO kv (k, v) VALUES (999, ?)`, bytes.Repeat([]byte{0xee}, 16384))
		}
	}
	dest := filepath.Join(dir, "s6-snap.db")
	_, err = db.SnapshotBase(context.Background(), dest, Unpaced, nil, nil)
	db.testHookAfterSnapshotStep = nil
	if foreignErr != nil {
		t.Fatalf("foreign insert at boundary failed: %v", foreignErr)
	}
	if !foreignFired.Load() {
		t.Fatal("testHookAfterSnapshotStep did not fire")
	}
	if !errors.Is(err, ErrCaptureInterrupted) {
		t.Fatalf("SnapshotBase after foreign commit at final-step boundary err = %v, want ErrCaptureInterrupted", err)
	}
	if _, statErr := os.Stat(dest); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed SnapshotBase left dest behind: %v", statErr)
	}
}

// TestOneConnectionReadPoolExhaustionDoesNotDeadlockSnapshotOrClose verifies
// With ReadConns=1 and active background PASSIVE ticks, holding the sole
// public reader connection open while calling Snapshot, SnapshotBase, and Close
// never deadlocks.
func TestOneConnectionReadPoolExhaustionDoesNotDeadlockSnapshotOrClose(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "s7-pool.db")
	db, err := Open(context.Background(), Options{
		Path:         dbPath,
		ReadConns:    1,
		PassiveEvery: 10 * time.Millisecond,
		Capture:      &CaptureOptions{Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	initTestTable(t, db)
	if err := db.Write(context.Background(), func(tx *Tx) error {
		_, err := tx.ExecContext(bg, `INSERT INTO kv (k, v) VALUES (1, ?)`, bytes.Repeat([]byte{0x42}, 1024))
		return err
	}); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}

	// Exhaust the 1-connection public reader pool and hold it across PASSIVE ticks + Snapshot.
	rtx, err := db.Reader().BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	var cnt int
	if err := rtx.QueryRow(`SELECT COUNT(*) FROM kv`).Scan(&cnt); err != nil {
		_ = rtx.Rollback()
		_ = db.Close()
		t.Fatal(err)
	}

	// Let several background PASSIVE ticks fire while the sole reader is leased.
	time.Sleep(50 * time.Millisecond)

	// Snapshot must complete without deadlocking on ckptRun vs the exhausted reader pool.
	snapDone := make(chan error, 1)
	go func() {
		_, serr := db.Snapshot(context.Background(), filepath.Join(dir, "snap1.db"), Unpaced)
		snapDone <- serr
	}()
	select {
	case err := <-snapDone:
		if err != nil {
			_ = rtx.Rollback()
			_ = db.Close()
			t.Fatalf("Snapshot with exhausted 1-conn reader pool failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		_ = rtx.Rollback()
		t.Fatal("Snapshot deadlocked with ReadConns=1 held by caller")
	}

	// SnapshotBase must also complete without deadlocking.
	baseDone := make(chan error, 1)
	go func() {
		_, berr := db.SnapshotBase(context.Background(), filepath.Join(dir, "snap2.db"), Unpaced, nil, nil)
		baseDone <- berr
	}()
	select {
	case err := <-baseDone:
		if err != nil {
			_ = rtx.Rollback()
			_ = db.Close()
			t.Fatalf("SnapshotBase with exhausted 1-conn reader pool failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		_ = rtx.Rollback()
		t.Fatal("SnapshotBase deadlocked with ReadConns=1 held by caller")
	}

	// Release reader and verify Close completes promptly.
	_ = rtx.Rollback()
	closeDone := make(chan error, 1)
	go func() { closeDone <- db.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close hung after ReadConns=1 pool exhaustion")
	}
}

// BenchmarkCaptureWriteLockOverhead measures the added per-batch latency of
// steps 1, 2, and 4 of the write-lock capture proof (BEGIN IMMEDIATE, PRAGMA
// data_version, ROLLBACK) and reports p50/p95/p99.
func BenchmarkCaptureWriteLockOverhead(b *testing.B) {
	ctx := context.Background()
	db, err := Open(ctx, Options{Path: filepath.Join(b.TempDir(), "bench.db"), PassiveEvery: time.Hour})
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	if err := db.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE kv (k INTEGER PRIMARY KEY, v BLOB NOT NULL) STRICT`)
		return err
	}); err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, 512)
	durs := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		if err := db.Write(ctx, func(tx *Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO kv (v) VALUES (?)`, payload)
			return err
		}); err != nil {
			b.Fatal(err)
		}
		var d time.Duration
		b.StartTimer()
		_, err := db.onWriterConn(func(c *sql.Conn) error {
			t0 := time.Now()
			if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
				return err
			}
			var dv int64
			if err := c.QueryRowContext(ctx, "PRAGMA data_version").Scan(&dv); err != nil {
				_, _ = c.ExecContext(ctx, "ROLLBACK")
				return err
			}
			if _, err := c.ExecContext(ctx, "ROLLBACK"); err != nil {
				return err
			}
			d = time.Since(t0)
			return nil
		})
		if err != nil {
			b.Fatal(err)
		}
		durs = append(durs, d)
	}
	if len(durs) > 0 {
		slices.Sort(durs)
		b.ReportMetric(float64(durs[len(durs)*50/100].Nanoseconds())/1e3, "p50-us/op")
		b.ReportMetric(float64(durs[len(durs)*99/100].Nanoseconds())/1e3, "p99-us/op")
	}
}

type genTestConsumer struct {
	mu    sync.Mutex
	gens  []uint64
	pages int
}

func (g *genTestConsumer) OnCommitPages([]wal.PageRef, uint32) error { return nil }

func (g *genTestConsumer) OnCommitPagesGen(gen uint64, pages []wal.PageRef, _ uint32) error {
	g.mu.Lock()
	g.gens = append(g.gens, gen)
	g.pages += len(pages)
	g.mu.Unlock()
	return nil
}

// TestSyncWALCaptureGenEndToEndAndRearmBarrier verifies end-to-end generation
// propagation across GenPageConsumer, OnResultGen, and RearmCapture:
//  1. An old OnCommitted scan paused before mu.Lock drops cleanly after Rearm.
//  2. An in-flight OnResultGen delivery blocks Rearm until it completes.
//  3. A result paused before deliverResult drops cleanly after Rearm.
func TestSyncWALCaptureGenEndToEndAndRearmBarrier(t *testing.T) {
	ctx := context.Background()

	t.Run("old_scan_entering_after_rearm_dropped", func(t *testing.T) {
		dir := t.TempDir()
		cons := &genTestConsumer{}
		var resGens []uint64
		var resMu sync.Mutex

		db, err := Open(ctx, Options{
			Path:         filepath.Join(dir, "old-scan.db"),
			PassiveEvery: time.Hour,
			Capture: &CaptureOptions{
				Enabled:  true,
				Consumer: cons,
				OnResultGen: func(gen uint64, _ wal.Result, _ error, _ CaptureAnomaly) bool {
					resMu.Lock()
					resGens = append(resGens, gen)
					resMu.Unlock()
					return false
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		initTestTable(t, db)

		sc := db.capture.(*SyncWALCapture)
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		sc.testHookBeforeLock = func() {
			once.Do(func() {
				close(entered)
				<-release
			})
		}

		writeDone := make(chan error, 1)
		go func() {
			writeDone <- db.Write(ctx, func(tx *Tx) error {
				_, err := tx.ExecContext(ctx, `INSERT INTO kv (k, v) VALUES (1, ?)`, []byte("v1"))
				return err
			})
		}()

		<-entered
		var armedGen uint64
		newGen := db.RearmCapture(func(g uint64) { armedGen = g })
		if newGen == 0 || armedGen != newGen {
			t.Fatalf("RearmCapture = %d, armed = %d", newGen, armedGen)
		}
		sc.testHookBeforeLock = nil
		close(release)
		if err := <-writeDone; err != nil {
			t.Fatalf("write: %v", err)
		}

		// The paused old scan must not have delivered pages or results under newGen.
		cons.mu.Lock()
		for _, g := range cons.gens {
			if g == newGen {
				cons.mu.Unlock()
				t.Fatalf("old scan delivered pages under new generation %d", newGen)
			}
		}
		cons.mu.Unlock()
		resMu.Lock()
		for _, g := range resGens {
			if g == newGen {
				resMu.Unlock()
				t.Fatalf("old scan delivered result under new generation %d", newGen)
			}
		}
		resMu.Unlock()
	})

	t.Run("rearm_waits_for_in_flight_delivery_and_drops_delayed_old_result", func(t *testing.T) {
		dir := t.TempDir()
		cons := &genTestConsumer{}

		inDeliver := make(chan struct{})
		releaseDeliver := make(chan struct{})
		var deliverOnce sync.Once
		var pauseArmed atomic.Bool
		var seenNewGenDeliveries atomic.Int64
		var armedGen atomic.Uint64

		db, err := Open(ctx, Options{
			Path:         filepath.Join(dir, "barrier.db"),
			PassiveEvery: time.Hour,
			Capture: &CaptureOptions{
				Enabled:  true,
				Consumer: cons,
				OnResultGen: func(gen uint64, _ wal.Result, _ error, _ CaptureAnomaly) bool {
					if ag := armedGen.Load(); ag != 0 && gen < ag {
						seenNewGenDeliveries.Add(1)
					}
					if pauseArmed.Load() {
						deliverOnce.Do(func() {
							close(inDeliver)
							<-releaseDeliver
						})
					}
					return false
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		pauseArmed.Store(true)

		writeDone := make(chan error, 1)
		go func() {
			writeDone <- db.Write(ctx, func(tx *Tx) error {
				_, err := tx.ExecContext(ctx, `CREATE TABLE kv (k INTEGER PRIMARY KEY, v BLOB NOT NULL) STRICT`)
				return err
			})
		}()

		<-inDeliver
		rearmDone := make(chan uint64, 1)
		go func() {
			rearmDone <- db.RearmCapture(func(g uint64) {
				armedGen.Store(g)
			})
		}()

		select {
		case g := <-rearmDone:
			t.Fatalf("RearmCapture returned gen %d before in-flight delivery finished", g)
		case <-time.After(30 * time.Millisecond):
		}

		close(releaseDeliver)
		newGen := <-rearmDone
		if err := <-writeDone; err != nil {
			t.Fatalf("write: %v", err)
		}
		if newGen == 0 || armedGen.Load() != newGen {
			t.Fatalf("newGen=%d armedGen=%d", newGen, armedGen.Load())
		}
		if seenNewGenDeliveries.Load() != 0 {
			t.Fatalf("stale delivery observed after rearm: %d", seenNewGenDeliveries.Load())
		}
	})
}
