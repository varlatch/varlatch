// SPDX-License-Identifier: AGPL-3.0-or-later

package replication_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/replication"
)

var testRelease = replica.Release{Version: "1.2.3-test", APIMajor: 1, DatabaseSchema: 19}

func mustTestBEK(t testing.TB) backup.BEK {
	t.Helper()
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	bek, err := backup.KeyBEK(seed[:])
	if err != nil {
		t.Fatalf("KeyBEK: %v", err)
	}
	return bek
}

func readLiveDBBytes(t testing.TB, db *storage.DB) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := db.OnWriterRead(func(c *sql.Conn) error {
		if _, err := c.ExecContext(context.Background(), "BEGIN DEFERRED"); err != nil {
			return err
		}
		defer func() { _, _ = c.ExecContext(context.Background(), "ROLLBACK") }()
		rows, err := c.QueryContext(context.Background(), "SELECT pgno, data FROM sqlite_dbpage ORDER BY pgno")
		if err != nil {
			return err
		}
		defer rows.Close()
		for expected := uint32(1); rows.Next(); expected++ {
			var pgno uint32
			var data []byte
			if err := rows.Scan(&pgno, &data); err != nil {
				return err
			}
			if pgno != expected {
				return fmt.Errorf("unexpected pgno %d != %d", pgno, expected)
			}
			out.Write(data)
		}
		return rows.Err()
	}); err != nil {
		t.Fatalf("readLiveDBBytes: %v", err)
	}
	return out.Bytes()
}

func assertSQLiteIntegrityOK(t testing.TB, dbPath string) {
	t.Helper()
	dsn := "file:" + url.PathEscape(dbPath) + "?mode=ro&immutable=1"
	sdb, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("sql.Open(%s): %v", dbPath, err)
	}
	defer sdb.Close()
	var res string
	if err := sdb.QueryRow("PRAGMA integrity_check").Scan(&res); err != nil {
		t.Fatalf("PRAGMA integrity_check: %v", err)
	}
	if res != "ok" {
		t.Fatalf("PRAGMA integrity_check = %q, want ok", res)
	}
}

func rebuildAndCheck(t testing.TB, src replica.ObjectSource, bek backup.BEK, ck *replica.ChainKey, maxSeq *uint64) (string, replica.RebuildResult) {
	t.Helper()
	dir := t.TempDir()
	outDir := filepath.Join(dir, "out")
	scratchDir := filepath.Join(dir, "scratch")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(out): %v", err)
	}
	if err := os.MkdirAll(scratchDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(scratch): %v", err)
	}
	outPath := filepath.Join(outDir, "rebuilt.db")
	res, err := replica.RebuildChain(src, bek, outPath, scratchDir, replica.RebuildOptions{
		MaxSeq:    maxSeq,
		Inspector: replication.SQLiteTipInspector{Context: t.Context()},
		ChainKey:  ck,
	})
	if err != nil {
		t.Fatalf("RebuildChain: %v", err)
	}
	if !res.Published {
		t.Fatalf("RebuildChain did not publish output")
	}
	assertSQLiteIntegrityOK(t, outPath)
	return outPath, res
}

func assertRebuiltMatchesLive(t testing.TB, db *storage.DB, rebuiltPath string) {
	t.Helper()
	got, err := os.ReadFile(rebuiltPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", rebuiltPath, err)
	}
	want := readLiveDBBytes(t, db)
	if !bytes.Equal(got, want) {
		t.Fatalf("rebuilt DB bytes (%d) differ from live sqlite_dbpage (%d)", len(got), len(want))
	}
}

func initReplicaTestDB(t testing.TB, dbPath string, col *replication.PageCollector, walBound int64, passiveEvery time.Duration, autoVacuumFull bool, onCkpt func(storage.CheckpointResult, error)) *storage.DB {
	t.Helper()
	if walBound <= 0 {
		walBound = 8 << 20
	}
	if passiveEvery <= 0 {
		passiveEvery = time.Hour
	}
	db, err := storage.Open(context.Background(), storage.Options{
		Path:         dbPath,
		WALBound:     walBound,
		PassiveEvery: passiveEvery,
		OnCheckpoint: onCkpt,
		Capture: &storage.CaptureOptions{
			Enabled:     true,
			Consumer:    col,
			OnResultGen: col.HandleResult,
		},
	})
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if autoVacuumFull {
		if err := db.OnWriterRead(func(c *sql.Conn) error {
			if _, err := c.ExecContext(context.Background(), "PRAGMA auto_vacuum = FULL"); err != nil {
				return err
			}
			_, err := c.ExecContext(context.Background(), "VACUUM")
			return err
		}); err != nil {
			t.Fatalf("PRAGMA auto_vacuum=FULL; VACUUM: %v", err)
		}
	}
	if err := db.Write(context.Background(), func(tx *storage.Tx) error {
		_, err := tx.ExecContext(context.Background(), testSchemaSQL)
		return err
	}); err != nil {
		t.Fatalf("init schema: %v", err)
	}
	return db
}

func TestBaseUnderConcurrentLoad(t *testing.T) {
	ctx := context.Background()
	bek := mustTestBEK(t)
	cfgJSON := []byte(`{"version":1,"mode":"test"}`)

	for _, mode := range []string{"quiet", "growing", "update-only"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
			col := replication.NewPageCollector(replication.CollectorOptions{})
			db := initReplicaTestDB(t, filepath.Join(root, "app.db"), col, 8<<20, time.Hour, false, nil)
			store := replication.NewLeafStore(root)
			sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
			if err != nil {
				t.Fatalf("NewSpool: %v", err)
			}
			shipper := replication.NewFakeShipper()

			// Seed initial rows so update-only and quiet have multiple pages.
			if err := db.Write(ctx, func(tx *storage.Tx) error {
				payload := bytes.Repeat([]byte("a"), 3000)
				for i := range 24 {
					if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES (?, ?)", fmt.Sprintf("k%03d", i), payload); err != nil {
						return err
					}
				}
				_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (1, 'evt_seed')")
				return err
			}); err != nil {
				t.Fatalf("seed rows: %v", err)
			}

			var stop atomic.Bool
			var auditOrder atomic.Int64
			auditOrder.Store(1)
			var wg sync.WaitGroup
			var writerErr atomic.Value
			if mode != "quiet" {
				started := make(chan struct{})
				wg.Add(1)
				go func() {
					defer wg.Done()
					close(started)
					for n := 0; n < 30 && !stop.Load(); n++ {
						ord := auditOrder.Add(1)
						err := db.Write(ctx, func(tx *storage.Tx) error {
							val := bytes.Repeat([]byte{byte('b' + (n % 20))}, 2500)
							if mode == "growing" {
								if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES (?, ?)", fmt.Sprintf("grow_%d", ord), val); err != nil {
									return err
								}
							} else {
								if _, err := tx.ExecContext(ctx, "UPDATE kv SET v = ? WHERE k = ?", val, fmt.Sprintf("k%03d", n%24)); err != nil {
									return err
								}
							}
							_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (?, ?)", ord, fmt.Sprintf("evt_%d", ord))
							return err
						})
						if err != nil {
							writerErr.Store(err)
							return
						}
					}
				}()
				<-started
			}

			builder, err := replication.NewBaseBuilder(replication.BaseOptions{
				DB: db, Collector: col, Store: store, Spool: sp, BEK: bek, Release: testRelease,
				ConfigJSON:      func() ([]byte, error) { return cfgJSON, nil },
				SnapshotOptions: storage.SnapshotOptions{StepPages: 8, Pause: time.Millisecond},
				Now:             clk.Now,
			})
			if err != nil {
				t.Fatalf("NewBaseBuilder: %v", err)
			}
			baseRes, err := builder.BuildBase(ctx, nil, nil)
			if err != nil {
				stop.Store(true)
				wg.Wait()
				t.Fatalf("BuildBase(%s): %v", mode, err)
			}
			defer baseRes.ChainKey.Clear()

			stop.Store(true)
			wg.Wait()
			if v := writerErr.Load(); v != nil {
				t.Fatalf("concurrent writer error: %v", v)
			}

			// Seal any trailing commits after BuildBase's endCommit so we can prove
			// both base-only integrity/Check-7 and live byte-for-byte identity.
			sealer, err := replication.NewTickSealer(replication.TickOptions{Store: store, Spool: sp, Now: clk.Now})
			if err != nil {
				t.Fatalf("NewTickSealer: %v", err)
			}
			st := baseRes.State
			if mode != "quiet" {
				cut, err := col.CutoverTick(ctx, db)
				if err != nil {
					t.Fatalf("CutoverTick: %v", err)
				}
				if cut.Batch.Commits > 0 {
					tr, err := sealer.SealTick(st, baseRes.Tree, baseRes.ChainKey, cut)
					if err != nil {
						t.Fatalf("SealTick trailing: %v", err)
					}
					st = tr.State
				}
			}
			if _, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil {
				t.Fatalf("DrainSpool: %v", err)
			}
			src, ok := shipper.ObjectSource(st.ChainID)
			if !ok {
				t.Fatalf("FakeShipper missing chain %s", st.ChainID)
			}
			// Base (seq 0) alone must pass real BEK scrypt derivation, Check 7, and integrity_check.
			seq0 := uint64(0)
			basePath, baseRebuilt := rebuildAndCheck(t, src, bek, nil, &seq0)
			if baseRebuilt.Tip.StateDigest != baseRes.State.LastStateDigest {
				t.Fatalf("base rebuilt digest mismatch")
			}
			if mode == "quiet" {
				assertRebuiltMatchesLive(t, db, basePath)
			} else {
				// Tip (base + trailing tick, if any) must be byte-identical to live DB.
				tipPath, _ := rebuildAndCheck(t, src, bek, baseRes.ChainKey, nil)
				assertRebuiltMatchesLive(t, db, tipPath)
			}
		})
	}
}

func TestBaseTimeComparisonCatchesDroppedPage(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	bek := mustTestBEK(t)
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db := initReplicaTestDB(t, filepath.Join(root, "app.db"), col, 8<<20, time.Hour, false, nil)
	store := replication.NewLeafStore(root)
	sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	shipper := replication.NewFakeShipper()

	var warnedChain replica.ChainID
	var warnedPages []uint32
	builder, err := replication.NewBaseBuilder(replication.BaseOptions{
		DB: db, Collector: col, Store: store, Spool: sp, BEK: bek, Release: testRelease,
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Now:        clk.Now,
		OnBaseMismatch: func(failed replica.ChainID, diffPages []uint32) {
			warnedChain = failed
			warnedPages = diffPages
		},
	})
	if err != nil {
		t.Fatalf("NewBaseBuilder: %v", err)
	}
	sealer, err := replication.NewTickSealer(replication.TickOptions{Store: store, Spool: sp, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewTickSealer: %v", err)
	}

	// Seed rows so updates touch a data page pgno > 1, then build chain 1 base.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		for i := range 8 {
			if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES (?, ?)", fmt.Sprintf("k%d", i), bytes.Repeat([]byte("x"), 3000)); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (1, 'evt_1')")
		return err
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	res1, err := builder.BuildBase(ctx, nil, nil)
	if err != nil {
		t.Fatalf("BuildBase(1): %v", err)
	}
	defer res1.ChainKey.Clear()
	st1 := res1.State

	// Mutate a kv row + audit row, cutover tick 1, and purposely drop one page pgno > 1.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE kv SET v = ? WHERE k = 'k3'", bytes.Repeat([]byte("z"), 3000)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (2, 'evt_2')")
		return err
	}); err != nil {
		t.Fatalf("update kv: %v", err)
	}
	cut, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("CutoverTick: %v", err)
	}
	var droppedPgno uint32
	for pgno := range cut.Batch.Pages {
		if pgno > 1 && pgno > droppedPgno {
			droppedPgno = pgno
		}
	}
	if droppedPgno <= 1 {
		t.Fatalf("expected captured page > 1, got %v", cut.Batch.Pages)
	}
	delete(cut.Batch.Pages, droppedPgno)

	tr1, err := sealer.SealTick(st1, res1.Tree, res1.ChainKey, cut)
	if err != nil {
		t.Fatalf("SealTick(1): %v", err)
	}
	st1 = tr1.State
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st1); err != nil {
		t.Fatalf("DrainSpool(1): %v", err)
	}

	// Advance one more commit so base 2 is strictly ahead of chain 1 seq 1 on the same audit history.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (3, 'evt_3')")
		return err
	}); err != nil {
		t.Fatalf("audit evt_3: %v", err)
	}

	// Next base must detect the mismatch, set FailedChainID == &st1.ChainID, and warn with droppedPgno.
	clk.Advance(2 * time.Hour)
	res2, err := builder.BuildBase(ctx, &st1, res1.Tree)
	if err != nil {
		t.Fatalf("BuildBase(2): %v", err)
	}
	defer res2.ChainKey.Clear()
	if res2.FailedChainID == nil || *res2.FailedChainID != st1.ChainID {
		t.Fatalf("FailedChainID = %v, want %s", res2.FailedChainID, st1.ChainID)
	}
	if warnedChain != st1.ChainID || !slices.Contains(warnedPages, droppedPgno) {
		t.Fatalf("OnBaseMismatch = (%s, %v), want (%s containing %d)", warnedChain, warnedPages, st1.ChainID, droppedPgno)
	}
	st2 := res2.State
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st2); err != nil {
		t.Fatalf("DrainSpool(2): %v", err)
	}

	// Verify SelectRestoreCopy restricts fallback on chain 1 to seq 0 (rejecting seq 1 with ErrFailedChain).
	src1, _ := shipper.ObjectSource(st1.ChainID)
	src2, _ := shipper.ObjectSource(st2.ChainID)
	seq0 := uint64(0)
	_, rb1Base := rebuildAndCheck(t, src1, bek, res1.ChainKey, &seq0)
	_, rb2Base := rebuildAndCheck(t, src2, bek, res2.ChainKey, &seq0)
	if rb2Base.Tip.FailedChainID == nil || *rb2Base.Tip.FailedChainID != st1.ChainID {
		t.Fatalf("rebuilt base 2 FailedChainID = %v, want %s", rb2Base.Tip.FailedChainID, st1.ChainID)
	}

	// Build a candidate representing chain 1 at seq 1 (marked failed by base 2).
	cand1Seq1 := replica.CandidateFromTip(rb1Base.Tip, false)
	cand1Seq1.LastSeq = 1
	cand1Seq1.AuditPosition = st1.LastAuditPosition
	cand1Seq0 := replica.CandidateFromTip(rb1Base.Tip, false)
	cand2 := replica.CandidateFromTip(rb2Base.Tip, true)
	lookup := func(_ replica.CopyCandidate, order int64) (string, bool, error) {
		return fmt.Sprintf("evt_%d", order), true, nil
	}
	if _, err := replica.SelectRestoreCopy([]replica.CopyCandidate{cand1Seq1, cand2}, replica.SelectOptions{}, lookup); !errors.Is(err, replica.ErrFailedChain) {
		t.Fatalf("SelectRestoreCopy with failed chain seq 1 err = %v, want ErrFailedChain", err)
	}
	sel, err := replica.SelectRestoreCopy([]replica.CopyCandidate{cand1Seq0, cand2}, replica.SelectOptions{}, lookup)
	if err != nil || sel.Chosen == nil || sel.Chosen.ChainID != st2.ChainID {
		t.Fatalf("SelectRestoreCopy(chain1@0, chain2@0) = (%+v, %v), want chain 2", sel, err)
	}
}

func TestLongNetworkLossEndToEndReconnect(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	bek := mustTestBEK(t)
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db := initReplicaTestDB(t, filepath.Join(root, "app.db"), col, 8<<20, time.Hour, false, nil)
	store := replication.NewLeafStore(root)
	sp, err := replication.NewSpool(store, replication.SpoolOptions{
		MaxBytes: 32 << 10, MinSegFloor: 16 << 10, MaxAge: 24 * time.Hour, Now: clk.Now,
	})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	shipper := replication.NewFakeShipper()
	builder, err := replication.NewBaseBuilder(replication.BaseOptions{
		DB: db, Collector: col, Store: store, Spool: sp, BEK: bek, Release: testRelease,
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("NewBaseBuilder: %v", err)
	}
	sealer, err := replication.NewTickSealer(replication.TickOptions{Store: store, Spool: sp, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewTickSealer: %v", err)
	}

	// Build & confirm chain 1.
	res1, err := builder.BuildBase(ctx, nil, nil)
	if err != nil {
		t.Fatalf("BuildBase(1): %v", err)
	}
	defer res1.ChainKey.Clear()
	st := res1.State
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil {
		t.Fatalf("DrainSpool(1): %v", err)
	}
	cid1 := st.ChainID

	// Network loss + 24h fake-clock expiry via SealTick.
	shipper.SetOffline(errors.New("offline"))
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('a', ?)", []byte("val"))
		return err
	}); err != nil {
		t.Fatalf("write: %v", err)
	}
	cut, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("CutoverTick: %v", err)
	}
	tr, err := sealer.SealTick(st, res1.Tree, res1.ChainKey, cut)
	if err != nil || tr.Dropped {
		t.Fatalf("SealTick(1) = (%+v, %v)", tr, err)
	}
	st = tr.State

	clk.Advance(24*time.Hour + time.Minute)
	cut2, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("CutoverTick(2): %v", err)
	}
	tr2, err := sealer.SealTick(st, res1.Tree, res1.ChainKey, cut2)
	if err != nil || !tr2.Dropped || tr2.DropReason != replication.ReasonSpoolAgeExceeded || !tr2.State.Broken {
		t.Fatalf("SealTick(24h+) = (%+v, %v), want age drop", tr2, err)
	}
	st = tr2.State
	if st.ConfirmedPred == nil || *st.ConfirmedPred != cid1 {
		t.Fatalf("ConfirmedPred lost on age drop: %v", st.ConfirmedPred)
	}

	// Reconnect: BuildBase chooses new random ChainID naming cid1 as ReplacesChainID and persists before issuance.
	shipper.SetOffline(nil)
	res2, err := builder.BuildBase(ctx, &st, nil)
	if err != nil {
		t.Fatalf("BuildBase(reconnect): %v", err)
	}
	defer res2.ChainKey.Clear()
	if res2.State.ChainID == cid1 || res2.State.ReplacesChainID == nil || *res2.State.ReplacesChainID != cid1 {
		t.Fatalf("reconnect state = %+v, want new ChainID replacing %s", res2.State, cid1)
	}
	persisted, err := store.LoadState()
	if err != nil || persisted.ChainID != res2.State.ChainID || persisted.ReplacesChainID == nil || *persisted.ReplacesChainID != cid1 {
		t.Fatalf("pre-issuance persisted state = %+v (err=%v)", persisted, err)
	}
	st2 := res2.State
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st2); err != nil {
		t.Fatalf("DrainSpool(reconnect): %v", err)
	}
	if rep := shipper.ReplacesOf(st2.ChainID); rep == nil || *rep != cid1 {
		t.Fatalf("shipper ReplacesOf(cid2) = %v, want %s", rep, cid1)
	}
	src2, _ := shipper.ObjectSource(st2.ChainID)
	rebuilt, _ := rebuildAndCheck(t, src2, bek, res2.ChainKey, nil)
	assertRebuiltMatchesLive(t, db, rebuilt)
}

func TestEarlyBaseCapDailyScheduleAndForcedBackoff(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	sched, err := replication.NewBaseSchedule(t0)
	if err != nil {
		t.Fatalf("NewBaseSchedule: %v", err)
	}
	if sched.DailyPhase < 0 || sched.DailyPhase >= 24*time.Hour {
		t.Fatalf("DailyPhase out of range: %v", sched.DailyPhase)
	}
	// Pin DailyPhase to 23h from t0 so daily schedule does not interfere with early-base check.
	sched.NextDailyAt = t0.Add(23 * time.Hour)

	cid := mustChainID(t)
	st := replication.ChainState{
		ChainID: cid, BasePaddedBytes: 1 << 20, ChainSegPaddedBytes: 2 << 20, BaseCreatedUnix: t0.Unix(),
	}
	// Before 1 hour: early-base cap blocks trigger even though segBytes > baseBytes.
	if trig, due := sched.Due(t0.Add(59*time.Minute+59*time.Second), st, false); due || trig != replication.TriggerNone {
		t.Fatalf("Due(59m59s) = (%v, %v), want (none, false)", trig, due)
	}
	// At 1 hour: early-base triggers.
	if trig, due := sched.Due(t0.Add(time.Hour), st, false); !due || trig != replication.TriggerEarlySize {
		t.Fatalf("Due(1h) = (%v, %v), want (early, true)", trig, due)
	}
	// Daily schedule triggers at NextDailyAt even when segBytes == 0.
	stQuiet := replication.ChainState{ChainID: cid, BasePaddedBytes: 1 << 20, BaseCreatedUnix: t0.Unix()}
	if trig, due := sched.Due(t0.Add(23*time.Hour), stQuiet, false); !due || trig != replication.TriggerDaily {
		t.Fatalf("Due(daily) = (%v, %v), want (daily, true)", trig, due)
	}
	sched.RecordSuccess(t0.Add(23 * time.Hour))
	if !sched.NextDailyAt.After(t0.Add(23 * time.Hour)) {
		t.Fatalf("NextDailyAt did not advance: %v", sched.NextDailyAt)
	}

	// Forced rebase bypasses the 1-hour cap immediately, with bounded exponential backoff on failures.
	stBroken := st
	stBroken.Broken = true
	if trig, due := sched.Due(t0.Add(time.Second), stBroken, false); !due || trig != replication.TriggerForced {
		t.Fatalf("Due(broken at +1s) = (%v, %v), want (forced, true)", trig, due)
	}
	now := t0.Add(time.Second)
	var lastDelay time.Duration
	for i := range 8 {
		d := sched.RecordForcedFailure(now)
		if i == 0 && d != replication.DefaultForcedBackoffMin {
			t.Fatalf("first backoff = %v, want %v", d, replication.DefaultForcedBackoffMin)
		}
		if d > replication.DefaultForcedBackoffMax {
			t.Fatalf("backoff %v exceeded max %v", d, replication.DefaultForcedBackoffMax)
		}
		if _, due := sched.Due(now.Add(d-time.Second), stBroken, false); due {
			t.Fatalf("forced rebase allowed before backoff %v elapsed", d)
		}
		if trig, due := sched.Due(now.Add(d), stBroken, false); !due || trig != replication.TriggerForced {
			t.Fatalf("forced rebase not due at backoff %v: (%v, %v)", d, trig, due)
		}
		now = now.Add(d)
		lastDelay = d
	}
	if lastDelay != replication.DefaultForcedBackoffMax {
		t.Fatalf("expected backoff to cap at %v, got %v", replication.DefaultForcedBackoffMax, lastDelay)
	}
	sched.RecordSuccess(now)
	if sched.ForcedAttempts != 0 {
		t.Fatalf("RecordSuccess did not reset ForcedAttempts")
	}
}

func TestIdleBackstopRefusesSealingAndConfigTracking(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	bek := mustTestBEK(t)
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db := initReplicaTestDB(t, filepath.Join(root, "app.db"), col, 8<<20, time.Hour, false, nil)
	store := replication.NewLeafStore(root)
	sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	shipper := replication.NewFakeShipper()

	cfg := []byte(`{"v":1}`)
	builder, err := replication.NewBaseBuilder(replication.BaseOptions{
		DB: db, Collector: col, Store: store, Spool: sp, BEK: bek, Release: testRelease,
		ConfigJSON: func() ([]byte, error) { return cfg, nil },
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("NewBaseBuilder: %v", err)
	}
	sealer, err := replication.NewTickSealer(replication.TickOptions{
		Store: store, Spool: sp, ConfigJSON: func() ([]byte, error) { return cfg, nil }, Now: clk.Now,
	})
	if err != nil {
		t.Fatalf("NewTickSealer: %v", err)
	}

	// Build base with cfg v1, then seal heartbeat (0 commits, unchanged cfg) and cfg v2 segment.
	res, err := builder.BuildBase(ctx, nil, nil)
	if err != nil {
		t.Fatalf("BuildBase: %v", err)
	}
	defer res.ChainKey.Clear()
	st := res.State

	// 1. Heartbeat tick (0 commits, unchanged config).
	cut1, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("CutoverTick(heartbeat): %v", err)
	}
	tr1, err := sealer.SealTick(st, res.Tree, res.ChainKey, cut1)
	if err != nil {
		t.Fatalf("SealTick(heartbeat): %v", err)
	}
	st = tr1.State

	// 2. Config changes to v2 on segment 2.
	cfg = []byte(`{"v":2,"changed":true}`)
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (1, 'evt_cfg2')")
		return err
	}); err != nil {
		t.Fatalf("write: %v", err)
	}
	cut2, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("CutoverTick(cfg2): %v", err)
	}
	tr2, err := sealer.SealTick(st, res.Tree, res.ChainKey, cut2)
	if err != nil {
		t.Fatalf("SealTick(cfg2): %v", err)
	}
	st = tr2.State
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil {
		t.Fatalf("DrainSpool: %v", err)
	}
	src, _ := shipper.ObjectSource(st.ChainID)
	// Segment 1 had unchanged config -> empty config in wire segment; segment 2 carries v2.
	seg1Raw, _ := src.Segment(1)
	os1, err := replica.OpenSegment(seg1Raw, st.PageSize, res.ChainKey)
	if err != nil || len(os1.ConfigJSON) != 0 {
		t.Fatalf("seg1 config = %q (err=%v), want empty", os1.ConfigJSON, err)
	}
	_, rbTip := rebuildAndCheck(t, src, bek, res.ChainKey, nil)
	if string(rbTip.Tip.ConfigJSON) != string(cfg) {
		t.Fatalf("rebuilt ConfigJSON = %q, want %q", rbTip.Tip.ConfigJSON, cfg)
	}

	// 3. Idle backstop in TickSealer: refuse to seal when Tip.Idle == false even if Batch.Broken == false.
	nonIdleCut := cut2
	nonIdleCut.Batch = replication.TickBatch{DBSize: st.PageCount, Commits: 0, Broken: false}
	nonIdleCut.Tip.Idle = false
	if _, err := sealer.SealTick(st, res.Tree, res.ChainKey, nonIdleCut); !errors.Is(err, replication.ErrNotIdle) {
		t.Fatalf("SealTick(non-idle) err = %v, want ErrNotIdle", err)
	}
	if len(sp.Pending()) != 0 {
		t.Fatalf("non-idle tick sealed object into spool")
	}

	// 4. Idle backstop in BaseBuilder: refuse to build base when DB is rewrapping.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE installation SET key_rotation_state = 'rewrapping'")
		return err
	}); err != nil {
		t.Fatalf("set rewrapping: %v", err)
	}
	if _, err := builder.BuildBase(ctx, nil, nil); !errors.Is(err, replication.ErrNotIdle) {
		t.Fatalf("BuildBase(non-idle) err = %v, want ErrNotIdle", err)
	}
}

func runSeededRandomizedWorkload(t *testing.T, seed uint64, steps int) {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	bek := mustTestBEK(t)
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	col := replication.NewPageCollector(replication.CollectorOptions{})

	var passiveCkpts, truncateCkpts atomic.Int64
	db := initReplicaTestDB(t, filepath.Join(root, "app.db"), col, 256<<10, 25*time.Millisecond, true, func(r storage.CheckpointResult, err error) {
		if err == nil && !r.Deferred {
			if r.Mode == "PASSIVE" {
				passiveCkpts.Add(1)
			} else if r.Mode == "TRUNCATE" {
				truncateCkpts.Add(1)
			}
		}
	})
	store := replication.NewLeafStore(root)
	sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	shipper := replication.NewFakeShipper()
	cfgVersion := 1
	getCfg := func() ([]byte, error) { return []byte(fmt.Sprintf(`{"seed":%d,"cfg":%d}`, seed, cfgVersion)), nil }

	builder, err := replication.NewBaseBuilder(replication.BaseOptions{
		DB: db, Collector: col, Store: store, Spool: sp, BEK: bek, Release: testRelease,
		ConfigJSON: getCfg, SnapshotOptions: storage.Unpaced, Now: clk.Now,
	})
	if err != nil {
		t.Fatalf("NewBaseBuilder: %v", err)
	}
	sealer, err := replication.NewTickSealer(replication.TickOptions{
		Store: store, Spool: sp, ConfigJSON: getCfg, Now: clk.Now,
	})
	if err != nil {
		t.Fatalf("NewTickSealer: %v", err)
	}

	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	var auditOrder int64
	nextKey := 0
	var keys []string

	// Initial base.
	baseRes, err := builder.BuildBase(ctx, nil, nil)
	if err != nil {
		t.Fatalf("initial BuildBase: %v", err)
	}
	st, tree, ck := baseRes.State, baseRes.Tree, baseRes.ChainKey
	defer func() { ck.Clear() }()
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil {
		t.Fatalf("initial DrainSpool: %v", err)
	}

	verifyTip := func(step int) {
		t.Helper()
		src, ok := shipper.ObjectSource(st.ChainID)
		if !ok {
			t.Fatalf("step %d: missing chain %s in shipper", step, st.ChainID)
		}
		var rebuilderKey *replica.ChainKey
		if st.LastSeq > 0 {
			rebuilderKey = ck // real BEK scrypt verified on every base (seq == 0)
		}
		rebuiltPath, res := rebuildAndCheck(t, src, bek, rebuilderKey, nil)
		assertRebuiltMatchesLive(t, db, rebuiltPath)
		if !slices.Equal(res.Tip.RequiredKeyVersions, []int{1}) {
			t.Fatalf("step %d: RequiredKeyVersions = %v, want [1]", step, res.Tip.RequiredKeyVersions)
		}
		if res.Tip.AuditPosition != st.LastAuditPosition {
			t.Fatalf("step %d: AuditPosition = %+v, want %+v", step, res.Tip.AuditPosition, st.LastAuditPosition)
		}
	}
	verifyTip(0)

	errRollback := errors.New("intentional spilled rollback")
	var maxPageCount uint32
	shrunk := false
	for step := 1; step <= steps; step++ {
		clk.Advance(time.Minute)
		op := rng.IntN(100)
		switch {
		case step == steps/2:
			// Mid-run base rollover: verify base-time comparison succeeds (no FailedChainID) and replaces previous confirmed chain.
			prevCID := st.ChainID
			nextBase, err := builder.BuildBase(ctx, &st, tree)
			if err != nil {
				t.Fatalf("step %d mid-run BuildBase: %v", step, err)
			}
			if nextBase.FailedChainID != nil {
				t.Fatalf("step %d unexpected FailedChainID %s (pages=%v)", step, *nextBase.FailedChainID, nextBase.MismatchPages)
			}
			ck.Clear()
			st, tree, ck = nextBase.State, nextBase.Tree, nextBase.ChainKey
			if _, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil {
				t.Fatalf("step %d DrainSpool(mid-run base): %v", step, err)
			}
			if rep := shipper.ReplacesOf(st.ChainID); rep == nil || *rep != prevCID {
				t.Fatalf("step %d ReplacesOf = %v, want %s", step, rep, prevCID)
			}
			verifyTip(step)
			continue

		case step == 2 || op < 20:
			// Multi-MB transaction (1.5 MiB blob in a single transaction, triggering WALBound TRUNCATE).
			auditOrder++
			nextKey++
			k := fmt.Sprintf("big_%d", nextKey)
			big := bytes.Repeat([]byte{byte(step)}, 1536<<10)
			if err := db.Write(ctx, func(tx *storage.Tx) error {
				if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES (?, ?)", k, big); err != nil {
					return err
				}
				_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (?, ?)", auditOrder, fmt.Sprintf("evt_%d", auditOrder))
				return err
			}); err != nil {
				t.Fatalf("step %d multi-MB tx: %v", step, err)
			}
			keys = append(keys, k)

		case (step == 4 || (op >= 20 && op < 45)) && len(keys) > 0:
			// Deletes + auto_vacuum=FULL shrink (reduces page_count).
			delCount := max(1, len(keys)/2)
			toDel := keys[:delCount]
			keys = keys[delCount:]
			auditOrder++
			if err := db.Write(ctx, func(tx *storage.Tx) error {
				for _, k := range toDel {
					if _, err := tx.ExecContext(ctx, "DELETE FROM kv WHERE k = ?", k); err != nil {
						return err
					}
				}
				_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (?, ?)", auditOrder, fmt.Sprintf("evt_%d", auditOrder))
				return err
			}); err != nil {
				t.Fatalf("step %d delete: %v", step, err)
			}

		case step == 6 || (op >= 45 && op < 60):
			// Spilled rollback (large uncommitted write that spills WAL frames then rolls back).
			spill := bytes.Repeat([]byte("R"), 512<<10)
			if err := db.Write(ctx, func(tx *storage.Tx) error {
				for i := range 3 {
					if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES (?, ?)", fmt.Sprintf("rb_%d_%d", step, i), spill); err != nil {
						return err
					}
				}
				return errRollback
			}); !errors.Is(err, errRollback) {
				t.Fatalf("step %d spilled rollback err = %v", step, err)
			}

		case op < 88:
			// Small commits (1..3 commits).
			for range 1 + rng.IntN(3) {
				auditOrder++
				nextKey++
				k := fmt.Sprintf("k_%d", nextKey)
				val := make([]byte, 200+rng.IntN(3000))
				for i := range val {
					val[i] = byte(rng.IntN(256))
				}
				if err := db.Write(ctx, func(tx *storage.Tx) error {
					if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES (?, ?)", k, val); err != nil {
						return err
					}
					_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (?, ?)", auditOrder, fmt.Sprintf("evt_%d", auditOrder))
					return err
				}); err != nil {
					t.Fatalf("step %d small commit: %v", step, err)
				}
				keys = append(keys, k)
			}

		default:
			// Heartbeat (0-commit) tick, occasionally toggling config.json.
			if rng.IntN(2) == 0 {
				cfgVersion++
			}
		}

		cut, err := col.CutoverTick(ctx, db)
		if err != nil {
			t.Fatalf("step %d CutoverTick: %v", step, err)
		}
		tr, err := sealer.SealTick(st, tree, ck, cut)
		if err != nil {
			t.Fatalf("step %d SealTick: %v", step, err)
		}
		st = tr.State
		if st.PageCount > maxPageCount {
			maxPageCount = st.PageCount
		} else if st.PageCount < maxPageCount {
			shrunk = true
		}
		if _, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil {
			t.Fatalf("step %d DrainSpool: %v", step, err)
		}
		verifyTip(step)
	}
	if !shrunk {
		t.Fatalf("expected database page_count shrink during randomized workload (maxPageCount=%d)", maxPageCount)
	}
	if truncateCkpts.Load() == 0 {
		t.Fatalf("expected at least one TRUNCATE checkpoint during randomized workload (passive=%d)", passiveCkpts.Load())
	}
}

func TestSeededRandomizedTickByTickRebuild(t *testing.T) {
	runSeededRandomizedWorkload(t, 42, 16)
}
