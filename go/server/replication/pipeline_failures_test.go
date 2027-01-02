// SPDX-License-Identifier: AGPL-3.0-or-later

package replication_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/replication"
)

func TestSealAndStateCommitErrorsPreserveOpenTick(t *testing.T) {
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

	builder, err := replication.NewBaseBuilder(replication.BaseOptions{
		DB: db, Collector: col, Store: store, Spool: sp, BEK: bek, Release: testRelease,
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("NewBaseBuilder: %v", err)
	}
	sealer, err := replication.NewTickSealer(replication.TickOptions{
		Store: store, Spool: sp, Collector: col, DB: db, Now: clk.Now,
	})
	if err != nil {
		t.Fatalf("NewTickSealer: %v", err)
	}

	// Build chain 1 base and ship it.
	res1, err := builder.BuildBase(ctx, nil, nil)
	if err != nil {
		t.Fatalf("BuildBase(1): %v", err)
	}
	defer res1.ChainKey.Clear()
	st1 := res1.State
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st1); err != nil {
		t.Fatalf("DrainSpool(1): %v", err)
	}

	// Case 1: Seal failure after onEnd (empty BEK -> DeriveChainKey/seal fails after onEnd).
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('open_seal', ?)", bytes.Repeat([]byte("P"), 3000)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (1, 'evt_open_seal')")
		return err
	}); err != nil {
		t.Fatalf("write open_seal: %v", err)
	}
	badBuilder, err := replication.NewBaseBuilder(replication.BaseOptions{
		DB: db, Collector: col, Store: store, Spool: sp, Release: testRelease,
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("NewBaseBuilder(bad): %v", err)
	}
	if _, err := badBuilder.BuildBase(ctx, &st1, res1.Tree); err == nil {
		t.Fatalf("expected seal failure after onEnd")
	}
	if broken, reason := col.Broken(); broken {
		t.Fatalf("collector unexpectedly broken after recoverable seal failure: %s", reason)
	}
	cut1, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("CutoverTick(1): %v", err)
	}
	if cut1.Batch.Commits == 0 || len(cut1.Batch.Pages) == 0 {
		t.Fatalf("open tick pages lost after seal failure: %+v", cut1.Batch)
	}
	tr1, err := sealer.SealTick(st1, res1.Tree, res1.ChainKey, cut1)
	if err != nil {
		t.Fatalf("SealTick(1): %v", err)
	}
	st1 = tr1.State
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st1); err != nil {
		t.Fatalf("DrainSpool(tick1): %v", err)
	}
	src, _ := shipper.ObjectSource(st1.ChainID)
	rebuilt1, _ := rebuildAndCheck(t, src, bek, res1.ChainKey, nil)
	assertRebuiltMatchesLive(t, db, rebuilt1)

	// Case 2: State commit error after onEnd, SealBase, WriteLeaves, and Spool.Add.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('open_state', ?)", bytes.Repeat([]byte("Q"), 3000)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (2, 'evt_open_state')")
		return err
	}); err != nil {
		t.Fatalf("write open_state: %v", err)
	}
	errInjectedSave := errors.New("injected state commit error")
	builder.SetBeforeSaveStateHookForTest(func() error { return errInjectedSave })
	if _, err := builder.BuildBase(ctx, &st1, res1.Tree); !errors.Is(err, errInjectedSave) {
		t.Fatalf("BuildBase(state err) = %v, want %v", err, errInjectedSave)
	}
	builder.SetBeforeSaveStateHookForTest(nil)

	if pending := sp.Pending(); len(pending) != 0 {
		t.Fatalf("uncommitted failed base left in spool: %+v", pending)
	}
	cut2, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("CutoverTick(2): %v", err)
	}
	if cut2.Batch.Commits == 0 || len(cut2.Batch.Pages) == 0 {
		t.Fatalf("open tick pages lost after state commit failure: %+v", cut2.Batch)
	}
	tr2, err := sealer.SealTick(st1, res1.Tree, res1.ChainKey, cut2)
	if err != nil {
		t.Fatalf("SealTick(2): %v", err)
	}
	st1 = tr2.State
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st1); err != nil {
		t.Fatalf("DrainSpool(tick2): %v", err)
	}
	src, _ = shipper.ObjectSource(st1.ChainID)
	rebuilt2, _ := rebuildAndCheck(t, src, bek, res1.ChainKey, nil)
	assertRebuiltMatchesLive(t, db, rebuilt2)
}

func TestLaterWriteAndShrinkWinAfterFailure(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	bek := mustTestBEK(t)
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db := initReplicaTestDB(t, filepath.Join(root, "app.db"), col, 8<<20, time.Hour, true, nil)
	store := replication.NewLeafStore(root)
	sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	shipper := replication.NewFakeShipper()

	// Seed 24 large rows so the DB has many pages and can shrink cleanly via auto_vacuum=FULL.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		for i := range 24 {
			if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES (?, ?)", fmt.Sprintf("k%02d", i), bytes.Repeat([]byte{byte('a' + i)}, 3500)); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (1, 'evt_seed')")
		return err
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	builder, err := replication.NewBaseBuilder(replication.BaseOptions{
		DB: db, Collector: col, Store: store, Spool: sp, BEK: bek, Release: testRelease,
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("NewBaseBuilder: %v", err)
	}
	sealer, err := replication.NewTickSealer(replication.TickOptions{
		Store: store, Spool: sp, Collector: col, DB: db, Now: clk.Now,
	})
	if err != nil {
		t.Fatalf("NewTickSealer: %v", err)
	}

	res1, err := builder.BuildBase(ctx, nil, nil)
	if err != nil {
		t.Fatalf("BuildBase(1): %v", err)
	}
	defer res1.ChainKey.Clear()
	st1 := res1.State
	initialPages := st1.PageCount
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st1); err != nil {
		t.Fatalf("DrainSpool(1): %v", err)
	}

	// Open tick: update k00 (will stay untouched after snapshot) and k01 (will be overwritten after snapshot).
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE kv SET v = ? WHERE k = 'k00'", bytes.Repeat([]byte("M"), 3500)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE kv SET v = ? WHERE k = 'k01'", bytes.Repeat([]byte("O"), 3500)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (2, 'evt_open')")
		return err
	}); err != nil {
		t.Fatalf("write open tick: %v", err)
	}

	// After onEnd drains the open tick, commit a newer image of k01 AND delete most rows to shrink page_count,
	// then fail the base so RestoreTick must merge the open tick under newer-image + later-shrink precedence.
	errInjected := errors.New("injected failure after concurrent shrink")
	builder.SetAfterSnapshotHookForTest(func() error {
		if werr := db.Write(ctx, func(tx *storage.Tx) error {
			if _, err := tx.ExecContext(ctx, "UPDATE kv SET v = ? WHERE k = 'k01'", bytes.Repeat([]byte("N"), 3500)); err != nil {
				return err
			}
			for i := 4; i < 24; i++ {
				if _, err := tx.ExecContext(ctx, "DELETE FROM kv WHERE k = ?", fmt.Sprintf("k%02d", i)); err != nil {
					return err
				}
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (3, 'evt_shrink')")
			return err
		}); werr != nil {
			return werr
		}
		return errInjected
	})
	if _, err := builder.BuildBase(ctx, &st1, res1.Tree); !errors.Is(err, errInjected) {
		t.Fatalf("BuildBase(shrink fail) = %v, want %v", err, errInjected)
	}
	builder.SetAfterSnapshotHookForTest(nil)

	cut, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("CutoverTick: %v", err)
	}
	if cut.Batch.DBSize >= initialPages {
		t.Fatalf("expected DB to shrink below %d pages, got %d", initialPages, cut.Batch.DBSize)
	}
	tr, err := sealer.SealTick(st1, res1.Tree, res1.ChainKey, cut)
	if err != nil {
		t.Fatalf("SealTick: %v", err)
	}
	st1 = tr.State
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st1); err != nil {
		t.Fatalf("DrainSpool(tick): %v", err)
	}
	src, _ := shipper.ObjectSource(st1.ChainID)
	rebuilt, _ := rebuildAndCheck(t, src, bek, res1.ChainKey, nil)
	assertRebuiltMatchesLive(t, db, rebuilt)
}

func TestFailClosedWhenMergeCannotProveConsistency(t *testing.T) {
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
	builder, err := replication.NewBaseBuilder(replication.BaseOptions{
		DB: db, Collector: col, Store: store, Spool: sp, BEK: bek, Release: testRelease,
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("NewBaseBuilder: %v", err)
	}
	sealer, err := replication.NewTickSealer(replication.TickOptions{
		Store: store, Spool: sp, Collector: col, DB: db, Now: clk.Now,
	})
	if err != nil {
		t.Fatalf("NewTickSealer: %v", err)
	}

	res1, err := builder.BuildBase(ctx, nil, nil)
	if err != nil {
		t.Fatalf("BuildBase(1): %v", err)
	}
	defer res1.ChainKey.Clear()
	st1 := res1.State

	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('open_fc', ?)", bytes.Repeat([]byte("X"), 3000))
		return err
	}); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Simulate capture generation changing after onEnd so RestoreTick cannot prove consistency.
	errInjected := errors.New("injected base failure")
	builder.SetAfterSnapshotHookForTest(func() error {
		db.RearmCapture(col.SetGeneration)
		return errInjected
	})
	if _, err := builder.BuildBase(ctx, &st1, res1.Tree); !errors.Is(err, errInjected) {
		t.Fatalf("BuildBase(fail-closed) = %v, want %v", err, errInjected)
	}
	builder.SetAfterSnapshotHookForTest(nil)

	if broken, reason := col.Broken(); !broken || reason != replication.ReasonBaseRollbackFailed {
		t.Fatalf("collector Broken = (%v, %q), want (true, %q)", broken, reason, replication.ReasonBaseRollbackFailed)
	}
	if db.CaptureEnabled() {
		t.Fatalf("expected DB capture disabled after fail-closed rollback")
	}
	loaded, err := store.LoadState()
	if err != nil || !loaded.Broken || loaded.BrokenReason != replication.ReasonBaseRollbackFailed {
		t.Fatalf("persisted state = (%+v, err=%v), want Broken=true Reason=%q", loaded, err, replication.ReasonBaseRollbackFailed)
	}
	if _, err := sealer.SealTick(loaded, res1.Tree, res1.ChainKey, replication.TickCutover{Tip: replication.TipMetadata{Idle: true}}); !errors.Is(err, replication.ErrChainBroken) {
		t.Fatalf("SealTick after fail-closed = %v, want ErrChainBroken", err)
	}
}

func TestIdleFailureAlwaysPersistsBroken(t *testing.T) {
	t.Run("real_cutover_shape_and_restart", func(t *testing.T) {
		ctx := context.Background()
		root := t.TempDir()
		bek := mustTestBEK(t)
		clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
		col := replication.NewPageCollector(replication.CollectorOptions{})
		dbPath := filepath.Join(root, "app.db")
		db := initReplicaTestDB(t, dbPath, col, 8<<20, time.Hour, false, nil)
		store := replication.NewLeafStore(root)
		sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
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
		sealer, err := replication.NewTickSealer(replication.TickOptions{
			Store: store, Spool: sp, Collector: col, DB: db, Now: clk.Now,
		})
		if err != nil {
			t.Fatalf("NewTickSealer: %v", err)
		}

		res1, err := builder.BuildBase(ctx, nil, nil)
		if err != nil {
			t.Fatalf("BuildBase(1): %v", err)
		}
		defer res1.ChainKey.Clear()
		st1 := res1.State
		if _, err := replication.DrainSpool(ctx, sp, shipper, &st1); err != nil {
			t.Fatalf("DrainSpool(1): %v", err)
		}

		// Enter Root KEK rotation: CutoverTick produces Batch.Broken=true AND Tip.Idle=false together.
		if err := db.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE installation SET key_rotation_state = 'rewrapping'")
			return err
		}); err != nil {
			t.Fatalf("set rewrapping: %v", err)
		}
		cut, err := col.CutoverTick(ctx, db)
		if err != nil {
			t.Fatalf("CutoverTick: %v", err)
		}
		if !cut.Batch.Broken || cut.Tip.Idle {
			t.Fatalf("CutoverTick = (broken=%v idle=%v), want (true, false)", cut.Batch.Broken, cut.Tip.Idle)
		}
		tr, serr := sealer.SealTick(st1, res1.Tree, res1.ChainKey, cut)
		if !errors.Is(serr, replication.ErrNotIdle) {
			t.Fatalf("SealTick err = %v, want ErrNotIdle", serr)
		}
		if !tr.State.Broken || tr.State.BrokenReason != replication.ReasonRootKEKNotIdle {
			t.Fatalf("SealTick returned state = %+v, want Broken=true Reason=%q", tr.State, replication.ReasonRootKEKNotIdle)
		}
		if len(sp.Pending()) != 0 {
			t.Fatalf("non-idle cutover sealed object into spool")
		}
		loaded, err := store.LoadState()
		if err != nil || !loaded.Broken || loaded.BrokenReason != replication.ReasonRootKEKNotIdle {
			t.Fatalf("persisted state = (%+v, err=%v), want Broken=true Reason=%q", loaded, err, replication.ReasonRootKEKNotIdle)
		}

		// Return to idle and simulate a restart: StartupRecover must refuse to continue chain 1.
		if err := db.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE installation SET key_rotation_state = 'idle'")
			return err
		}); err != nil {
			t.Fatalf("set idle: %v", err)
		}
		col2 := replication.NewPageCollector(replication.CollectorOptions{})
		rec, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db, Collector: col2,
		})
		if err != nil {
			t.Fatalf("StartupRecover: %v", err)
		}
		if rec.Action != replication.ActionNeedBase || !rec.State.Broken || rec.State.BrokenReason != replication.ReasonRootKEKNotIdle {
			t.Fatalf("StartupRecover = %+v, want ActionNeedBase with %q", rec, replication.ReasonRootKEKNotIdle)
		}
		// Next base after returning to idle starts a new chain replacing chain 1.
		builder2, err := replication.NewBaseBuilder(replication.BaseOptions{
			DB: db, Collector: col, Store: store, Spool: sp, BEK: bek, Release: testRelease,
			ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
			Now:        clk.Now,
		})
		if err != nil {
			t.Fatalf("NewBaseBuilder(2): %v", err)
		}
		res2, err := builder2.BuildBase(ctx, &rec.State, nil)
		if err != nil {
			t.Fatalf("BuildBase(2): %v", err)
		}
		defer res2.ChainKey.Clear()
		if res2.State.ChainID == st1.ChainID {
			t.Fatalf("expected new ChainID after rotation break, still %s", res2.State.ChainID)
		}
		if res2.State.ReplacesChainID == nil || *res2.State.ReplacesChainID != st1.ChainID {
			t.Fatalf("ReplacesChainID = %v, want %s", res2.State.ReplacesChainID, st1.ChainID)
		}
	})

	t.Run("no_cutover_during_rotation_build_base", func(t *testing.T) {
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
		builder, err := replication.NewBaseBuilder(replication.BaseOptions{
			DB: db, Collector: col, Store: store, Spool: sp, BEK: bek, Release: testRelease,
			ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
			Now:        clk.Now,
		})
		if err != nil {
			t.Fatalf("NewBaseBuilder: %v", err)
		}
		sealer, err := replication.NewTickSealer(replication.TickOptions{
			Store: store, Spool: sp, Collector: col, DB: db, Now: clk.Now,
		})
		if err != nil {
			t.Fatalf("NewTickSealer: %v", err)
		}

		res1, err := builder.BuildBase(ctx, nil, nil)
		if err != nil {
			t.Fatalf("BuildBase(1): %v", err)
		}
		defer res1.ChainKey.Clear()
		st1 := res1.State
		if _, err := replication.DrainSpool(ctx, sp, shipper, &st1); err != nil {
			t.Fatalf("DrainSpool(1): %v", err)
		}

		// Rotation leaves idle; NO CutoverTick runs during rotation, only BuildBase.
		if err := db.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE installation SET key_rotation_state = 'rewrapping'")
			return err
		}); err != nil {
			t.Fatalf("set rewrapping: %v", err)
		}
		if _, err := builder.BuildBase(ctx, &st1, res1.Tree); !errors.Is(err, replication.ErrNotIdle) {
			t.Fatalf("BuildBase(rewrapping) err = %v, want ErrNotIdle", err)
		}
		if broken, reason := col.Broken(); !broken || reason != replication.ReasonRootKEKNotIdle {
			t.Fatalf("collector Broken = (%v, %q), want (true, %q)", broken, reason, replication.ReasonRootKEKNotIdle)
		}
		if db.CaptureEnabled() {
			t.Fatalf("expected DB capture disabled after non-idle BuildBase")
		}
		loaded, err := store.LoadState()
		if err != nil || !loaded.Broken || loaded.BrokenReason != replication.ReasonRootKEKNotIdle {
			t.Fatalf("persisted state = (%+v, err=%v), want Broken=true Reason=%q", loaded, err, replication.ReasonRootKEKNotIdle)
		}

		// Installation returns to idle: still MUST NOT seal into old chain 1
		// (neither in-memory nor after restart via StartupRecover).
		if err := db.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE installation SET key_rotation_state = 'idle'")
			return err
		}); err != nil {
			t.Fatalf("set idle: %v", err)
		}
		cut, cerr := col.CutoverTick(ctx, db)
		if cerr == nil || !cut.Batch.Broken {
			t.Fatalf("CutoverTick after non-idle BuildBase = (broken=%v, err=%v), want broken + capture disabled error", cut.Batch.Broken, cerr)
		}
		idleCut := cut
		idleCut.Tip.Idle = true
		if _, err := sealer.SealTick(st1, res1.Tree, res1.ChainKey, idleCut); !errors.Is(err, replication.ErrChainBroken) {
			t.Fatalf("SealTick after return to idle err = %v, want ErrChainBroken", err)
		}
		if len(sp.Pending()) != 0 {
			t.Fatalf("segment sealed into old chain after non-idle BuildBase")
		}
		colRestart := replication.NewPageCollector(replication.CollectorOptions{})
		rec, err := replication.StartupRecover(ctx, replication.StartupOptions{
			Store: store, DB: db, Collector: colRestart,
		})
		if err != nil {
			t.Fatalf("StartupRecover: %v", err)
		}
		if rec.Action != replication.ActionNeedBase || !rec.State.Broken || rec.State.BrokenReason != replication.ReasonRootKEKNotIdle {
			t.Fatalf("StartupRecover after non-idle BuildBase = %+v, want ActionNeedBase with %q", rec, replication.ReasonRootKEKNotIdle)
		}
		// Next BuildBase starts a new chain replacing chain 1.
		res2, err := builder.BuildBase(ctx, &rec.State, nil)
		if err != nil {
			t.Fatalf("BuildBase(recovery): %v", err)
		}
		defer res2.ChainKey.Clear()
		if res2.State.ChainID == st1.ChainID || res2.State.ReplacesChainID == nil || *res2.State.ReplacesChainID != st1.ChainID {
			t.Fatalf("recovery base = %+v, want new chain replacing %s", res2.State, st1.ChainID)
		}
	})
}

func TestEarlyBaseCapMonotonicAndRestartAnchors(t *testing.T) {
	// 1. Real time.Now() preserves monotonic readings in ProcessStartAt and BaseCreatedAt.
	realNow := time.Now()
	realSched, err := replication.NewBaseSchedule(realNow)
	if err != nil {
		t.Fatalf("NewBaseSchedule(real): %v", err)
	}
	realSched.RecordSuccess(realNow)
	if !strings.Contains(realSched.ProcessStartAt.String(), "m=") || !strings.Contains(realSched.BaseCreatedAt.String(), "m=") {
		t.Fatalf("monotonic reading stripped: start=%q base=%q", realSched.ProcessStartAt, realSched.BaseCreatedAt)
	}

	// 2. Fake clock: forward +2h wall jump and backward -2h wall jump in persisted BaseCreatedUnix
	// neither allow a second early base inside the same real hour nor hold it past the hour.
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	sched, err := replication.NewBaseSchedule(t0)
	if err != nil {
		t.Fatalf("NewBaseSchedule: %v", err)
	}
	sched.RecordSuccess(t0)
	sched.NextDailyAt = t0.Add(23 * time.Hour)

	cid := mustChainID(t)
	stForwardJump := replication.ChainState{
		ChainID: cid, BasePaddedBytes: 1 << 20, ChainSegPaddedBytes: 2 << 20,
		BaseCreatedUnix: t0.Add(-2 * time.Hour).Unix(), // wall jumped +2h ahead of persisted anchor
	}
	if trig, due := sched.Due(t0.Add(30*time.Minute), stForwardJump, false); due {
		t.Fatalf("+2h wall jump allowed early base at 30m real elapsed (trig=%v)", trig)
	}
	if trig, due := sched.Due(t0.Add(59*time.Minute+59*time.Second), stForwardJump, false); due {
		t.Fatalf("+2h wall jump allowed early base at 59m59s real elapsed (trig=%v)", trig)
	}
	if trig, due := sched.Due(t0.Add(time.Hour), stForwardJump, false); !due || trig != replication.TriggerEarlySize {
		t.Fatalf("+2h wall jump blocked early base at 1h real elapsed: (%v, %v)", trig, due)
	}

	stBackwardJump := replication.ChainState{
		ChainID: cid, BasePaddedBytes: 1 << 20, ChainSegPaddedBytes: 2 << 20,
		BaseCreatedUnix: t0.Add(2 * time.Hour).Unix(), // wall jumped -2h behind persisted anchor
	}
	if trig, due := sched.Due(t0.Add(59*time.Minute+59*time.Second), stBackwardJump, false); due {
		t.Fatalf("-2h wall jump allowed early base at 59m59s real elapsed (trig=%v)", trig)
	}
	if trig, due := sched.Due(t0.Add(time.Hour), stBackwardJump, false); !due || trig != replication.TriggerEarlySize {
		t.Fatalf("-2h wall jump held early base past 1h real elapsed: (%v, %v)", trig, due)
	}

	// 3. Restart path (BaseCreatedAt zero): missing anchor and future anchor both anchor at process start.
	tStart := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	restartSched, err := replication.NewBaseSchedule(tStart)
	if err != nil {
		t.Fatalf("NewBaseSchedule(restart): %v", err)
	}
	restartSched.NextDailyAt = tStart.Add(23 * time.Hour)

	stMissing := replication.ChainState{
		ChainID: cid, BasePaddedBytes: 1 << 20, ChainSegPaddedBytes: 2 << 20, BaseCreatedUnix: 0,
	}
	if trig, due := restartSched.Due(tStart, stMissing, false); due {
		t.Fatalf("missing anchor allowed immediate early base (trig=%v)", trig)
	}
	if trig, due := restartSched.Due(tStart.Add(59*time.Minute+59*time.Second), stMissing, false); due {
		t.Fatalf("missing anchor allowed early base before 1h from process start (trig=%v)", trig)
	}
	if trig, due := restartSched.Due(tStart.Add(time.Hour), stMissing, false); !due || trig != replication.TriggerEarlySize {
		t.Fatalf("missing anchor did not fire at 1h from process start: (%v, %v)", trig, due)
	}

	stFutureAnchor := replication.ChainState{
		ChainID: cid, BasePaddedBytes: 1 << 20, ChainSegPaddedBytes: 2 << 20,
		BaseCreatedUnix: tStart.Add(2 * time.Hour).Unix(),
	}
	if trig, due := restartSched.Due(tStart.Add(59*time.Minute+59*time.Second), stFutureAnchor, false); due {
		t.Fatalf("future anchor allowed early base before 1h from process start (trig=%v)", trig)
	}
	if trig, due := restartSched.Due(tStart.Add(time.Hour), stFutureAnchor, false); !due || trig != replication.TriggerEarlySize {
		t.Fatalf("future anchor held early base past 1h from process start: (%v, %v)", trig, due)
	}

	// Valid past anchor (40m before restart) fires after 20m more.
	stPastAnchor := replication.ChainState{
		ChainID: cid, BasePaddedBytes: 1 << 20, ChainSegPaddedBytes: 2 << 20,
		BaseCreatedUnix: tStart.Add(-40 * time.Minute).Unix(),
	}
	if trig, due := restartSched.Due(tStart.Add(19*time.Minute+59*time.Second), stPastAnchor, false); due {
		t.Fatalf("past anchor fired early at 59m59s total (trig=%v)", trig)
	}
	if trig, due := restartSched.Due(tStart.Add(20*time.Minute), stPastAnchor, false); !due || trig != replication.TriggerEarlySize {
		t.Fatalf("past anchor did not fire at 1h total: (%v, %v)", trig, due)
	}
}

func TestSaveStateErrorHostTimeAndEmptyConfig(t *testing.T) {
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
		Store: store, Spool: sp, Collector: col, DB: db,
		ConfigJSON: func() ([]byte, error) { return cfg, nil },
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("NewTickSealer: %v", err)
	}

	res, err := builder.BuildBase(ctx, nil, nil)
	if err != nil {
		t.Fatalf("BuildBase: %v", err)
	}
	defer res.ChainKey.Clear()
	st := res.State
	origRoot := res.Tree.Root()

	// SaveState error must return the pre-tick ChainState (aligned with rolled-back tree).
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('n1', ?)", []byte("val"))
		return err
	}); err != nil {
		t.Fatalf("write n1: %v", err)
	}
	cutN1, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("CutoverTick(n1): %v", err)
	}
	errSave := errors.New("injected tick SaveState error")
	sealer.SetBeforeSaveStateHookForTest(func() error { return errSave })
	trErr, err := sealer.SealTick(st, res.Tree, res.ChainKey, cutN1)
	if !errors.Is(err, errSave) {
		t.Fatalf("SealTick(n1) err = %v, want %v", err, errSave)
	}
	sealer.SetBeforeSaveStateHookForTest(nil)
	if trErr.State.LastSeq != st.LastSeq || trErr.State.LastWireSHA256 != st.LastWireSHA256 ||
		trErr.State.LastStateDigest != st.LastStateDigest || trErr.State.Cursor != st.Cursor {
		t.Fatalf("violated: returned state mutated on SaveState error: got %+v, want %+v", trErr.State, st)
	}
	if res.Tree.Root() != origRoot {
		t.Fatalf("tree was not rolled back on SaveState error")
	}

	// Segment HostTime uses LastCommitAt when Commits > 0, else seal clock.
	commitTime := time.Date(2026, 12, 8, 11, 45, 30, 123456000, time.UTC)
	cutN1.LastCommitAt = commitTime
	clk.t = time.Date(2026, 12, 8, 12, 5, 0, 0, time.UTC)
	trCommit, err := sealer.SealTick(st, res.Tree, res.ChainKey, cutN1)
	if err != nil {
		t.Fatalf("SealTick(n2 commit): %v", err)
	}
	st = trCommit.State
	raw1, err := os.ReadFile(sp.ObjectPath(st.ChainID, 1))
	if err != nil {
		t.Fatalf("read object(1): %v", err)
	}
	seg1, err := replica.OpenSegment(raw1, st.PageSize, res.ChainKey)
	if err != nil {
		t.Fatalf("OpenSegment(1): %v", err)
	}
	if seg1.Manifest.HostTime != commitTime.Format(time.RFC3339Nano) {
		t.Fatalf("violated (commits>0): HostTime = %q, want %q", seg1.Manifest.HostTime, commitTime.Format(time.RFC3339Nano))
	}

	// Heartbeat (Commits == 0) uses seal clock and tests (empty config hashed & tracked).
	cfg = []byte{} // empty config document!
	clk.t = time.Date(2026, 12, 8, 12, 10, 0, 0, time.UTC)
	cutHB, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("CutoverTick(hb): %v", err)
	}
	if cutHB.Batch.Commits != 0 {
		t.Fatalf("expected 0 commits on heartbeat, got %d", cutHB.Batch.Commits)
	}
	trHB, err := sealer.SealTick(st, res.Tree, res.ChainKey, cutHB)
	if err != nil {
		t.Fatalf("SealTick(hb): %v", err)
	}
	st = trHB.State
	raw2, err := os.ReadFile(sp.ObjectPath(st.ChainID, 2))
	if err != nil {
		t.Fatalf("read object(2): %v", err)
	}
	seg2, err := replica.OpenSegment(raw2, st.PageSize, res.ChainKey)
	if err != nil {
		t.Fatalf("OpenSegment(2): %v", err)
	}
	if seg2.Manifest.HostTime != clk.t.Format(time.RFC3339Nano) {
		t.Fatalf("violated (commits==0): HostTime = %q, want %q", seg2.Manifest.HostTime, clk.t.Format(time.RFC3339Nano))
	}
	emptySHA := sha256.Sum256(nil)
	if st.LastConfigSHA256 != emptySHA {
		t.Fatalf("violated: LastConfigSHA256 = %x, want sha256(empty) %x", st.LastConfigSHA256, emptySHA)
	}

	// Changing back to original {"v":1} after empty must be detected as a config change!
	cfg = []byte(`{"v":1}`)
	cutBack, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatalf("CutoverTick(cfg back): %v", err)
	}
	trBack, err := sealer.SealTick(st, res.Tree, res.ChainKey, cutBack)
	if err != nil {
		t.Fatalf("SealTick(cfg back): %v", err)
	}
	st = trBack.State
	raw3, err := os.ReadFile(sp.ObjectPath(st.ChainID, 3))
	if err != nil {
		t.Fatalf("read object(3): %v", err)
	}
	seg3, err := replica.OpenSegment(raw3, st.PageSize, res.ChainKey)
	if err != nil {
		t.Fatalf("OpenSegment(3): %v", err)
	}
	if string(seg3.ConfigJSON) != `{"v":1}` {
		t.Fatalf("violated: seg3 ConfigJSON = %q, want %q", seg3.ConfigJSON, `{"v":1}`)
	}
}
