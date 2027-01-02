// SPDX-License-Identifier: AGPL-3.0-or-later

package replication_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/replication"
)

func TestFailedSaveAndDiscardIndexThenRestart(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	bek := mustTestBEK(t)
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db := initReplicaTestDB(t, filepath.Join(root, "app.db"), col, 8<<20, time.Hour, false, nil)
	store := replication.NewLeafStore(root)
	sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	shipper := replication.NewFakeShipper()
	builder, err := replication.NewBaseBuilder(replication.BaseOptions{
		DB: db, Collector: col, Store: store, Spool: sp, BEK: bek, Release: testRelease,
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil }, Now: clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := replication.NewTickSealer(replication.TickOptions{
		Store: store, Spool: sp, Collector: col, DB: db, Now: clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := builder.BuildBase(ctx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.ChainKey.Clear()
	st := res.State
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil {
		t.Fatal(err)
	}

	if err := db.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('y1a', ?)", bytes.Repeat([]byte("A"), 2000)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (1, 'evt_y1a')")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cut, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatal(err)
	}

	// Both SaveState and Discard's index write fail.
	errSave := errors.New("injected SaveState ENOSPC")
	errDiscardIdx := errors.New("injected Discard index ENOSPC")
	sealer.SetBeforeSaveStateHookForTest(func() error { return errSave })
	sp.SetBeforeDiscardSaveIndexHookForTest(func() error { return errDiscardIdx })

	trFail, serr := sealer.SealTick(st, res.Tree, res.ChainKey, cut)
	sealer.SetBeforeSaveStateHookForTest(nil)
	sp.SetBeforeDiscardSaveIndexHookForTest(nil)
	if !errors.Is(serr, errSave) || !errors.Is(serr, errDiscardIdx) {
		t.Fatalf("SealTick err = %v, want joined (%v, %v)", serr, errSave, errDiscardIdx)
	}
	if trFail.State.LastSeq != 0 {
		t.Fatalf("returned state advanced on error: %+v", trFail.State)
	}
	// Index-first Discard kept entry in memory AND kept the file on disk.
	if len(sp.Pending()) != 1 || sp.Pending()[0].Seq != 1 {
		t.Fatalf("Discard did not restore in-memory entry on index error: %+v", sp.Pending())
	}
	if _, statErr := os.Stat(sp.ObjectPath(st.ChainID, 1)); statErr != nil {
		t.Fatalf("Discard unlinked object file before index write succeeded: %v", statErr)
	}
	// In-process DrainSpool must NOT ship the uncommitted seq 1 entry.
	var issuedCount int
	shipper.OnIssue = func(req replication.IssueRequest) (replication.IssueResponse, bool, error) {
		if req.Seq == 1 {
			issuedCount++
		}
		return replication.IssueResponse{}, false, nil
	}
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil {
		t.Fatalf("DrainSpool(uncommitted): %v", err)
	}
	if issuedCount != 0 {
		t.Fatalf("DrainSpool issued uncommitted seq 1 (%d times)", issuedCount)
	}

	// Restart: leftover uncommitted seq 1 is removed without breaking the chain.
	sp2, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("restart NewSpool: %v", err)
	}
	if len(sp2.Pending()) != 0 {
		t.Fatalf("uncommitted leftover seq 1 not removed on restart: %+v", sp2.Pending())
	}
	if _, statErr := os.Stat(sp2.ObjectPath(st.ChainID, 1)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("uncommitted leftover file still on disk after restart: %v", statErr)
	}
	loaded, err := store.LoadState()
	if err != nil || loaded.Broken || loaded.LastSeq != 0 {
		t.Fatalf("restarted state = (%+v, err=%v), want unbroken at seq 0", loaded, err)
	}

	// Next tick seals seq 1 fresh on the restarted spool and ships it once cleanly.
	sealer2, err := replication.NewTickSealer(replication.TickOptions{
		Store: store, Spool: sp2, Collector: col, DB: db, Now: clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	trOK, err := sealer2.SealTick(loaded, res.Tree, res.ChainKey, cut)
	if err != nil {
		t.Fatalf("fresh SealTick(1): %v", err)
	}
	st = trOK.State
	if stats, err := replication.DrainSpool(ctx, sp2, shipper, &st); err != nil || stats.Recorded != 1 {
		t.Fatalf("DrainSpool(fresh seq 1) = (%+v, %v), want Recorded=1", stats, err)
	}
	if issuedCount != 1 {
		t.Fatalf("seq 1 issued %d times, want exactly 1", issuedCount)
	}
	src, _ := shipper.ObjectSource(st.ChainID)
	rebuilt, _ := rebuildAndCheck(t, src, bek, res.ChainKey, nil)
	assertRebuiltMatchesLive(t, db, rebuilt)
}

func TestDrainBetweenAddAndSaveStateNeverIssuesUncommitted(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	bek := mustTestBEK(t)
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db := initReplicaTestDB(t, filepath.Join(root, "app.db"), col, 8<<20, time.Hour, false, nil)
	store := replication.NewLeafStore(root)
	sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	shipper := replication.NewFakeShipper()
	builder, err := replication.NewBaseBuilder(replication.BaseOptions{
		DB: db, Collector: col, Store: store, Spool: sp, BEK: bek, Release: testRelease,
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil }, Now: clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := replication.NewTickSealer(replication.TickOptions{
		Store: store, Spool: sp, Collector: col, DB: db, Now: clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := builder.BuildBase(ctx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.ChainKey.Clear()
	st := res.State
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil {
		t.Fatal(err)
	}

	// 1. DrainSpool between Spool.Add and SaveState inside SealTick must not issue seq 1.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('y1b', ?)", []byte("v"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cut, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	var issuedUncommitted int
	shipper.OnIssue = func(req replication.IssueRequest) (replication.IssueResponse, bool, error) {
		issuedUncommitted++
		return replication.IssueResponse{}, false, nil
	}
	stCopy := st
	sealer.SetBeforeSaveStateHookForTest(func() error {
		if _, derr := replication.DrainSpool(ctx, sp, shipper, &stCopy); derr != nil {
			t.Errorf("DrainSpool between Add and SaveState returned err: %v", derr)
		}
		return errors.New("abort tick save")
	})
	_, _ = sealer.SealTick(st, res.Tree, res.ChainKey, cut)
	sealer.SetBeforeSaveStateHookForTest(nil)
	if issuedUncommitted != 0 || stCopy.Broken {
		t.Fatalf("DrainSpool between SealTick Add and SaveState issued=%d broken=%v, want 0/false", issuedUncommitted, stCopy.Broken)
	}

	// 2. DrainSpool between Spool.Add and SaveState inside BuildBase must not issue new base seq 0,
	// and BuildBase must join Discard's index error when Discard fails.
	errBaseSave := errors.New("abort base save")
	errBaseDiscard := errors.New("base discard index error")
	stCopy2 := st
	builder.SetBeforeSaveStateHookForTest(func() error {
		if _, derr := replication.DrainSpool(ctx, sp, shipper, &stCopy2); derr != nil {
			t.Errorf("DrainSpool between BuildBase Add and SaveState returned err: %v", derr)
		}
		return errBaseSave
	})
	sp.SetBeforeDiscardSaveIndexHookForTest(func() error { return errBaseDiscard })
	_, berr := builder.BuildBase(ctx, &st, res.Tree)
	builder.SetBeforeSaveStateHookForTest(nil)
	sp.SetBeforeDiscardSaveIndexHookForTest(nil)
	if !errors.Is(berr, errBaseSave) || !errors.Is(berr, errBaseDiscard) {
		t.Fatalf("BuildBase err = %v, want joined (%v, %v)", berr, errBaseSave, errBaseDiscard)
	}
	if issuedUncommitted != 0 || stCopy2.Broken {
		t.Fatalf("DrainSpool between BuildBase Add and SaveState issued=%d broken=%v, want 0/false", issuedUncommitted, stCopy2.Broken)
	}
}

func TestFullDiskOnSaveStateThenRestartKeepsUnshippedCommitted(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	bek := mustTestBEK(t)
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db := initReplicaTestDB(t, filepath.Join(root, "app.db"), col, 8<<20, time.Hour, false, nil)
	store := replication.NewLeafStore(root)
	sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	shipper := replication.NewFakeShipper()
	builder, err := replication.NewBaseBuilder(replication.BaseOptions{
		DB: db, Collector: col, Store: store, Spool: sp, BEK: bek, Release: testRelease,
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil }, Now: clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := replication.NewTickSealer(replication.TickOptions{
		Store: store, Spool: sp, Collector: col, DB: db, Now: clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := builder.BuildBase(ctx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.ChainKey.Clear()
	st := res.State
	if _, err := replication.DrainSpool(ctx, sp, shipper, &st); err != nil {
		t.Fatal(err)
	}

	// Seal and commit seq 1, leaving it UNSHIPPED in spool.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('y1c_1', ?)", bytes.Repeat([]byte("1"), 2000)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (1, 'evt_1')")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cut1, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	tr1, err := sealer.SealTick(st, res.Tree, res.ChainKey, cut1)
	if err != nil {
		t.Fatal(err)
	}
	st = tr1.State

	// Now attempt seq 2 under full disk: SaveState fails and Discard's index write also fails.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('y1c_2', ?)", bytes.Repeat([]byte("2"), 2000))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cut2, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	sealer.SetBeforeSaveStateHookForTest(func() error { return errors.New("ENOSPC on SaveState") })
	sp.SetBeforeDiscardSaveIndexHookForTest(func() error { return errors.New("ENOSPC on Discard index") })
	if _, err := sealer.SealTick(st, res.Tree, res.ChainKey, cut2); err == nil {
		t.Fatalf("expected full-disk error on SealTick(2)")
	}
	sealer.SetBeforeSaveStateHookForTest(nil)
	sp.SetBeforeDiscardSaveIndexHookForTest(nil)

	// Restart: chain is NOT broken, uncommitted seq 2 is cleaned up, and unshipped committed seq 1 survives!
	sp2, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("restart NewSpool: %v", err)
	}
	loaded, err := store.LoadState()
	if err != nil || loaded.Broken || loaded.LastSeq != 1 {
		t.Fatalf("restarted state = (%+v, err=%v), want unbroken at LastSeq=1", loaded, err)
	}
	pending := sp2.Pending()
	if len(pending) != 1 || pending[0].ChainID != st.ChainID || pending[0].Seq != 1 {
		t.Fatalf("restarted spool pending = %+v, want only committed unshipped seq 1", pending)
	}
	if _, err := os.Stat(sp2.ObjectPath(st.ChainID, 1)); err != nil {
		t.Fatalf("committed unshipped seq 1 file was deleted: %v", err)
	}
	if _, err := os.Stat(sp2.ObjectPath(st.ChainID, 2)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("uncommitted seq 2 file still present: %v", err)
	}
	// Committed unshipped seq 1 still ships cleanly.
	if stats, err := replication.DrainSpool(ctx, sp2, shipper, &loaded); err != nil || stats.Recorded != 1 {
		t.Fatalf("DrainSpool(committed seq 1) = (%+v, %v), want Recorded=1", stats, err)
	}

	// Verify the existing missing-file rule still fires for a COMMITTED entry whose file disappears.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('y1c_3', ?)", []byte("v3"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sealer2, _ := replication.NewTickSealer(replication.TickOptions{Store: store, Spool: sp2, Collector: col, DB: db, Now: clk.Now})
	cut3, _ := col.CutoverTick(ctx, db)
	tr3, err := sealer2.SealTick(loaded, res.Tree, res.ChainKey, cut3)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(sp2.ObjectPath(tr3.State.ChainID, tr3.State.LastSeq)); err != nil {
		t.Fatal(err)
	}
	if _, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now}); err != nil {
		t.Fatal(err)
	}
	brokenSt, err := store.LoadState()
	if err != nil || !brokenSt.Broken || brokenSt.BrokenReason != replication.ReasonSpoolObjectMissing {
		t.Fatalf("missing committed file did not break chain: %+v (err=%v)", brokenSt, err)
	}
}
