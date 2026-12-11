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

	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/replication"
)

func TestRolledBackBaseNeverPromotedToPendingSpool(t *testing.T) {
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

	// Commit chain A (base seq 0). Leave A/0 in the spool.
	resA, err := builder.BuildBase(ctx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resA.ChainKey.Clear()
	stA := resA.State
	cidA := stA.ChainID

	// Attempt base B: both SaveState and Discard's index write fail so B/0 stays
	// in spool.json and on disk while state.json remains chain A.
	errSave := errors.New("injected base B SaveState ENOSPC")
	errDiscard := errors.New("injected base B Discard ENOSPC")
	builder.SetBeforeSaveStateHookForTest(func() error { return errSave })
	sp.SetBeforeDiscardSaveIndexHookForTest(func() error { return errDiscard })
	_, bErr := builder.BuildBase(ctx, &stA, resA.Tree)
	builder.SetBeforeSaveStateHookForTest(nil)
	sp.SetBeforeDiscardSaveIndexHookForTest(nil)
	if !errors.Is(bErr, errSave) || !errors.Is(bErr, errDiscard) {
		t.Fatalf("BuildBase(B) err = %v, want joined (%v, %v)", bErr, errSave, errDiscard)
	}

	// Identify rolled-back chain B in the spool.
	var cidB replica.ChainID
	for _, e := range sp.Pending() {
		if e.ChainID != cidA {
			cidB = e.ChainID
		}
	}
	if cidB.IsZero() {
		t.Fatalf("setup: expected leftover rolled-back base B in spool, got %+v", sp.Pending())
	}

	// 1. A later SealTick on chain A must NOT promote leftover B/0 into PendingSpool.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('h1a_tick', ?)", bytes.Repeat([]byte("A"), 2000)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (1, 'evt_h1a_1')")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cut, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	trA1, err := sealer.SealTick(stA, resA.Tree, resA.ChainKey, cut)
	if err != nil {
		t.Fatalf("SealTick(A/1): %v", err)
	}
	stA = trA1.State
	for _, r := range stA.PendingSpool {
		if r.ChainID == cidB {
			t.Fatalf("H1 violated: SealTick promoted rolled-back base B (%s) into PendingSpool: %+v", cidB, stA.PendingSpool)
		}
	}

	// 2. A later BuildBase (chain C) must NOT promote leftover B/0 into PendingSpool,
	// while keeping committed A/0..1 authorized.
	resC, err := builder.BuildBase(ctx, &stA, resA.Tree)
	if err != nil {
		t.Fatalf("BuildBase(C): %v", err)
	}
	defer resC.ChainKey.Clear()
	stC := resC.State
	for _, r := range stC.PendingSpool {
		if r.ChainID == cidB {
			t.Fatalf("H1 violated: BuildBase(C) promoted rolled-back base B (%s) into PendingSpool: %+v", cidB, stC.PendingSpool)
		}
	}

	shipper := replication.NewFakeShipper()
	issuedB := 0
	issuedA := map[uint64]bool{}
	issuedC0 := false
	shipper.OnIssue = func(req replication.IssueRequest) (replication.IssueResponse, bool, error) {
		switch req.ChainID {
		case cidB:
			issuedB++
		case cidA:
			issuedA[req.Seq] = true
		case stC.ChainID:
			if req.Seq == 0 {
				issuedC0 = true
			}
		}
		return replication.IssueResponse{}, false, nil
	}
	if _, err := replication.DrainSpool(ctx, sp, shipper, &stC); err != nil {
		t.Fatalf("DrainSpool(C): %v", err)
	}
	if issuedB != 0 {
		t.Fatalf("H1 violated: DrainSpool issued rolled-back base B %d times", issuedB)
	}
	if !issuedA[0] || !issuedA[1] || !issuedC0 {
		t.Fatalf("expected committed A/0, A/1 and C/0 to ship; got A=%v C0=%v", issuedA, issuedC0)
	}
}

func TestRolledBackSegmentNeverPromotedToPendingSpool(t *testing.T) {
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

	// Commit A/0 (shipped) and A/1 (left unshipped in spool).
	resA, err := builder.BuildBase(ctx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resA.ChainKey.Clear()
	stA := resA.State
	cidA := stA.ChainID
	shipper := replication.NewFakeShipper()
	if _, err := replication.DrainSpool(ctx, sp, shipper, &stA); err != nil {
		t.Fatal(err)
	}

	if err := db.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('h1b_s1', ?)", bytes.Repeat([]byte("1"), 2000)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (1, 'evt_h1b_1')")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cut1, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	tr1, err := sealer.SealTick(stA, resA.Tree, resA.ChainKey, cut1)
	if err != nil {
		t.Fatalf("SealTick(A/1): %v", err)
	}
	stA = tr1.State

	// Attempt A/2 with both SaveState and Discard failing -> A/2 stays in spool
	// while state.json remains at A LastSeq=1.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('h1b_s2', ?)", bytes.Repeat([]byte("2"), 2000)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (2, 'evt_h1b_2')")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cut2, err := col.CutoverTick(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	errSave := errors.New("injected A/2 SaveState ENOSPC")
	errDiscard := errors.New("injected A/2 Discard ENOSPC")
	sealer.SetBeforeSaveStateHookForTest(func() error { return errSave })
	sp.SetBeforeDiscardSaveIndexHookForTest(func() error { return errDiscard })
	_, s2Err := sealer.SealTick(stA, resA.Tree, resA.ChainKey, cut2)
	sealer.SetBeforeSaveStateHookForTest(nil)
	sp.SetBeforeDiscardSaveIndexHookForTest(nil)
	if !errors.Is(s2Err, errSave) || !errors.Is(s2Err, errDiscard) {
		t.Fatalf("SealTick(A/2) err = %v, want joined (%v, %v)", s2Err, errSave, errDiscard)
	}

	// Commit base B replacing A: PendingSpool must authorize A/1 ONLY (never A/2).
	resB, err := builder.BuildBase(ctx, &stA, resA.Tree)
	if err != nil {
		t.Fatalf("BuildBase(B): %v", err)
	}
	defer resB.ChainKey.Clear()
	stB := resB.State
	for _, r := range stB.PendingSpool {
		if r.ChainID == cidA && r.LastSeq >= 2 {
			t.Fatalf("H1 violated: BuildBase(B) promoted rolled-back A/2 into PendingSpool: %+v", stB.PendingSpool)
		}
	}

	issued := map[string]bool{}
	shipper.OnIssue = func(req replication.IssueRequest) (replication.IssueResponse, bool, error) {
		issued[replication.SpoolObjectName(req.ChainID, req.Seq)] = true
		return replication.IssueResponse{}, false, nil
	}
	if _, err := replication.DrainSpool(ctx, sp, shipper, &stB); err != nil {
		t.Fatalf("DrainSpool(B): %v", err)
	}
	if issued[replication.SpoolObjectName(cidA, 2)] {
		t.Fatalf("H1 violated: DrainSpool issued rolled-back segment A/2")
	}
	if !issued[replication.SpoolObjectName(cidA, 1)] {
		t.Fatalf("committed A/1 did not ship; issued=%v", issued)
	}
	if !issued[replication.SpoolObjectName(stB.ChainID, 0)] {
		t.Fatalf("committed B/0 did not ship; issued=%v", issued)
	}
}

func TestStartupPersistsBrokenBeforeIndexWrite(t *testing.T) {
	t.Run("broken_save_failure_preserves_missing_committed_name_for_next_load", func(t *testing.T) {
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

		// Commit A/0 (shipped) and A/1 (committed, in spool).
		resA, err := builder.BuildBase(ctx, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resA.ChainKey.Clear()
		stA := resA.State
		cidA := stA.ChainID
		if _, err := replication.DrainSpool(ctx, sp, replication.NewFakeShipper(), &stA); err != nil {
			t.Fatal(err)
		}

		if err := db.Write(ctx, func(tx *storage.Tx) error {
			if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('h2_s1', ?)", bytes.Repeat([]byte("1"), 2000)); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (1, 'evt_h2_1')")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		cut1, err := col.CutoverTick(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		tr1, err := sealer.SealTick(stA, resA.Tree, resA.ChainKey, cut1)
		if err != nil {
			t.Fatal(err)
		}
		stA = tr1.State

		// Attempt A/2 with both SaveState and Discard failing -> spool.json names
		// committed A/1 and uncommitted A/2 while state.json has LastSeq=1.
		if err := db.Write(ctx, func(tx *storage.Tx) error {
			if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('h2_s2', ?)", bytes.Repeat([]byte("2"), 2000)); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (2, 'evt_h2_2')")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		cut2, err := col.CutoverTick(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		sealer.SetBeforeSaveStateHookForTest(func() error { return errors.New("injected SaveState fail") })
		sp.SetBeforeDiscardSaveIndexHookForTest(func() error { return errors.New("injected Discard fail") })
		_, _ = sealer.SealTick(stA, resA.Tree, resA.ChainKey, cut2)
		sealer.SetBeforeSaveStateHookForTest(nil)
		sp.SetBeforeDiscardSaveIndexHookForTest(nil)

		// Delete committed A/1's object file externally.
		if err := os.Remove(sp.ObjectPath(cidA, 1)); err != nil {
			t.Fatalf("remove committed A/1: %v", err)
		}

		// Inject a failure of the Broken state save (simulating ENOSPC/crash
		// right before state.json commits Broken).
		errBrokenSave := errors.New("injected Broken saveStateRoot ENOSPC")
		store.SetBeforeLoadBrokenSaveHookForTest(func() error { return errBrokenSave })
		_, loadErr := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
		store.SetBeforeLoadBrokenSaveHookForTest(nil)
		if !errors.Is(loadErr, errBrokenSave) {
			t.Fatalf("first NewSpool err = %v, want %v", loadErr, errBrokenSave)
		}

		// Reload (simulating next startup after transient ENOSPC/crash): must still
		// see committed A/1 missing and break with ReasonSpoolObjectMissing.
		sp2, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatalf("second NewSpool: %v", err)
		}
		stAfter, err := store.LoadState()
		if err != nil {
			t.Fatalf("LoadState after second load: %v", err)
		}
		if !stAfter.Broken || stAfter.BrokenReason != replication.ReasonSpoolObjectMissing {
			t.Fatalf("H2 violated: second load came up with Broken=%v Reason=%q (want true/%q); pending=%+v",
				stAfter.Broken, stAfter.BrokenReason, replication.ReasonSpoolObjectMissing, sp2.Pending())
		}
		if len(sp2.Pending()) != 0 {
			t.Fatalf("expected empty spool after broken cleanup, got %+v", sp2.Pending())
		}
	})

	t.Run("missing_uncommitted_file_never_breaks_chain", func(t *testing.T) {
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

		resA, err := builder.BuildBase(ctx, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resA.ChainKey.Clear()
		stA := resA.State
		cidA := stA.ChainID
		if _, err := replication.DrainSpool(ctx, sp, replication.NewFakeShipper(), &stA); err != nil {
			t.Fatal(err)
		}

		if err := db.Write(ctx, func(tx *storage.Tx) error {
			if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('h2u_s1', ?)", bytes.Repeat([]byte("1"), 2000)); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (1, 'evt_h2u_1')")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		cut1, err := col.CutoverTick(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		tr1, err := sealer.SealTick(stA, resA.Tree, resA.ChainKey, cut1)
		if err != nil {
			t.Fatal(err)
		}
		stA = tr1.State

		// Leave uncommitted A/2 in spool.json, then delete A/2's file (missing uncommitted file).
		if err := db.Write(ctx, func(tx *storage.Tx) error {
			if _, err := tx.ExecContext(ctx, "INSERT INTO kv (k, v) VALUES ('h2u_s2', ?)", bytes.Repeat([]byte("2"), 2000)); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO audit_events (event_order, id) VALUES (2, 'evt_h2u_2')")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		cut2, err := col.CutoverTick(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		sealer.SetBeforeSaveStateHookForTest(func() error { return errors.New("injected SaveState fail") })
		sp.SetBeforeDiscardSaveIndexHookForTest(func() error { return errors.New("injected Discard fail") })
		_, _ = sealer.SealTick(stA, resA.Tree, resA.ChainKey, cut2)
		sealer.SetBeforeSaveStateHookForTest(nil)
		sp.SetBeforeDiscardSaveIndexHookForTest(nil)

		if err := os.Remove(sp.ObjectPath(cidA, 2)); err != nil {
			t.Fatalf("remove uncommitted A/2: %v", err)
		}

		sp2, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatalf("NewSpool with missing uncommitted file: %v", err)
		}
		stAfter, err := store.LoadState()
		if err != nil {
			t.Fatalf("LoadState: %v", err)
		}
		if stAfter.Broken {
			t.Fatalf("missing uncommitted file broke the chain: %+v", stAfter)
		}
		if len(sp2.Pending()) != 1 || sp2.Pending()[0].ChainID != cidA || sp2.Pending()[0].Seq != 1 {
			t.Fatalf("expected committed A/1 preserved, got %+v", sp2.Pending())
		}
	})
}
