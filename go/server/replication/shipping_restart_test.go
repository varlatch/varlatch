// SPDX-License-Identifier: AGPL-3.0-or-later

package replication_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/replication"
)

type toggleShipper struct {
	inner    *replication.FakeShipper
	mu       sync.Mutex
	offline  bool
	issued   map[string]int
	replaces map[replica.ChainID]*replica.ChainID
}

func newToggleShipper() *toggleShipper {
	return &toggleShipper{
		inner:    replication.NewFakeShipper(),
		issued:   make(map[string]int),
		replaces: make(map[replica.ChainID]*replica.ChainID),
	}
}

func (s *toggleShipper) setOffline(v bool) {
	s.mu.Lock()
	s.offline = v
	s.mu.Unlock()
}

func (s *toggleShipper) Issue(ctx context.Context, req replication.IssueRequest) (replication.IssueResponse, error) {
	s.mu.Lock()
	off := s.offline
	s.mu.Unlock()
	if off {
		return replication.IssueResponse{}, errors.New("shipper offline")
	}
	s.mu.Lock()
	s.issued[replication.SpoolObjectName(req.ChainID, req.Seq)]++
	if req.Seq == 0 && req.ReplacesChainID != nil {
		cp := *req.ReplacesChainID
		s.replaces[req.ChainID] = &cp
	}
	s.mu.Unlock()
	return s.inner.Issue(ctx, req)
}

func (s *toggleShipper) Upload(ctx context.Context, uploadToken string, body io.ReadSeeker, size int64, md5 [16]byte) (replication.UploadResponse, error) {
	return s.inner.Upload(ctx, uploadToken, body, size, md5)
}

func (s *toggleShipper) Record(ctx context.Context, req replication.RecordRequest) (replication.RecordResponse, error) {
	return s.inner.Record(ctx, req)
}

func TestKEKBreakRestartPreservesCommittedObjects(t *testing.T) {
	ctx := context.Background()
	cfgDir := t.TempDir()
	dataDir := t.TempDir()
	bek := mustTestBEK(t)
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db, _, k1 := openFullMigratedTestDB(t, filepath.Join(dataDir, "varlatch.db"), col, true)
	insertTestOrg(t, db, k1, 1, "org_kek_b1_0", "org-kek-b1-0")
	shipper := newToggleShipper()

	if err := replication.SaveConfig(cfgDir, replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatal(err)
	}
	svc, err := replication.NewService(replication.ServiceOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DB: db, Collector: col,
		BEK:        func() (backup.BEK, error) { return bek, nil },
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Release:    testRelease, Shipper: shipper, Now: clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartupRecover(ctx); err != nil {
		t.Fatal(err)
	}
	// Base A/0 ships -> ConfirmedPred == A.
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("Step(base A): %v", err)
	}
	cidA, _ := replica.ParseChainID(svc.Status().ChainID)

	// Shipper goes offline; commit segment A/1 locally in spool (unshipped).
	shipper.setOffline(true)
	insertTestOrg(t, db, k1, 1, "org_kek_b1_1", "org-kek-b1-1")
	clk.Advance(time.Minute)
	if err := svc.Step(ctx); err == nil {
		t.Fatalf("expected offline shipper error after sealing A/1")
	}

	// Trigger Root KEK rotation break (non-drop break) and persist Broken=true.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE installation SET key_rotation_state = 'rewrapping'")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	svc.BreakForKEKRotation()
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("Step(persist KEK break): %v", err)
	}

	// Simulate restart while KEK rotation has finished and shipper is back online.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE installation SET key_rotation_state = 'idle'")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	shipper.setOffline(false)

	col2 := replication.NewPageCollector(replication.CollectorOptions{})
	db2, err := storage.Open(ctx, storage.Options{
		Path: filepath.Join(dataDir, "varlatch.db"), WALBound: 8 << 20, PassiveEvery: time.Hour,
		Capture: &storage.CaptureOptions{Enabled: true, Consumer: col2, OnResultGen: col2.HandleResult},
	})
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	t.Cleanup(func() { _ = db2.Close() })

	// Direct Spool reload must NOT wipe committed A/1 on a non-drop Broken state.
	store := replication.NewLeafStore(dataDir)
	spCheck, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatalf("NewSpool after KEK break: %v", err)
	}
	if len(spCheck.Pending()) != 1 || spCheck.Pending()[0].ChainID != cidA || spCheck.Pending()[0].Seq != 1 {
		t.Fatalf("violated: KEK break restart wiped committed A/1; pending=%+v", spCheck.Pending())
	}

	// Full Service restart + Step must preserve A/1, ship it exactly once, and name A as predecessor.
	svc2, err := replication.NewService(replication.ServiceOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DB: db2, Collector: col2,
		BEK:        func() (backup.BEK, error) { return bek, nil },
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Release:    testRelease, Shipper: shipper, Now: clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := svc2.StartupRecover(ctx)
	if err != nil || rec.Action != replication.ActionNeedBase {
		t.Fatalf("StartupRecover after KEK break = (%+v, %v), want ActionNeedBase", rec, err)
	}
	clk.Advance(time.Minute)
	if err := svc2.Step(ctx); err != nil {
		t.Fatalf("Step(post-KEK-restart): %v", err)
	}
	cidB, _ := replica.ParseChainID(svc2.Status().ChainID)
	if cidB == cidA || cidB.IsZero() {
		t.Fatalf("expected replacement chain B != A, got %s", cidB)
	}
	a1Name := replication.SpoolObjectName(cidA, 1)
	if shipper.issued[a1Name] != 1 {
		t.Fatalf("violated: committed A/1 issued %d times, want 1 (issued=%v)", shipper.issued[a1Name], shipper.issued)
	}
	if pred := shipper.replaces[cidB]; pred == nil || *pred != cidA {
		t.Fatalf("replacement base B ReplacesChainID = %v, want %s", pred, cidA)
	}
	// Verify chain A (0..1) and chain B (0) both rebuild cleanly.
	srcA, ok := shipper.inner.ObjectSource(cidA)
	if !ok {
		t.Fatalf("missing chain A in shipper")
	}
	if _, resA := rebuildAndCheck(t, srcA, bek, nil, nil); resA.Tip.LastSeq != 1 {
		t.Fatalf("rebuilt chain A Tip.LastSeq = %d, want 1", resA.Tip.LastSeq)
	}
	srcB, ok := shipper.inner.ObjectSource(cidB)
	if !ok {
		t.Fatalf("missing chain B in shipper")
	}
	rebuiltB, _ := rebuildAndCheck(t, srcB, bek, nil, nil)
	assertRebuiltMatchesLive(t, db2, rebuiltB)
}

func TestDrainSpoolShipsBrokenNonDroppedChain(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	store := replication.NewLeafStore(t.TempDir())
	sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	cid := mustChainID(t)
	makeTestEntry(t, sp, cid, 0, []byte("base-payload-000"), nil)
	makeTestEntry(t, sp, cid, 1, []byte("seg1-payload-001"), nil)
	st := replication.ChainState{
		FormatVersion: 1, ChainID: cid, ChainSalt: mustChainSalt(t),
		LastSeq: 1, BaseGeneration: 1, BasePaddedBytes: 16,
		Broken: true, BrokenReason: replication.ReasonRootKEKNotIdle,
	}
	if err := store.SaveState(st); err != nil {
		t.Fatal(err)
	}
	// Restart Spool on broken (not dropped) state: both committed objects survive.
	sp2, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	if len(sp2.Pending()) != 2 {
		t.Fatalf("violated: broken non-dropped spool wiped on restart; pending=%+v", sp2.Pending())
	}
	shipper := replication.NewFakeShipper()
	stats, err := replication.DrainSpool(ctx, sp2, shipper, &st)
	if err != nil || stats.Recorded != 2 || len(sp2.Pending()) != 0 {
		t.Fatalf("DrainSpool on broken non-dropped chain = (%+v, %v), pending=%d", stats, err, len(sp2.Pending()))
	}
}

func TestDropPathsStillWipeAcrossRestart(t *testing.T) {
	errKilled := errors.New("simulated crash after first unlink")

	t.Run("drop_and_break_partial_unlink_restart_wipes_rest", func(t *testing.T) {
		clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
		store := replication.NewLeafStore(t.TempDir())
		sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatal(err)
		}
		cid := mustChainID(t)
		makeTestEntry(t, sp, cid, 0, []byte("base-payload-000"), nil)
		makeTestEntry(t, sp, cid, 1, []byte("seg1-payload-001"), nil)
		st := replication.ChainState{
			FormatVersion: 1, ChainID: cid, ChainSalt: mustChainSalt(t),
			LastSeq: 1, BaseGeneration: 1, BasePaddedBytes: 16,
		}
		if err := store.SaveState(st); err != nil {
			t.Fatal(err)
		}
		sp.SetAfterFirstEvictUnlinkHookForTest(func() error { return errKilled })
		if err := sp.DropAndBreak(&st, replication.ReasonSpoolSizeExceeded); !errors.Is(err, errKilled) {
			t.Fatalf("DropAndBreak err = %v, want %v", err, errKilled)
		}
		sp.SetAfterFirstEvictUnlinkHookForTest(nil)

		stDisk, err := store.LoadState()
		if err != nil || !stDisk.Broken || !stDisk.SpoolDropped {
			t.Fatalf("state after DropAndBreak = (%+v, %v), want Broken=true SpoolDropped=true", stDisk, err)
		}

		// Restart must still wipe the remaining object and leave spool empty.
		sp2, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatalf("NewSpool after DropAndBreak partial unlink: %v", err)
		}
		if len(sp2.Pending()) != 0 {
			t.Fatalf("drop path failed to wipe remaining spool entry on restart: %+v", sp2.Pending())
		}
		for _, seq := range []uint64{0, 1} {
			if _, err := os.Stat(sp2.ObjectPath(cid, seq)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("seq %d file survived drop restart: err=%v", seq, err)
			}
		}
	})

	t.Run("evict_spool_partial_unlink_restart_wipes_rest", func(t *testing.T) {
		clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
		store := replication.NewLeafStore(t.TempDir())
		sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatal(err)
		}
		cid := mustChainID(t)
		makeTestEntry(t, sp, cid, 0, []byte("base-payload-000"), nil)
		makeTestEntry(t, sp, cid, 1, []byte("seg1-payload-001"), nil)
		st := replication.ChainState{
			FormatVersion: 1, ChainID: cid, ChainSalt: mustChainSalt(t),
			LastSeq: 1, BaseGeneration: 1, BasePaddedBytes: 16,
		}
		if err := store.SaveState(st); err != nil {
			t.Fatal(err)
		}
		sp.SetAfterFirstEvictUnlinkHookForTest(func() error { return errKilled })
		if _, err := sp.EvictSpool(&st); !errors.Is(err, errKilled) {
			t.Fatalf("EvictSpool err = %v, want %v", err, errKilled)
		}
		sp.SetAfterFirstEvictUnlinkHookForTest(nil)

		stDisk, err := store.LoadState()
		if err != nil || !stDisk.Broken || !stDisk.SpoolDropped {
			t.Fatalf("state after EvictSpool = (%+v, %v), want Broken=true SpoolDropped=true", stDisk, err)
		}

		sp2, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatalf("NewSpool after EvictSpool partial unlink: %v", err)
		}
		if len(sp2.Pending()) != 0 {
			t.Fatalf("EvictSpool failed to wipe remaining spool entry on restart: %+v", sp2.Pending())
		}
	})

	t.Run("chain_superseded_partial_unlink_restart_wipes_rest", func(t *testing.T) {
		ctx := context.Background()
		clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
		store := replication.NewLeafStore(t.TempDir())
		sp, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatal(err)
		}
		cid := mustChainID(t)
		makeTestEntry(t, sp, cid, 0, []byte("base-payload-000"), nil)
		makeTestEntry(t, sp, cid, 1, []byte("seg1-payload-001"), nil)
		st := replication.ChainState{
			FormatVersion: 1, ChainID: cid, ChainSalt: mustChainSalt(t),
			LastSeq: 1, BaseGeneration: 1, BasePaddedBytes: 16,
		}
		if err := store.SaveState(st); err != nil {
			t.Fatal(err)
		}
		shipper := replication.NewFakeShipper()
		shipper.OnIssue = func(_ replication.IssueRequest) (replication.IssueResponse, bool, error) {
			return replication.IssueResponse{Code: replication.CodeChainSuperseded}, true, nil
		}
		sp.SetAfterFirstEvictUnlinkHookForTest(func() error { return errKilled })
		if _, err := replication.DrainSpool(ctx, sp, shipper, &st); !errors.Is(err, errKilled) {
			t.Fatalf("DrainSpool(CHAIN_SUPERSEDED) err = %v, want %v", err, errKilled)
		}
		sp.SetAfterFirstEvictUnlinkHookForTest(nil)

		stDisk, err := store.LoadState()
		if err != nil || !stDisk.Broken || !stDisk.SpoolDropped {
			t.Fatalf("state after CHAIN_SUPERSEDED = (%+v, %v), want Broken=true SpoolDropped=true", stDisk, err)
		}

		sp2, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now})
		if err != nil {
			t.Fatalf("NewSpool after CHAIN_SUPERSEDED partial unlink: %v", err)
		}
		if len(sp2.Pending()) != 0 {
			t.Fatalf("CHAIN_SUPERSEDED failed to wipe remaining spool entry on restart: %+v", sp2.Pending())
		}
	})

	t.Run("missing_committed_object_sets_spool_dropped_and_new_base_clears_it", func(t *testing.T) {
		ctx := context.Background()
		cfgDir := t.TempDir()
		dataDir := t.TempDir()
		bek := mustTestBEK(t)
		clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
		col := replication.NewPageCollector(replication.CollectorOptions{})
		db, _, k1 := openFullMigratedTestDB(t, filepath.Join(dataDir, "varlatch.db"), col, true)
		insertTestOrg(t, db, k1, 1, "org_drop_clr", "org-drop-clr")
		if err := replication.SaveConfig(cfgDir, replication.Config{Enabled: true, Capture: true}); err != nil {
			t.Fatal(err)
		}
		svc, err := replication.NewService(replication.ServiceOptions{
			ConfigDir: cfgDir, DataDir: dataDir, DB: db, Collector: col,
			BEK:        func() (backup.BEK, error) { return bek, nil },
			ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
			Release:    testRelease, Now: clk.Now,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.StartupRecover(ctx); err != nil {
			t.Fatal(err)
		}
		if err := svc.Step(ctx); err != nil {
			t.Fatal(err)
		}
		store := replication.NewLeafStore(dataDir)
		st1, err := store.LoadState()
		if err != nil {
			t.Fatal(err)
		}
		// Delete committed base object so restart hits ReasonSpoolObjectMissing.
		if err := os.Remove(filepath.Join(store.SpoolDir(), replication.SpoolObjectName(st1.ChainID, 0))); err != nil {
			t.Fatal(err)
		}
		if _, err := replication.NewSpool(store, replication.SpoolOptions{Now: clk.Now}); err != nil {
			t.Fatalf("NewSpool(missing committed): %v", err)
		}
		stBroken, err := store.LoadState()
		if err != nil || !stBroken.Broken || !stBroken.SpoolDropped || stBroken.BrokenReason != replication.ReasonSpoolObjectMissing {
			t.Fatalf("state after missing committed = (%+v, %v), want Broken=true SpoolDropped=true Reason=%q",
				stBroken, err, replication.ReasonSpoolObjectMissing)
		}

		// Committing a new replacement base must clear SpoolDropped.
		svc2, err := replication.NewService(replication.ServiceOptions{
			ConfigDir: cfgDir, DataDir: dataDir, DB: db, Collector: col,
			BEK:        func() (backup.BEK, error) { return bek, nil },
			ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
			Release:    testRelease, Now: clk.Now,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc2.StartupRecover(ctx); err != nil {
			t.Fatal(err)
		}
		clk.Advance(time.Minute)
		if err := svc2.Step(ctx); err != nil {
			t.Fatalf("Step(new base after drop): %v", err)
		}
		stNew, err := store.LoadState()
		if err != nil || stNew.Broken || stNew.SpoolDropped || stNew.ChainID == st1.ChainID {
			t.Fatalf("state after new base = (%+v, %v), want Broken=false SpoolDropped=false fresh ChainID", stNew, err)
		}
	})
}
