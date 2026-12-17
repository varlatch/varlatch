// SPDX-License-Identifier: AGPL-3.0-or-later

package replication_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/kek"
	"github.com/varlatch/varlatch/go/server/maintenance"
	"github.com/varlatch/varlatch/go/server/replication"
	"github.com/varlatch/varlatch/go/server/write"
)

func openFullMigratedTestDB(t *testing.T, dbPath string, col *replication.PageCollector, captureEnabled bool) (*storage.DB, string, []byte) {
	t.Helper()
	ctx := context.Background()
	opts := storage.Options{Path: dbPath, WALBound: 8 << 20, PassiveEvery: time.Hour}
	if col != nil {
		opts.Capture = &storage.CaptureOptions{
			Enabled:     captureEnabled,
			Consumer:    col,
			OnResultGen: col.HandleResult,
		}
	}
	store, err := storage.Open(ctx, opts)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := db.Init(ctx, store, "0.53.0-test"); err != nil {
		t.Fatalf("db.Init: %v", err)
	}
	instID := "inst_reptest000000000000000001"
	k1 := envelope.GenerateKey()
	c1, err := envelope.NewCanary(k1, instID)
	if err != nil {
		t.Fatalf("NewCanary: %v", err)
	}
	b1, _ := json.Marshal(c1)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC).UnixMicro()
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		if err := q.CreateInstallation(ctx, query.CreateInstallationParams{ID: instID, KekCanary: string(b1)}); err != nil {
			return err
		}
		return q.InsertRootKEKVersion(ctx, query.InsertRootKEKVersionParams{
			Version: 1, Canary: string(b1), State: "active", CreatedAt: now,
			ActivatedAt: sql.NullInt64{Int64: now, Valid: true},
		})
	}); err != nil {
		t.Fatalf("seed installation: %v", err)
	}
	return store, instID, k1
}

func insertTestOrg(t *testing.T, store *storage.DB, key []byte, ver int64, id, slug string) {
	t.Helper()
	ctx := context.Background()
	_, wrapped, err := envelope.WrapOrgKEK(key, id)
	if err != nil {
		t.Fatalf("WrapOrgKEK: %v", err)
	}
	wb, _ := json.Marshal(wrapped)
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		return query.New(tx).InsertOrganization(ctx, query.InsertOrganizationParams{
			ID: id, Slug: slug, Name: slug,
			WrappedOrgKek:  sql.NullString{String: string(wb), Valid: true},
			RootKekVersion: ver,
		})
	}); err != nil {
		t.Fatalf("InsertOrganization(%s): %v", id, err)
	}
}

func TestConfigLoadSaveAndSetCapture(t *testing.T) {
	dir := t.TempDir()
	// Absent file: inactive, creates nothing.
	cfg, exists, err := replication.LoadConfig(dir)
	if err != nil || exists || cfg.Enabled || cfg.Capture {
		t.Fatalf("LoadConfig(absent) = (%+v, %v, %v), want zero/false/nil", cfg, exists, err)
	}
	if _, err := os.Stat(filepath.Join(dir, replication.ConfigFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadConfig created file on absent config: %v", err)
	}
	if _, err := replication.SetCaptureConfig(dir, true); err == nil {
		t.Fatalf("SetCaptureConfig on absent config succeeded, want error")
	}

	// SaveConfig writes 0600 atomically and round-trips strictly.
	if err := replication.SaveConfig(dir, replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dir, replication.ConfigFileName))
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("replication.json mode = %o, want 0600", fi.Mode().Perm())
	}
	cfg, exists, err = replication.LoadConfig(dir)
	if err != nil || !exists || !cfg.Enabled || !cfg.Capture || cfg.FormatVersion != replication.ConfigFormatVersion {
		t.Fatalf("LoadConfig(saved) = (%+v, %v, %v)", cfg, exists, err)
	}

	// SetCaptureConfig flips capture off and back on.
	cfg, err = replication.SetCaptureConfig(dir, false)
	if err != nil || !cfg.Enabled || cfg.Capture {
		t.Fatalf("SetCaptureConfig(false) = (%+v, %v)", cfg, err)
	}
	cfg, err = replication.SetCaptureConfig(dir, true)
	if err != nil || !cfg.Enabled || !cfg.Capture {
		t.Fatalf("SetCaptureConfig(true) = (%+v, %v)", cfg, err)
	}

	// Strict parse rejects unknown fields and bad formatVersion.
	for _, bad := range []string{
		`{"formatVersion":1,"enabled":true,"capture":true,"extra":1}`,
		`{"formatVersion":2,"enabled":true,"capture":true}`,
		`{"formatVersion":1,"enabled":true,"capture":true}{"trailing":true}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, replication.ConfigFileName), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := replication.LoadConfig(dir); !errors.Is(err, replication.ErrCorruptConfig) {
			t.Fatalf("LoadConfig(%s) err = %v, want ErrCorruptConfig", bad, err)
		}
	}
}

func TestServiceDefaultOffCreatesNothingAndWriterUnchanged(t *testing.T) {
	ctx := context.Background()
	cfgDir := t.TempDir()
	dataDir := t.TempDir()
	db, _, k1 := openFullMigratedTestDB(t, filepath.Join(dataDir, "varlatch.db"), nil, false)

	svc, err := replication.NewService(replication.ServiceOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DB: db,
	})
	if err != nil {
		t.Fatalf("NewService(default off): %v", err)
	}
	if svc.Enabled() {
		t.Fatalf("expected Service disabled when replication.json is absent")
	}
	rec, err := svc.StartupRecover(ctx)
	if err != nil || rec.Reason != replication.ReasonReplicationDisabled {
		t.Fatalf("StartupRecover(off) = (%+v, %v)", rec, err)
	}
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("Step(off): %v", err)
	}
	st := svc.Status()
	if st.Enabled || st.Capture != "off" || st.Shipping != "stopped" || st.Reason != replication.ReasonReplicationDisabled {
		t.Fatalf("Status(off) = %+v", st)
	}
	// Nothing created under dataDir/replica/ and writer path works unchanged.
	if _, err := os.Stat(filepath.Join(dataDir, "replica")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replica dir created while disabled: %v", err)
	}
	insertTestOrg(t, db, k1, 1, "org_off", "org-off")
	if _, err := os.Stat(filepath.Join(dataDir, "replica")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replica dir created after write while disabled: %v", err)
	}
}

func TestServiceLiveCaptureOffOnAndRow13Rebuild(t *testing.T) {
	ctx := context.Background()
	cfgDir := t.TempDir()
	dataDir := t.TempDir()
	bek := mustTestBEK(t)
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db, _, k1 := openFullMigratedTestDB(t, filepath.Join(dataDir, "varlatch.db"), col, true)
	shipper := replication.NewFakeShipper()

	if err := replication.SaveConfig(cfgDir, replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	svc, err := replication.NewService(replication.ServiceOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DB: db, Collector: col,
		BEK:        func() (backup.BEK, error) { return bek, nil },
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Release:    testRelease, Shipper: shipper, Now: clk.Now,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, err := svc.StartupRecover(ctx); err != nil {
		t.Fatalf("StartupRecover: %v", err)
	}

	// Step 1: initial base on chain 1.
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("Step(base1): %v", err)
	}
	st1 := svc.Status()
	if !st1.Enabled || st1.Capture != "on" || st1.Shipping != "active" || st1.ChainID == "" {
		t.Fatalf("Status(active) = %+v", st1)
	}
	cid1, err := replica.ParseChainID(st1.ChainID)
	if err != nil {
		t.Fatalf("ParseChainID: %v", err)
	}

	// Write a row, step 2 seals segment 1 and ships it. Verify OpenBase/OpenSegment + Check 7 + byte identity.
	insertTestOrg(t, db, k1, 1, "org_1", "org-1")
	clk.Advance(time.Minute)
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("Step(seg1): %v", err)
	}
	st1 = svc.Status()
	if st1.LastSeq != 1 {
		t.Fatalf("LastSeq = %d, want 1", st1.LastSeq)
	}
	src1, ok := shipper.ObjectSource(cid1)
	if !ok {
		t.Fatalf("missing chain %s in FakeShipper", cid1)
	}
	rebuilt1, _ := rebuildAndCheck(t, src1, bek, nil, nil)
	assertRebuiltMatchesLive(t, db, rebuilt1)

	// Live SetCapture(false): breaks chain, disables capture, stops sealing.
	if err := svc.SetCapture(ctx, false); err != nil {
		t.Fatalf("SetCapture(false): %v", err)
	}
	if db.CaptureEnabled() {
		t.Fatalf("DB capture still enabled after SetCapture(false)")
	}
	stOff := svc.Status()
	if stOff.Capture != "off" || stOff.Shipping != "stopped" || stOff.Reason != replication.ReasonCaptureDisabledByOperator || !stOff.Broken {
		t.Fatalf("Status(capture off) = %+v", stOff)
	}
	insertTestOrg(t, db, k1, 1, "org_while_off", "org-while-off")
	clk.Advance(time.Minute)
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("Step(while off): %v", err)
	}
	if svc.Status().LastSeq != 1 {
		t.Fatalf("object sealed while capture was off: LastSeq=%d", svc.Status().LastSeq)
	}

	// Live SetCapture(true): starts a fresh base on a new chain naming cid1 as ReplacesChainID.
	if err := svc.SetCapture(ctx, true); err != nil {
		t.Fatalf("SetCapture(true): %v", err)
	}
	clk.Advance(time.Minute)
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("Step(re-enable base): %v", err)
	}
	st2 := svc.Status()
	if st2.Capture != "on" || st2.ChainID == st1.ChainID || st2.LastSeq != 0 {
		t.Fatalf("Status(re-enabled) = %+v, want new chain at seq 0", st2)
	}
	cid2, _ := replica.ParseChainID(st2.ChainID)
	if rep := shipper.ReplacesOf(cid2); rep == nil || *rep != cid1 {
		t.Fatalf("ReplacesOf(%s) = %v, want %s", cid2, rep, cid1)
	}
	src2, _ := shipper.ObjectSource(cid2)
	rebuilt2, _ := rebuildAndCheck(t, src2, bek, nil, nil)
	assertRebuiltMatchesLive(t, db, rebuilt2)

	// EvictSpool: drops queued objects when offline, preserves ConfirmedPred (cid2), starts cid3 on reconnect.
	shipper.SetOffline(errors.New("offline"))
	insertTestOrg(t, db, k1, 1, "org_queued", "org-queued")
	clk.Advance(time.Minute)
	_ = svc.Step(ctx)
	if svc.Status().SpoolObjects == 0 || svc.Status().SpoolBytes == 0 {
		t.Fatalf("expected queued spool object while offline: %+v", svc.Status())
	}
	freed, err := svc.EvictSpool()
	if err != nil || freed <= 0 {
		t.Fatalf("EvictSpool() = (%d, %v), want freed > 0", freed, err)
	}
	if svc.Status().SpoolObjects != 0 || !svc.Status().Broken {
		t.Fatalf("post-EvictSpool status = %+v", svc.Status())
	}
	shipper.SetOffline(nil)
	clk.Advance(time.Minute)
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("Step(post-evict base): %v", err)
	}
	cid3, _ := replica.ParseChainID(svc.Status().ChainID)
	if cid3 == cid2 {
		t.Fatalf("expected new chain after EvictSpool")
	}
	if rep := shipper.ReplacesOf(cid3); rep == nil || *rep != cid2 {
		t.Fatalf("ReplacesOf(%s) = %v, want %s", cid3, rep, cid2)
	}
	src3, _ := shipper.ObjectSource(cid3)
	rebuilt3, _ := rebuildAndCheck(t, src3, bek, nil, nil)
	assertRebuiltMatchesLive(t, db, rebuilt3)
}

func TestServiceRow12_RootKEKRunAndAbortPauseResume(t *testing.T) {
	ctx := context.Background()

	t.Run("Run_v1_to_v2", func(t *testing.T) {
		cfgDir := t.TempDir()
		dataDir := t.TempDir()
		bek := mustTestBEK(t)
		clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
		col := replication.NewPageCollector(replication.CollectorOptions{})
		db, instID, k1 := openFullMigratedTestDB(t, filepath.Join(dataDir, "varlatch.db"), col, true)
		insertTestOrg(t, db, k1, 1, "org_a", "org-a")
		shipper := replication.NewFakeShipper()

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
		if err := svc.Step(ctx); err != nil {
			t.Fatalf("initial base: %v", err)
		}
		cid1, _ := replica.ParseChainID(svc.Status().ChainID)

		// Mid-tick commit before rotation starts.
		insertTestOrg(t, db, k1, 1, "org_b", "org-b")

		w := &write.Writer{Store: db, Gates: write.NewGates()}
		k2 := envelope.GenerateKey()
		c2, err := envelope.NewCanary(k2, instID)
		if err != nil {
			t.Fatal(err)
		}
		c2JSON, _ := json.Marshal(c2)
		if _, err := kek.BeginRecord(ctx, w, nil, 2, string(c2JSON), "copy", clk.Now); err != nil {
			t.Fatalf("BeginRecord: %v", err)
		}
		ring := envelope.NewKeyRing(1, k1)
		ring.SetKey(2, k2)
		eng := &kek.Engine{
			Writer: w, RootKeys: ring, Now: clk.Now,
			OnBeforeLeaveIdle: svc.BreakForKEKRotation,
			OnRotationIdle:    svc.OnKEKRotationIdle,
		}

		var sawNonIdleStep atomic.Bool
		var captureStillOnDuringRewrap atomic.Bool
		var sealedDuringRewrap atomic.Bool
		if _, err := eng.Run(ctx, func(p kek.Progress) {
			if p.Phase == "rewrapping" || p.Phase == "verifying" {
				if db.CaptureEnabled() {
					captureStillOnDuringRewrap.Store(true)
				}
				if svc.Status().Reason != replication.ReasonKEKRotationPaused {
					captureStillOnDuringRewrap.Store(true)
				}
				sawNonIdleStep.Store(true)
				// Stepping during non-idle must seal ZERO objects.
				_ = svc.Step(ctx)
				if svc.Status().LastSeq != 0 || svc.Status().ChainID != cid1.String() {
					sealedDuringRewrap.Store(true)
				}
			}
		}); err != nil {
			t.Fatalf("kek.Engine.Run: %v", err)
		}
		if !sawNonIdleStep.Load() {
			t.Fatalf("did not observe rewrapping/verifying phase")
		}
		if captureStillOnDuringRewrap.Load() {
			t.Fatalf("OnBeforeLeaveIdle did not pause/disable capture before rewrapping")
		}
		if sealedDuringRewrap.Load() {
			t.Fatalf("object sealed while Root KEK rotation was non-idle")
		}

		// After rotation returns to idle, Step builds a fresh base on version 2.
		clk.Advance(time.Minute)
		if err := svc.Step(ctx); err != nil {
			t.Fatalf("Step(post-rotation base): %v", err)
		}
		st2 := svc.Status()
		if st2.Capture != "on" || st2.ChainID == cid1.String() {
			t.Fatalf("expected fresh chain after rotation, got %+v", st2)
		}
		cid2, _ := replica.ParseChainID(st2.ChainID)
		src2, ok := shipper.ObjectSource(cid2)
		if !ok {
			t.Fatalf("missing chain %s in FakeShipper", cid2)
		}
		rebuilt, rbRes := rebuildAndCheck(t, src2, bek, nil, nil)
		assertRebuiltMatchesLive(t, db, rebuilt)
		if !slices.Equal(rbRes.Tip.RequiredKeyVersions, []int{2}) {
			t.Fatalf("post-rotation base RequiredKeyVersions = %v, want [2]", rbRes.Tip.RequiredKeyVersions)
		}
	})

	t.Run("Abort_mid_tick_breaks_before_aborting", func(t *testing.T) {
		cfgDir := t.TempDir()
		dataDir := t.TempDir()
		bek := mustTestBEK(t)
		clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
		col := replication.NewPageCollector(replication.CollectorOptions{})
		db, instID, k1 := openFullMigratedTestDB(t, filepath.Join(dataDir, "varlatch.db"), col, true)
		insertTestOrg(t, db, k1, 1, "org_a", "org-a")
		shipper := replication.NewFakeShipper()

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
		if err := svc.Step(ctx); err != nil {
			t.Fatalf("initial base: %v", err)
		}
		cid1, _ := replica.ParseChainID(svc.Status().ChainID)

		// Stage a pending v2 with one org on v2 (so Abort takes the pending -> aborting tx path)
		// while capture is active mid-tick.
		w := &write.Writer{Store: db, Gates: write.NewGates()}
		k2 := envelope.GenerateKey()
		c2, _ := envelope.NewCanary(k2, instID)
		c2JSON, _ := json.Marshal(c2)
		if _, err := kek.BeginRecord(ctx, w, nil, 2, string(c2JSON), "copy", clk.Now); err != nil {
			t.Fatalf("BeginRecord: %v", err)
		}
		insertTestOrg(t, db, k2, 2, "org_v2", "org-v2")
		if err := db.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE installation SET key_rotation_state = 'rewrapping'")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if !db.CaptureEnabled() {
			t.Fatalf("setup: expected capture enabled before Abort")
		}

		ring := envelope.NewKeyRing(1, k1)
		ring.SetKey(2, k2)
		eng := &kek.Engine{
			Writer: w, RootKeys: ring, Now: clk.Now,
			OnBeforeLeaveIdle: svc.BreakForKEKRotation,
			OnRotationIdle:    svc.OnKEKRotationIdle,
		}
		var sawAbortPhase atomic.Bool
		var captureStillOnDuringAbort atomic.Bool
		if _, err := eng.Abort(ctx, func(p kek.Progress) {
			if p.Phase == "aborting" {
				sawAbortPhase.Store(true)
				if db.CaptureEnabled() || svc.Status().Reason != replication.ReasonKEKRotationPaused {
					captureStillOnDuringAbort.Store(true)
				}
				_ = svc.Step(ctx)
			}
		}); err != nil {
			t.Fatalf("kek.Engine.Abort: %v", err)
		}
		if !sawAbortPhase.Load() {
			t.Fatalf("did not observe aborting phase")
		}
		if captureStillOnDuringAbort.Load() {
			t.Fatalf("OnBeforeLeaveIdle did not pause/disable capture before aborting")
		}

		// After Abort completes, Step starts a fresh base on v1.
		clk.Advance(time.Minute)
		if err := svc.Step(ctx); err != nil {
			t.Fatalf("Step(post-abort base): %v", err)
		}
		cid2, _ := replica.ParseChainID(svc.Status().ChainID)
		if cid2 == cid1 {
			t.Fatalf("expected fresh chain after Abort")
		}
		src2, _ := shipper.ObjectSource(cid2)
		rebuilt, rbRes := rebuildAndCheck(t, src2, bek, nil, nil)
		assertRebuiltMatchesLive(t, db, rebuilt)
		if !slices.Equal(rbRes.Tip.RequiredKeyVersions, []int{1}) {
			t.Fatalf("post-abort base RequiredKeyVersions = %v, want [1]", rbRes.Tip.RequiredKeyVersions)
		}
	})
}

func runRealBackup(t *testing.T, dataDir string, store *storage.DB, rootKEK, bekBytes []byte) {
	t.Helper()
	keyFile := filepath.Join(dataDir, "bek.key")
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(bekBytes)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Listen: "127.0.0.1:8686", DataDir: dataDir, AccessLog: "off", Sync: true,
		BackupKeyFile: keyFile, BackupInterval: 24 * time.Hour, BackupKeep: 2,
	}
	bs := backups.New(backups.Options{
		Config:     cfg,
		Store:      store,
		RootKEK:    rootKEK,
		Admission:  &maintenance.Admission{},
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		SealRate:   -1,
		Snapshot:   storage.Unpaced,
		FreeSpace:  func(string) (int64, error) { return 1 << 40, nil },
		TotalSpace: func(string) (int64, error) { return 1 << 41, nil },
	})
	res, err := bs.Run(context.Background())
	if err != nil {
		t.Fatalf("backups.Service.Run: %v", err)
	}
	if _, err := os.Stat(res.Path); err != nil {
		t.Fatalf("backup archive missing: %v", err)
	}
}

func TestServiceWALHookUnavailableRefusesCaptureServerAndBackupsRun(t *testing.T) {
	ctx := context.Background()
	restore := storage.SetWALHookFailureForTest(errors.New("injected sqlite3_wal_hook failure"))
	defer restore()

	cfgDir := t.TempDir()
	dataDir := t.TempDir()
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db, _, k1 := openFullMigratedTestDB(t, filepath.Join(dataDir, "varlatch.db"), col, true)

	if db.WALHookError() == nil {
		t.Fatalf("expected WALHookError != nil when registration fails")
	}
	if db.CaptureEnabled() {
		t.Fatalf("capture must stay disabled when WAL hook is unavailable")
	}

	// Server writes still succeed normally.
	insertTestOrg(t, db, k1, 1, "org_nohook", "org-nohook")

	if err := replication.SaveConfig(cfgDir, replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatal(err)
	}
	bekRaw := bytes.Repeat([]byte{0x42}, 32)
	bek, err := backup.KeyBEK(bekRaw)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := replication.NewService(replication.ServiceOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DB: db, Collector: col,
		BEK: func() (backup.BEK, error) { return bek, nil },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	rec, err := svc.StartupRecover(ctx)
	if err != nil || rec.Reason != replication.ReasonWALHookUnavailable {
		t.Fatalf("StartupRecover = (%+v, %v), want ReasonWALHookUnavailable", rec, err)
	}
	if err := svc.SetCapture(ctx, true); !errors.Is(err, storage.ErrWALHookUnavailable) {
		t.Fatalf("SetCapture(true) = %v, want ErrWALHookUnavailable", err)
	}
	st := svc.Status()
	if st.Capture != "off" || st.Shipping != "stopped" || st.Reason != replication.ReasonWALHookUnavailable || !strings.Contains(st.ReasonText, "WAL hook") {
		t.Fatalf("Status(wal hook unavailable) = %+v", st)
	}

	// Backups are unaffected while WAL hook is unavailable.
	runRealBackup(t, dataDir, db, k1, bekRaw)
}

func TestBackupsUnaffectedWithCaptureOnAndOff(t *testing.T) {
	ctx := context.Background()
	cfgDir := t.TempDir()
	dataDir := t.TempDir()
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db, _, k1 := openFullMigratedTestDB(t, filepath.Join(dataDir, "varlatch.db"), col, true)
	bekRaw := bytes.Repeat([]byte{0x33}, 32)
	bek, err := backup.KeyBEK(bekRaw)
	if err != nil {
		t.Fatal(err)
	}
	if err := replication.SaveConfig(cfgDir, replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatal(err)
	}
	svc, err := replication.NewService(replication.ServiceOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DB: db, Collector: col,
		BEK: func() (backup.BEK, error) { return bek, nil }, Release: testRelease,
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
	insertTestOrg(t, db, k1, 1, "org_bak_on", "org-bak-on")
	// Backup succeeds with capture ON.
	runRealBackup(t, dataDir, db, k1, bekRaw)

	// Backup succeeds with capture OFF.
	if err := svc.SetCapture(ctx, false); err != nil {
		t.Fatal(err)
	}
	insertTestOrg(t, db, k1, 1, "org_bak_off", "org-bak-off")
	runRealBackup(t, dataDir, db, k1, bekRaw)
}

func TestServiceConcurrentStepSetCaptureDuringKEKRun(t *testing.T) {
	ctx := context.Background()
	cfgDir := t.TempDir()
	dataDir := t.TempDir()
	bek := mustTestBEK(t)
	var clockNanos atomic.Int64
	clockNanos.Store(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC).UnixNano())
	nowFn := func() time.Time { return time.Unix(0, clockNanos.Load()).UTC() }

	col := replication.NewPageCollector(replication.CollectorOptions{})
	db, instID, k1 := openFullMigratedTestDB(t, filepath.Join(dataDir, "varlatch.db"), col, true)
	for i := range 6 {
		id := "org_conc_" + string(rune('a'+i))
		insertTestOrg(t, db, k1, 1, id, id)
	}
	shipper := replication.NewFakeShipper()

	if err := replication.SaveConfig(cfgDir, replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatal(err)
	}
	svc, err := replication.NewService(replication.ServiceOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DB: db, Collector: col,
		BEK:        func() (backup.BEK, error) { return bek, nil },
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Release:    testRelease, Shipper: shipper, Now: nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartupRecover(ctx); err != nil {
		t.Fatal(err)
	}
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("initial base: %v", err)
	}
	cid1, _ := replica.ParseChainID(svc.Status().ChainID)

	w := &write.Writer{Store: db, Gates: write.NewGates()}
	k2 := envelope.GenerateKey()
	c2, err := envelope.NewCanary(k2, instID)
	if err != nil {
		t.Fatal(err)
	}
	c2JSON, _ := json.Marshal(c2)
	if _, err := kek.BeginRecord(ctx, w, nil, 2, string(c2JSON), "copy", nowFn); err != nil {
		t.Fatalf("BeginRecord: %v", err)
	}
	ring := envelope.NewKeyRing(1, k1)
	ring.SetKey(2, k2)
	eng := &kek.Engine{
		Writer: w, RootKeys: ring, Now: nowFn,
		OnBeforeLeaveIdle: svc.BreakForKEKRotation,
		OnRotationIdle:    svc.OnKEKRotationIdle,
	}

	start := make(chan struct{})
	done := make(chan struct{})
	var wg sync.WaitGroup
	var stepCalls, toggleCalls, statusCalls atomic.Int64
	// Each loop has started a call before the rotation runs, and counts a
	// call when it starts: one that waits for the rotation still counts.
	var ready sync.WaitGroup
	ready.Add(3)

	wg.Add(3)
	go func() {
		defer wg.Done()
		<-start
		for {
			select {
			case <-done:
				return
			default:
				if stepCalls.Add(1) == 1 {
					ready.Done()
				}
				_ = svc.Step(ctx)
				runtime.Gosched()
			}
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			default:
				if toggleCalls.Add(1) == 1 {
					ready.Done()
				}
				_ = svc.SetCapture(ctx, i%2 == 0)
				runtime.Gosched()
			}
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for {
			select {
			case <-done:
				return
			default:
				if statusCalls.Add(1) == 1 {
					ready.Done()
				}
				_ = svc.Status()
				runtime.Gosched()
			}
		}
	}()

	close(start)
	ready.Wait()
	_, runErr := eng.Run(ctx, func(kek.Progress) {
		runtime.Gosched()
	})
	close(done)
	wg.Wait()
	if runErr != nil {
		t.Fatalf("kek.Engine.Run: %v", runErr)
	}
	if stepCalls.Load() == 0 || toggleCalls.Load() == 0 || statusCalls.Load() == 0 {
		t.Fatalf("expected concurrent activity, got step=%d toggle=%d status=%d",
			stepCalls.Load(), toggleCalls.Load(), statusCalls.Load())
	}

	if err := svc.SetCapture(ctx, true); err != nil {
		t.Fatalf("SetCapture(true): %v", err)
	}
	clockNanos.Add(int64(time.Minute))
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("Step(post-rotation): %v", err)
	}
	st2 := svc.Status()
	if st2.Capture != "on" || st2.ChainID == "" || st2.ChainID == cid1.String() {
		t.Fatalf("expected fresh chain after concurrent KEK run, got %+v", st2)
	}
	cid2, _ := replica.ParseChainID(st2.ChainID)
	src2, ok := shipper.ObjectSource(cid2)
	if !ok {
		t.Fatalf("missing chain %s in FakeShipper", cid2)
	}
	rebuilt, rbRes := rebuildAndCheck(t, src2, bek, nil, nil)
	assertRebuiltMatchesLive(t, db, rebuilt)
	if !slices.Equal(rbRes.Tip.RequiredKeyVersions, []int{2}) {
		t.Fatalf("post-rotation RequiredKeyVersions = %v, want [2]", rbRes.Tip.RequiredKeyVersions)
	}
}

func TestServiceKEKBreakPropagatesAndRetriesSaveError(t *testing.T) {
	ctx := context.Background()
	cfgDir := t.TempDir()
	dataDir := t.TempDir()
	bek := mustTestBEK(t)
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	col := replication.NewPageCollector(replication.CollectorOptions{})
	db, _, k1 := openFullMigratedTestDB(t, filepath.Join(dataDir, "varlatch.db"), col, true)
	insertTestOrg(t, db, k1, 1, "org_kb", "org-kb")
	shipper := replication.NewFakeShipper()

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
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("initial base: %v", err)
	}
	cid1, _ := replica.ParseChainID(svc.Status().ChainID)

	// Simulate non-idle KEK rotation transition and inject a SaveState failure.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE installation SET key_rotation_state = 'rewrapping'")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	svc.BreakForKEKRotation()

	injected := errors.New("injected state.json write failure")
	svc.SetBeforeKEKBreakSaveHookForTest(func() error { return injected })

	// Step must propagate the SaveState error instead of swallowing it.
	if err := svc.Step(ctx); !errors.Is(err, injected) {
		t.Fatalf("Step with failing KEK break save = %v, want %v", err, injected)
	}
	// On disk, state.json was not updated yet (save failed before write).
	store := replication.NewLeafStore(dataDir)
	stDisk, err := store.LoadState()
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	if stDisk.Broken {
		t.Fatalf("state.json should not be marked broken while save hook failed")
	}

	// Clear the injected error: the next Step must retry persisting Broken durably.
	svc.SetBeforeKEKBreakSaveHookForTest(nil)
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("Step retry after clearing save hook: %v", err)
	}
	stDisk, err = store.LoadState()
	if err != nil {
		t.Fatalf("LoadState after retry: %v", err)
	}
	if !stDisk.Broken || stDisk.BrokenReason != replication.ReasonRootKEKNotIdle || stDisk.ChainID != cid1 {
		t.Fatalf("persisted state after retry = %+v, want Broken=true Reason=%q ChainID=%s",
			stDisk, replication.ReasonRootKEKNotIdle, cid1)
	}

	// Return KEK state to idle and signal completion; next Step starts a fresh chain.
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE installation SET key_rotation_state = 'idle'")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	svc.OnKEKRotationIdle(1)
	clk.Advance(time.Minute)
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("Step(post-idle fresh base): %v", err)
	}
	cid2, _ := replica.ParseChainID(svc.Status().ChainID)
	if cid2 == cid1 || cid2.IsZero() {
		t.Fatalf("expected fresh chain after KEK idle, got %s (prev %s)", cid2, cid1)
	}
	src2, ok := shipper.ObjectSource(cid2)
	if !ok {
		t.Fatalf("missing chain %s in FakeShipper", cid2)
	}
	rebuilt, _ := rebuildAndCheck(t, src2, bek, nil, nil)
	assertRebuiltMatchesLive(t, db, rebuilt)
}
