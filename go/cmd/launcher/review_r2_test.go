// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/varlatch/varlatch/go/server/config"
)

// --- N1: Process-only restart must confirm record.json + runtime dir durability before acting ---

func TestRound2SoftRestartCannotFollowAnUnsyncedCommit(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	makeAdoptedRecord(t, fx)
	staged := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))

	dh, err := openDataDir(fx.paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dh.Close()
	hs, err := startHealthServer(fx.paths, HealthReport{State: "serving", LauncherVersion: "0.1.0", Mode: "managed"}, dh)
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Close()

	to := newFakeChild(1002, "0.61.0", 18)
	from := newFakeChild(1001, "0.60.0", 18)
	eng := newFakeEngine()
	starter := &fakeStarter{startFn: func(rel *RecordedRelease, _ int64) (childHandle, error) {
		if rel.Version == "0.61.0" {
			return to, nil
		}
		return from, nil
	}}

	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, &fakeSnapshotter{}, starter, hs, nil)
	m.durabilityRetryBackoff = time.Millisecond

	// Fail dir fsync permanently once the commit record has been renamed into place.
	failFsync := false
	m.beforeRecordWrite = func(rec *Record) error {
		if rec.Operation != nil && rec.Operation.Phase == PhaseCommitted {
			failFsync = true
		}
		return nil
	}
	m.syncRecordDir = func(dir string) error {
		if failFsync {
			return syscall.EIO
		}
		return fsyncDir(dir)
	}

	child, _, err := m.RunUpgrade(context.Background(), newFakeChild(100, "0.60.0", 18), StartUpgradeRequest{
		OperationID: "r2-n1-uncertain", RequestID: "req-r2-n1", RequestSHA256: sha256Hex([]byte("req-r2-n1")), ReleaseDir: staged,
	})
	if !errors.Is(err, errDurabilityUncertain) || child != nil || !to.stopped || to.opened || from.opened {
		t.Fatalf("unexpected initial S1 result: child=%v err=%v", child, err)
	}

	// Process-only restart (no host reboot): the renamed committed record is
	// visible on disk, but runtime dir fsync STILL fails. Startup MUST refuse
	// with errDurabilityUncertain, start no child, and run no clean.
	started := 0
	restartStarter := &fakeStarter{startFn: func(rel *RecordedRelease, _ int64) (childHandle, error) {
		started++
		return newFakeChild(2001, rel.Version, 18), nil
	}}
	restarted := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, &fakeSnapshotter{}, restartStarter, hs, nil)
	restarted.syncRecordDir = m.syncRecordDir
	restarted.durabilityRetryBackoff = time.Millisecond
	child, _, err = restarted.RecoverAtStart(context.Background())
	if started > 0 || child != nil || slices.Contains(eng.opNames(), "clean") || !errors.Is(err, errDurabilityUncertain) {
		t.Fatalf("started=%d childPresent=%v clean=%v err=%v despite persistent directory fsync error", started, child != nil, slices.Contains(eng.opNames(), "clean"), err)
	}

	// Once storage recovers and fsync succeeds, a retry completes forward recovery.
	failFsync = false
	child, rec, err := restarted.RecoverAtStart(context.Background())
	if err != nil || child == nil || rec == nil || rec.Current.Version != "0.61.0" || rec.Operation != nil {
		t.Fatalf("expected recovery to succeed once fsync recovers: child=%v rec=%+v err=%v", child, rec, err)
	}
}

// --- N3: Finalization must not clear pending until directory fsync succeeds ---

func TestRound2FinalizationDoesNotClearPendingUntilDirectorySync(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	makeAdoptedRecord(t, fx)
	staged := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))

	eng := newFakeEngine()
	starter := &fakeStarter{}
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", nil, eng, &fakeSnapshotter{}, starter, nil, nil)
	m.durabilityRetryBackoff = time.Millisecond

	failFsync := false
	syncFailures := 0
	m.beforeRecordWrite = func(rec *Record) error {
		if rec.Operation == nil {
			failFsync = true
		}
		return nil
	}
	m.syncRecordDir = func(dir string) error {
		if failFsync {
			syncFailures++
			return syscall.EIO
		}
		return fsyncDir(dir)
	}
	child, _, err := m.RunUpgrade(context.Background(), newFakeChild(100, "0.60.0", 18), StartUpgradeRequest{
		OperationID: "r2-n3-final-sync", RequestID: "req-r2-n3", RequestSHA256: sha256Hex([]byte("req-r2-n3")), ReleaseDir: staged,
	})
	if !errors.Is(err, errFinalizationPending) || child == nil || syncFailures != 4 {
		t.Fatalf("expected serving and pending after failed rename sync and 3 retries; childPresent=%v failures=%d err=%v", child != nil, syncFailures, err)
	}
	// Disk visibly shows Operation == nil, but dir fsync still fails -> MUST NOT return done=true!
	_, done, err := m.RetryFinalization(context.Background(), child, nil)
	if done || err == nil {
		t.Fatalf("RetryFinalization done=%v err=%v with no successful directory fsync since clear rename", done, err)
	}

	// Once directory fsync succeeds, RetryFinalization confirms durability and returns done=true.
	failFsync = false
	finalRec, done, err := m.RetryFinalization(context.Background(), child, nil)
	if !done || err != nil || finalRec == nil || finalRec.Operation != nil {
		t.Fatalf("expected RetryFinalization to succeed after dir fsync recovers: done=%v err=%v rec=%+v", done, err, finalRec)
	}
}

// --- N4: Refused dev request while finalization is pending must preserve retry ---

func TestRound2RefusedRequestMustPreserveFinalizationRetry(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	makeAdoptedRecord(t, fx)
	staged := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))

	eng := newFakeEngine()
	starter := &fakeStarter{}
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", nil, eng, &fakeSnapshotter{}, starter, nil, nil)
	m.durabilityRetryBackoff = time.Millisecond

	enospc := true
	m.beforeRecordWrite = func(rec *Record) error {
		if enospc && rec.Operation == nil {
			return syscall.ENOSPC
		}
		return nil
	}
	child, rec, err := m.RunUpgrade(context.Background(), newFakeChild(100, "0.60.0", 18), StartUpgradeRequest{
		OperationID: "r2-n4-space", RequestID: "req-r2-n4", RequestSHA256: sha256Hex([]byte("req-r2-n4")), ReleaseDir: staged,
	})
	if !errors.Is(err, errFinalizationPending) || child == nil || rec.Operation == nil {
		t.Fatalf("expected serving and pending; childPresent=%v rec=%+v err=%v", child != nil, rec, err)
	}
	call := devOpCall{
		req:   devOpRequest{Kind: OpKindRollback, Wait: true},
		reply: make(chan devOpResponse, 1),
	}
	_, updated, pending, exit, _ := handleDevOpCall(fx.paths, m, child, rec, call, make(chan os.Signal), newLogger(io.Discard), io.Discard)
	response := <-call.reply
	if exit || response.OK || !strings.Contains(response.Error, "already active") || updated.Operation == nil {
		t.Fatalf("expected refusal with same operation active; exit=%v resp=%+v rec=%+v", exit, response, updated)
	}
	if !pending {
		t.Fatal("request refusal returns pending=false while committed op is still active; serving loop stops retry ticker")
	}

	// Free space and verify RetryFinalization completes without a restart.
	enospc = false
	finalRec, done, ferr := m.RetryFinalization(context.Background(), child, nil)
	if ferr != nil || !done || finalRec == nil || finalRec.Operation != nil {
		t.Fatalf("finalization did not complete after freeing space: done=%v err=%v rec=%+v", done, ferr, finalRec)
	}
}

// --- N1 (Operation == nil): Startup refuses & retries until record.json + runtime dir fsync succeeds ---

func TestRound2StartupRefusesAndRetriesWhenOpClearedRecordUnsynced(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	rec := makeAdoptedRecord(t, fx)

	dh, err := openDataDir(fx.paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dh.Close()

	var attempts atomic.Int32
	var started atomic.Int32
	child := newFakeChild(3001, "0.60.0", 18)
	// Exit the child cleanly right after open so runManagedServe terminates.
	origOpenErr := child.openErr
	_ = origOpenErr

	fx.paths.ExitOnRefusal = false
	fx.paths.DurabilityRetryInterval = 15 * time.Millisecond
	fx.paths.Engine = newFakeEngine()
	fx.paths.ChildStarter = &fakeStarter{startFn: func(rel *RecordedRelease, _ int64) (childHandle, error) {
		started.Add(1)
		go func() {
			time.Sleep(20 * time.Millisecond)
			child.exitCh <- childExit{Code: exitOK}
		}()
		return child, nil
	}}
	// Fail runtime dir fsync for the first 4 calls (covering first full retry cycle),
	// then succeed so the startup retry loop recovers and starts the child.
	fx.paths.SyncRecordDir = func(dir string) error {
		if attempts.Add(1) <= 4 {
			if started.Load() != 0 {
				t.Errorf("child started before startup durability was confirmed!")
			}
			return syscall.EIO
		}
		return fsyncDir(dir)
	}

	dec := &startDecision{
		mode:          config.ReleasesManaged,
		record:        rec,
		recordSummary: summarizeRecord(rec, nil),
		needsRecovery: false, // Operation is nil!
	}

	doneCh := make(chan int, 1)
	go func() {
		doneCh <- runManagedServe(fx.paths, fx.paths.ConfPath, []string{"serve"}, dec, dh, "0.60.0", false, newLogger(io.Discard), io.Discard)
	}()

	select {
	case code := <-doneCh:
		if code != exitOK {
			t.Fatalf("expected clean exit after durability retry succeeded, got code=%d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for startup durability retry loop to recover")
	}
	if attempts.Load() < 5 {
		t.Fatalf("expected startup durability retries before starting child, got attempts=%d", attempts.Load())
	}
	if started.Load() != 1 {
		t.Fatalf("expected child to start exactly once after durability confirmed, got started=%d", started.Load())
	}
}

// --- N2 (end-to-end launcher + real SQLite + real varlatch __upgrade-data) ---

func TestRound2LauncherPutBackSurvivesSQLiteCheckpointAndRetry(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real varlatch binary SQLite checkpoint test in -short mode")
	}
	vlBytes := buildRealVarlatchForTests(t)

	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), vlBytes)
	fx.paths.LauncherVersion = "0.1.0"
	rec := makeAdoptedRecord(t, fx)
	staged := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), vlBytes)
	ver61, err := verifyStagedReleaseDir(fx.paths, staged, "")
	if err != nil {
		t.Fatal(err)
	}
	defer ver61.Close()
	pub61, err := publishReleaseToRuntime(fx.paths, staged, ver61)
	if err != nil {
		t.Fatal(err)
	}

	// Build a real WAL-mode SQLite DB with uncommitted WAL frames in original/.
	origDir := filepath.Join(fx.paths.DataDir, "upgrades", "op-n2-sqlite", "original")
	if err := os.MkdirAll(origDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srcDB := filepath.Join(t.TempDir(), "varlatch.db")
	wdb, err := sql.Open("sqlite", srcDB)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA wal_autocheckpoint=0",
		"CREATE TABLE items (v TEXT)",
		"PRAGMA wal_checkpoint(TRUNCATE)",
		"INSERT INTO items VALUES ('from-wal-frame')",
	} {
		if _, err := wdb.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	for _, suffix := range []string{"", "-wal"} {
		b, err := os.ReadFile(srcDB + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(origDir, "varlatch.db"+suffix), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = wdb.Close()
	if err := os.WriteFile(filepath.Join(fx.paths.DataDir, "varlatch.db"), []byte("target-v2-db"), 0o600); err != nil {
		t.Fatal(err)
	}

	dh, err := openDataDir(fx.paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dh.Close()

	realEng := &realOpEngine{paths: fx.paths, confPath: fx.paths.ConfPath, dataDir: dh, log: newLogger(io.Discard)}
	origDBRel := filepath.Join("upgrades", "op-n2-sqlite", "original", "varlatch.db")
	origWALRel := filepath.Join("upgrades", "op-n2-sqlite", "original", "varlatch.db-wal")
	origDBHash, _, err := realEng.HashDataFile(origDBRel)
	if err != nil {
		t.Fatal(err)
	}
	origWALHash, _, err := realEng.HashDataFile(origWALRel)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	rec.Operation = &Operation{
		ID:              "op-n2-sqlite",
		Kind:            OpKindUpgrade,
		RequestID:       "req-n2",
		RequestSHA256:   sha256Hex([]byte("req-n2")),
		From:            "0.60.0",
		To:              "0.61.0",
		ToRelease:       pub61,
		ToSchemaVersion: 18,
		Class:           OpClassBounded,
		EngineJournalID: "op-n2-sqlite",
		Phase:           PhaseSwapped,
		StartedAt:       now,
		PhaseStartedAt:  now,
		SwapIntent:      true,
		DataSteps: []DataStepRecord{{
			Op:     "swap",
			Status: "intent",
			Inputs: map[string]string{
				origDBRel:  origDBHash,
				origWALRel: origWALHash,
			},
			StartedAt: now,
		}},
	}
	if err := writeRecordDurably(fx.paths.RuntimeDir, rec, "0.1.0", nil); err != nil {
		t.Fatal(err)
	}

	// On first recovery: when `from` starts held, simulate SQLite opening and
	// checkpointing the live database (as happens when varlatchd starts & stops),
	// then fail the undo-complete record write with ENOSPC so undo blocks!
	checkpointLive := func() {
		db, err := sql.Open("sqlite", filepath.Join(fx.paths.DataDir, "varlatch.db"))
		if err != nil {
			t.Errorf("opening live sqlite db: %v", err)
			return
		}
		defer db.Close()
		var v string
		if err := db.QueryRow("SELECT v FROM items").Scan(&v); err != nil || v != "from-wal-frame" {
			t.Errorf("live sqlite value=%q err=%v", v, err)
		}
		if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
			t.Errorf("checkpoint live sqlite db: %v", err)
		}
	}

	firstAttempt := true
	starter := &fakeStarter{startFn: func(rel *RecordedRelease, _ int64) (childHandle, error) {
		if firstAttempt {
			checkpointLive()
		}
		return newFakeChild(4001, rel.Version, 18), nil
	}}
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, realEng, &fakeSnapshotter{}, starter, nil, nil)
	m.beforeRecordWrite = func(r *Record) error {
		if firstAttempt && r.Operation == nil {
			return syscall.ENOSPC
		}
		return nil
	}

	_, _, err = m.RecoverAtStart(context.Background())
	if !errors.Is(err, errUndoBlocked) {
		t.Fatalf("expected first recovery to block on ENOSPC undo-complete write, got %v", err)
	}

	// Verify original/ hashes were NOT mutated by the live SQLite checkpoint!
	afterDBHash, _, err := realEng.HashDataFile(origDBRel)
	if err != nil || afterDBHash != origDBHash {
		t.Fatalf("original/varlatch.db hash changed after SQLite checkpoint on live DB! before=%s after=%s err=%v", origDBHash, afterDBHash, err)
	}
	afterWALHash, _, err := realEng.HashDataFile(origWALRel)
	if err != nil || afterWALHash != origWALHash {
		t.Fatalf("original/varlatch.db-wal hash changed after SQLite checkpoint on live DB! before=%s after=%s err=%v", origWALHash, afterWALHash, err)
	}

	// Second recovery (after freeing runtime space) MUST succeed instead of
	// blocking permanently on a hash mismatch!
	firstAttempt = false
	m.beforeRecordWrite = nil
	child, afterRec, err := m.RecoverAtStart(context.Background())
	if err != nil || child == nil || afterRec.Operation != nil || afterRec.Current.Version != "0.60.0" {
		t.Fatalf("second recovery after SQLite checkpoint failed: child=%v rec=%+v err=%v", child, afterRec, err)
	}
}

// --- N5: Startup recovery ending in errNoChild exits with exitFail (never waits forever in refusal) ---

func TestRound2StartupRecoveryErrNoChildExitsInsteadOfWaitingRefused(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	rec := makeAdoptedRecord(t, fx)
	staged := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))
	ver61, err := verifyStagedReleaseDir(fx.paths, staged, "")
	if err != nil {
		t.Fatal(err)
	}
	defer ver61.Close()
	pub61, err := publishReleaseToRuntime(fx.paths, staged, ver61)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	rec.Operation = &Operation{
		ID:              "op-r2-n5",
		Kind:            OpKindUpgrade,
		RequestID:       "req-r2-n5",
		RequestSHA256:   sha256Hex([]byte("req-r2-n5")),
		From:            "0.60.0",
		To:              "0.61.0",
		ToRelease:       pub61,
		ToSchemaVersion: 18,
		Class:           OpClassBounded,
		EngineJournalID: "op-r2-n5",
		Phase:           PhaseStopped,
		StartedAt:       now,
		PhaseStartedAt:  now,
		SwapIntent:      false,
	}
	if err := writeRecordDurably(fx.paths.RuntimeDir, rec, "0.1.0", nil); err != nil {
		t.Fatal(err)
	}

	dh, err := openDataDir(fx.paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dh.Close()

	// Undo completes durably, then `from.Open()` fails with EPIPE -> errNoChild!
	from := newFakeChild(5001, "0.60.0", 18)
	from.openErr = syscall.EPIPE
	fx.paths.ExitOnRefusal = false // CRITICAL: production default! Must NOT hang in waitRefused!
	fx.paths.Engine = newFakeEngine()
	fx.paths.ChildStarter = &fakeStarter{startFn: func(*RecordedRelease, int64) (childHandle, error) {
		return from, nil
	}}

	dec := &startDecision{
		mode:          config.ReleasesManaged,
		record:        rec,
		recordSummary: summarizeRecord(rec, nil),
		needsRecovery: true,
	}

	doneCh := make(chan int, 1)
	go func() {
		doneCh <- runManagedServe(fx.paths, fx.paths.ConfPath, []string{"serve"}, dec, dh, "0.60.0", false, newLogger(io.Discard), io.Discard)
	}()

	select {
	case code := <-doneCh:
		if code != exitFail {
			t.Fatalf("expected exitFail (%d) on startup errNoChild, got %d", exitFail, code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("startup recovery errNoChild hung in waitRefused instead of exiting with exitFail")
	}

	// Verify completed undo record was preserved on disk so next container start serves 0.60.0.
	diskRec, rerr := readRecord(fx.paths.RuntimeDir, "0.1.0")
	if rerr != nil || diskRec == nil || diskRec.Operation != nil || diskRec.LastOperation == nil || diskRec.LastOperation.Outcome != "undone" {
		t.Fatalf("completed undo record not preserved on disk: rec=%+v rerr=%v", diskRec, rerr)
	}
}
