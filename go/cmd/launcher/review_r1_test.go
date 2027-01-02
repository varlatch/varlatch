// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/server/config"
)

// --- S1: Post-rename directory fsync failure (uncertain durability) ---

func TestS1CommitPostRenameFsyncFailureUncertainNeverUndoes(t *testing.T) {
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
		OperationID: "s1-uncertain", RequestID: "req-s1-unc", RequestSHA256: sha256Hex([]byte("req-s1-unc")), ReleaseDir: staged,
	})
	if !errors.Is(err, errDurabilityUncertain) {
		t.Fatalf("expected errDurabilityUncertain, got err=%v", err)
	}
	if child != nil {
		t.Fatalf("must return nil child when commit durability is uncertain")
	}
	if !to.stopped {
		t.Fatalf("held target child MUST be stopped when commit durability is uncertain")
	}
	if to.opened || from.opened {
		t.Fatalf("neither release may be opened while commit durability is uncertain (to.opened=%v from.opened=%v)", to.opened, from.opened)
	}
	if slices.Contains(eng.opNames(), "put-back") {
		t.Fatalf("MUST NOT run put-back/undo while commit durability is uncertain (ops=%v)", eng.opNames())
	}
	rep := hs.current()
	if rep.Healthy || rep.State != "blocked" || rep.Refusal == nil || rep.Refusal.Code != "durability-uncertain" {
		t.Fatalf("unexpected health report on uncertain durability: %+v", rep)
	}
}

func TestS1CommitPostRenameFsyncRetryFollowsCommitted(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	makeAdoptedRecord(t, fx)
	staged := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))

	eng := newFakeEngine()
	var startedTo []*fakeChild
	starter := &fakeStarter{startFn: func(rel *RecordedRelease, _ int64) (childHandle, error) {
		fc := newFakeChild(2000+len(startedTo), rel.Version, 18)
		if rel.Version == "0.61.0" {
			startedTo = append(startedTo, fc)
		}
		return fc, nil
	}}

	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", nil, eng, &fakeSnapshotter{}, starter, nil, nil)
	m.durabilityRetryBackoff = time.Millisecond

	// Fail dir fsync ONCE right after commit rename; retry succeeds.
	failOnce := false
	failedAlready := false
	m.beforeRecordWrite = func(rec *Record) error {
		if rec.Operation != nil && rec.Operation.Phase == PhaseCommitted && !failedAlready {
			failOnce = true
		}
		return nil
	}
	m.syncRecordDir = func(dir string) error {
		if failOnce {
			failOnce = false
			failedAlready = true
			return syscall.EIO
		}
		return fsyncDir(dir)
	}

	child, rec, err := m.RunUpgrade(context.Background(), newFakeChild(100, "0.60.0", 18), StartUpgradeRequest{
		OperationID: "s1-retry", RequestID: "req-s1-retry", RequestSHA256: sha256Hex([]byte("req-s1-retry")), ReleaseDir: staged,
	})
	if err != nil {
		t.Fatalf("expected retry to follow committed record forward, got err=%v", err)
	}
	if child == nil || rec == nil || rec.Current.Version != "0.61.0" || rec.Operation != nil {
		t.Fatalf("expected committed 0.61.0 serving after fsync retry: child=%v rec=%+v", child, rec)
	}
	if len(startedTo) != 2 || !startedTo[0].stopped || startedTo[0].opened || !startedTo[1].opened {
		t.Fatalf("expected first held child stopped without open, second committed child opened: %+v", startedTo)
	}
	if slices.Contains(eng.opNames(), "put-back") {
		t.Fatalf("must not run put-back when disk record durably shows committed: ops=%v", eng.opNames())
	}
}

func TestS1SwapIntentPostRenameFsyncRetryRespectsSwapIntent(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	makeAdoptedRecord(t, fx)
	staged := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))

	eng := newFakeEngine()
	starter := &fakeStarter{}
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", nil, eng, &fakeSnapshotter{}, starter, nil, nil)
	m.durabilityRetryBackoff = time.Millisecond

	// Fail dir fsync ONCE right after swap-intent rename; retry succeeds and
	// must read SwapIntent=true from disk and run put-back (not skip put-back).
	failOnce := false
	failedAlready := false
	m.beforeRecordWrite = func(rec *Record) error {
		if rec.Operation != nil && rec.Operation.Phase == PhaseSwapIntent && !failedAlready {
			failOnce = true
		}
		return nil
	}
	m.syncRecordDir = func(dir string) error {
		if failOnce {
			failOnce = false
			failedAlready = true
			return syscall.EIO
		}
		return fsyncDir(dir)
	}

	child, rec, err := m.RunUpgrade(context.Background(), newFakeChild(100, "0.60.0", 18), StartUpgradeRequest{
		OperationID: "s1-swapintent", RequestID: "req-s1-si", RequestSHA256: sha256Hex([]byte("req-s1-si")), ReleaseDir: staged,
	})
	if err == nil {
		t.Fatalf("expected upgrade to fail and undo after swap-intent fsync failure")
	}
	if child == nil || rec.Current.Version != "0.60.0" {
		t.Fatalf("expected 0.60.0 serving after undo, got child=%v rec=%+v", child, rec)
	}
	if !slices.Contains(eng.opNames(), "put-back") {
		t.Fatalf("expected put-back because swap-intent landed on disk before fsync failure; ops=%v", eng.opNames())
	}
}

// --- S2, S3, S10, S11: Ported Sol repro tests ---

func TestReviewRecoveryFaults(t *testing.T) {
	for _, name := range []string{"undo-open", "undo-write", "commit-clear", "offline-gate-restart"} {
		t.Run(name, func(t *testing.T) {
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

			from := newFakeChild(1001, "0.60.0", 18)
			to := newFakeChild(1002, "0.61.0", 18)
			eng := newFakeEngine()
			starter := &fakeStarter{startFn: func(rel *RecordedRelease, _ int64) (childHandle, error) {
				if rel.Version == to.version {
					return to, nil
				}
				return from, nil
			}}
			m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, &fakeSnapshotter{}, starter, hs, nil)
			ctx := context.Background()
			switch name {
			case "undo-open":
				to.readyErr = errors.New("unhealthy target")
				from.openErr = syscall.EPIPE
			case "undo-write":
				to.readyErr = errors.New("unhealthy target")
				m.beforeRecordWrite = func(rec *Record) error {
					if rec.Operation != nil && (rec.Operation.Phase == PhaseUndoing || rec.Operation.Phase == PhaseUndoBlocked) {
						return syscall.ENOSPC
					}
					return nil
				}
			case "commit-clear":
				m.beforeRecordWrite = func(rec *Record) error {
					if rec.Operation == nil {
						return syscall.ENOSPC
					}
					return nil
				}
			case "offline-gate-restart":
				eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
					if eng.gateErr != nil {
						return schemaStatusReport{}, eng.gateErr
					}
					return newFakeEngine().SchemaStatus(ctx, rel, "")
				}
				m.beforeRecordWrite = func(rec *Record) error {
					if rec.Operation != nil && rec.Operation.Phase == PhaseStopped {
						eng.gateErr = errors.New("maintenance became active")
					}
					return nil
				}
				m.paths.CrashHook = func(point string) bool { return point == "undoing" }
			}
			child, rec, err := m.RunUpgrade(ctx, newFakeChild(100, from.version, 18), StartUpgradeRequest{
				OperationID: "review", RequestID: "req-review", RequestSHA256: sha256Hex([]byte("req-review")), ReleaseDir: staged,
			})
			switch name {
			case "undo-open":
				// S3: must return errNoChild (not an ordinary error returning nil child to serving loop),
				// preserve the completed undo record, and stop fromChild.
				if !errors.Is(err, errNoChild) {
					t.Fatalf("expected errNoChild on undo open failure, got err=%v", err)
				}
				if child != nil || !from.stopped {
					t.Fatalf("expected nil child and stopped fromChild, got child=%v stopped=%v", child, from.stopped)
				}
				diskRec, rerr := readRecord(fx.paths.RuntimeDir, "0.1.0")
				if rerr != nil || diskRec.Operation != nil || diskRec.LastOperation == nil || diskRec.LastOperation.Outcome != "undone" {
					t.Fatalf("completed undo record must be preserved on disk: rec=%+v rerr=%v", diskRec, rerr)
				}
			case "undo-write":
				// S2: failed held target MUST be stopped even when undoing & undo-blocked writes fail ENOSPC.
				if !to.stopped {
					t.Fatalf("held target was left running: child=%v err=%v", child, err)
				}
				if !errors.Is(err, errUndoBlocked) {
					t.Fatalf("expected errUndoBlocked, got %v", err)
				}
				if slices.Contains(eng.opNames(), "put-back") {
					t.Fatalf("put-back must remain gated on durable record write; ops=%v", eng.opNames())
				}
				rep := hs.current()
				if rep.Healthy || rep.State != "blocked" || rep.Operation == nil || !rep.Operation.Blocked || rep.Child.State != "none" {
					t.Fatalf("health/status must report undo-blocked in memory with no child: %+v", rep)
				}
			case "commit-clear":
				// S11: must NOT report success while rec.Operation stays committed;
				// must show finalization pending and succeed when retried.
				if !errors.Is(err, errFinalizationPending) {
					t.Fatalf("expected errFinalizationPending when commit clear fails, got err=%v rec.Operation=%+v", err, rec.Operation)
				}
				if child == nil || rec.Operation == nil || rec.Operation.Phase != PhaseCommitted {
					t.Fatalf("expected serving child with committed op still pending: child=%v op=%+v", child, rec.Operation)
				}
				rep := hs.current()
				if rep.Operation == nil || !rep.Operation.FinalizationPending || rep.State != "finalization-pending" {
					t.Fatalf("health/status must show finalization pending: %+v", rep)
				}
				var txt bytes.Buffer
				writeStatusText(&txt, rep, "live")
				if !strings.Contains(txt.String(), "FINALIZATION PENDING") {
					t.Fatalf("status text must mention FINALIZATION PENDING, got:\n%s", txt.String())
				}
				// Now free disk space and retry finalization.
				m.beforeRecordWrite = nil
				finalRec, done, ferr := m.RetryFinalization(ctx, child, nil)
				if ferr != nil || !done || finalRec.Operation != nil {
					t.Fatalf("RetryFinalization failed: done=%v err=%v op=%+v", done, ferr, finalRec.Operation)
				}
				afterRep := hs.current()
				if afterRep.Operation != nil || afterRep.State != "serving" || !afterRep.Healthy {
					t.Fatalf("expected normal serving status after finalization retry, got %+v", afterRep)
				}
			case "offline-gate-restart":
				// S10: crash after undoing persists UndoSkipUndone=true so restart does NOT add target to undone.
				if !errors.Is(err, errSimulatedCrash) {
					t.Fatalf("expected crash at undoing, got %v", err)
				}
				m.paths.CrashHook = nil
				_, after, err := m.RecoverAtStart(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if hasUndone(after, to.version) {
					t.Fatalf("offline gate refusal put %s in undone after restart: %v", to.version, after.Undone)
				}
			}
		})
	}
}

// --- S3: handleDevOpCall never returns nil child with exiting=false ---

func TestS3HandleDevOpCallRoutesUndoOpenFailureToExit(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	rec := makeAdoptedRecord(t, fx)
	staged := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))

	from := newFakeChild(1001, "0.60.0", 18)
	from.openErr = syscall.EPIPE
	to := newFakeChild(1002, "0.61.0", 18)
	to.readyErr = errors.New("unhealthy target")

	starter := &fakeStarter{startFn: func(rel *RecordedRelease, _ int64) (childHandle, error) {
		if rel.Version == "0.61.0" {
			return to, nil
		}
		return from, nil
	}}
	log := newLogger(io.Discard)
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", nil, newFakeEngine(), &fakeSnapshotter{}, starter, nil, log)
	replyCh := make(chan devOpResponse, 1)
	sigCh := make(chan os.Signal, 1)

	child, afterRec, _, exiting, code := handleDevOpCall(fx.paths, m, newFakeChild(100, "0.60.0", 18), rec, devOpCall{
		req:   devOpRequest{Kind: OpKindUpgrade, ReleaseDir: staged, Wait: true},
		reply: replyCh,
	}, sigCh, log, io.Discard)
	if !exiting || code != exitFail {
		t.Fatalf("expected controlled exit (exiting=true, code=%d), got exiting=%v code=%d child=%v", exitFail, exiting, code, child)
	}
	if child != nil {
		t.Fatalf("expected nil child on exit")
	}
	if afterRec == nil || afterRec.Operation != nil || afterRec.LastOperation == nil || afterRec.LastOperation.Outcome != "undone" {
		t.Fatalf("completed undo record must be kept: %+v", afterRec)
	}
}

// --- S4: Pinned recovery checks seed BEFORE starting any server ---

func TestS4PinnedRecoveryChecksSeedBeforeStartingServer(t *testing.T) {
	cases := []struct {
		name        string
		phase       OperationPhase
		swapIntent  bool
		seedVersion string
		wantCurrent string
		wantRefuse  bool
	}{
		{
			name:        "finish-forward mismatch starts nothing",
			phase:       PhaseCommitted,
			swapIntent:  true,
			seedVersion: "0.60.0", // seed is A, record.current is B (committed)
			wantCurrent: "0.61.0",
			wantRefuse:  true,
		},
		{
			name:        "undo mismatch starts nothing",
			phase:       PhaseSwapIntent,
			swapIntent:  true,
			seedVersion: "0.61.0", // seed is B, record.current is A (undo)
			wantCurrent: "0.60.0",
			wantRefuse:  true,
		},
		{
			name:        "finish-forward matching seed succeeds",
			phase:       PhaseCommitted,
			swapIntent:  true,
			seedVersion: "0.61.0",
			wantCurrent: "0.61.0",
			wantRefuse:  false,
		},
		{
			name:        "undo matching seed succeeds",
			phase:       PhaseSwapIntent,
			swapIntent:  true,
			seedVersion: "0.60.0",
			wantCurrent: "0.60.0",
			wantRefuse:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
			fx.paths.LauncherVersion = "0.1.0"
			rec := makeAdoptedRecord(t, fx)
			staged61 := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))
			ver61, err := verifyStagedReleaseDir(fx.paths, staged61, "")
			if err != nil {
				t.Fatal(err)
			}
			defer ver61.Close()
			pub61, err := publishReleaseToRuntime(fx.paths, staged61, ver61)
			if err != nil {
				t.Fatal(err)
			}

			now := time.Now().UTC().Format(time.RFC3339)
			origDBRel := filepath.Join("upgrades", "op-pin", "original", "varlatch.db")
			op := &Operation{
				ID:              "op-pin",
				Kind:            OpKindUpgrade,
				RequestID:       "req-pin",
				RequestSHA256:   sha256Hex([]byte("req-pin")),
				From:            "0.60.0",
				To:              "0.61.0",
				ToRelease:       pub61,
				ToSchemaVersion: 18,
				Class:           OpClassBounded,
				EngineJournalID: "op-pin",
				Phase:           tc.phase,
				StartedAt:       now,
				PhaseStartedAt:  now,
				SwapIntent:      tc.swapIntent,
				DataSteps: []DataStepRecord{{
					Op:        "swap",
					Status:    "intent",
					Inputs:    map[string]string{origDBRel: sha256Hex([]byte("hash:" + origDBRel))},
					StartedAt: now,
				}},
			}
			if tc.phase == PhaseCommitted {
				prev := *rec.Current
				rec.Previous = &prev
				rec.Current = pub61
			}
			rec.Operation = op
			if err := writeRecordDurably(fx.paths.RuntimeDir, rec, "0.1.0", nil); err != nil {
				t.Fatal(err)
			}

			// Build the pinned seed matching tc.seedVersion.
			var pinnedSeed *verifiedSeed
			if tc.seedVersion == "0.60.0" {
				pinnedSeed, err = verifySeed(fx.paths, "")
				if err != nil {
					t.Fatal(err)
				}
			} else {
				pinnedSeed = ver61
			}

			eng := newFakeEngine()
			starter := &fakeStarter{}
			m := newOpMachine(fx.paths, fx.paths.ConfPath, tc.seedVersion, nil, eng, &fakeSnapshotter{}, starter, nil, nil)
			m.pinnedMode = true
			m.pinnedSeed = pinnedSeed

			child, after, rerr := m.RecoverAtStart(context.Background())
			if tc.wantRefuse {
				var pinErr *pinnedSeedMismatchError
				if !errors.As(rerr, &pinErr) {
					t.Fatalf("expected pinnedSeedMismatchError, got err=%v", rerr)
				}
				if child != nil || len(starter.started) != 0 {
					t.Fatalf("pinned mismatch MUST start NO server (child=%v started=%v)", child, starter.started)
				}
				if len(eng.opNames()) != 0 {
					t.Fatalf("pinned mismatch must not mutate data volume (ops=%v)", eng.opNames())
				}
				// Also verify evaluateStart refuses with pinned-seed-mismatch when seed doesn't match.
				if tc.seedVersion == "0.60.0" {
					if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = pinned\n"), 0o644); err != nil {
						t.Fatal(err)
					}
					fx.paths.ProbeLandlock = func(sandboxPolicy) launcherchan.SandboxStatus {
						return launcherchan.SandboxStatus{Available: true, ABI: 3, Required: true}
					}
					fx.paths.CheckRuntimeVolume = func(string, string) launcherchan.RuntimeStatus {
						return launcherchan.RuntimeStatus{Mounted: true, Separate: true, Writable: true, Executable: true}
					}
					dec := evaluateStart(fx.paths, fx.paths.ConfPath, nil, newLogger(io.Discard))
					if dec.refusal == nil || dec.refusal.Code != "pinned-seed-mismatch" {
						t.Fatalf("evaluateStart expected pinned-seed-mismatch refusal, got %+v", dec.refusal)
					}
					if dec.mode != config.ReleasesPinned {
						t.Fatalf("mode = %s, want pinned", dec.mode)
					}
				}
				return
			}
			if rerr != nil {
				t.Fatalf("expected matching pinned recovery to succeed, got %v", rerr)
			}
			if child == nil || after.Current.Version != tc.wantCurrent || after.Operation != nil {
				t.Fatalf("unexpected recovery result: child=%v rec=%+v", child, after)
			}
		})
	}
}

// --- S5: Runtime-volume dev-op request file boundary & openat2 release verification ---

func TestS5DevOpFileTriggerAndSymlinkRejection(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	makeAdoptedRecord(t, fx)

	// 1. Symlinked release directory inside RuntimeDir is rejected by openat2(RESOLVE_NO_SYMLINKS).
	outside := t.TempDir()
	outsideRel := makeStagedReleaseDir(t, outside, "escape-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))
	linkInside := filepath.Join(fx.paths.RuntimeDir, "staged-link")
	if err := os.Symlink(outsideRel, linkInside); err != nil {
		t.Fatal(err)
	}
	if ver, err := verifyStagedReleaseDir(fx.paths, linkInside, ""); err == nil {
		ver.Close()
		t.Fatalf("verifyStagedReleaseDir must reject symlinked staged dir")
	}

	// 2. Symlinked binary inside a real staged directory is rejected by openat2.
	stagedReal := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-sym-bin", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))
	if err := os.Remove(filepath.Join(stagedReal, "varlatchd")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outsideRel, "varlatchd"), filepath.Join(stagedReal, "varlatchd")); err != nil {
		t.Fatal(err)
	}
	if ver, err := verifyStagedReleaseDir(fx.paths, stagedReal, ""); err == nil {
		ver.Close()
		t.Fatalf("verifyStagedReleaseDir must reject symlinked binary inside staged dir")
	}

	// 3. File-based dev-op watcher accepts request file from unsandboxed CLI and replies.
	calls, closeWatcher, err := startDevOpWatcher(fx.paths, newLogger(io.Discard))
	if err != nil {
		t.Fatalf("startDevOpWatcher: %v", err)
	}
	defer closeWatcher()

	go func() {
		call := <-calls
		call.reply <- devOpResponse{OK: true, OperationID: "op-dev-file", Outcome: "committed", Current: "0.61.0"}
	}()

	var out, errOut bytes.Buffer
	code := runDevOp(fx.paths, []string{"rollback"}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("runDevOp rollback exited %d (stdout=%s stderr=%s)", code, out.String(), errOut.String())
	}
	var resp devOpResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil || !resp.OK || resp.OperationID != "op-dev-file" {
		t.Fatalf("unexpected dev-op response: %q err=%v", out.String(), err)
	}

	// 4. Prove the Landlocked child CANNOT write to <runtimeDir>/dev-op/ (operator boundary).
	if st := probeLandlock(fx.paths.sandboxPolicy(true)); st.Available && st.ABI >= requiredLandlockABI {
		shBin, lookErr := os.Open("/bin/sh")
		if lookErr == nil {
			defer shBin.Close()
			target := filepath.Join(fx.paths.RuntimeDir, devOpDirName, "daemon-spoof.req.json")
			_, _, exitCode, rerr := runSandboxedCommand(
				context.Background(),
				fx.paths,
				shBin,
				[]string{"/bin/sh", "-c", "echo '{}' > " + target},
				os.Environ(),
				fx.paths.sandboxPolicy(true),
				4096,
			)
			if rerr == nil && exitCode == 0 {
				t.Fatalf("Landlocked child succeeded in writing %s; operator boundary broken!", target)
			}
			if _, stErr := os.Lstat(target); !os.IsNotExist(stErr) {
				t.Fatalf("Landlocked child created %s!", target)
			}
		}
	}
}

// --- S6: Put-back original hash verification & engine symlink rejection ---

func TestS6PutBackOriginalHashMismatchBlocksWithoutTouchingLive(t *testing.T) {
	cases := []struct {
		name           string
		recordedWAL    bool
		tamperDB       bool
		tamperWAL      bool
		dropWAL        bool
		plantExtraWAL  bool
		symlinkOrigDB  bool
		wantErrContain string
	}{
		{
			name:           "tampered original db",
			recordedWAL:    true,
			tamperDB:       true,
			wantErrContain: "SHA-256 mismatch",
		},
		{
			name:           "tampered original wal",
			recordedWAL:    true,
			tamperWAL:      true,
			wantErrContain: "original WAL",
		},
		{
			name:           "missing expected original wal",
			recordedWAL:    true,
			dropWAL:        true,
			wantErrContain: "expected original WAL",
		},
		{
			name:           "unexpected original wal planted",
			recordedWAL:    false,
			plantExtraWAL:  true,
			wantErrContain: "unexpected original WAL",
		},
		{
			name:           "symlinked original db",
			recordedWAL:    false,
			symlinkOrigDB:  true,
			wantErrContain: "verifying",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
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

			// Create live DB + upgrades/op-s6/original/ on the real DataDir.
			liveBytes := []byte("live-v2-database-must-not-be-touched")
			liveWALBytes := []byte("live-v2-wal-must-not-be-touched")
			if err := os.WriteFile(filepath.Join(fx.paths.DataDir, "varlatch.db"), liveBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fx.paths.DataDir, "varlatch.db-wal"), liveWALBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			origDir := filepath.Join(fx.paths.DataDir, "upgrades", "op-s6", "original")
			if err := os.MkdirAll(origDir, 0o700); err != nil {
				t.Fatal(err)
			}
			origDBBytes := []byte("original-v1-db")
			origWALBytes := []byte("original-v1-wal")
			origDBPath := filepath.Join(origDir, "varlatch.db")
			origWALPath := filepath.Join(origDir, "varlatch.db-wal")

			origDBRel := filepath.Join("upgrades", "op-s6", "original", "varlatch.db")
			origWALRel := filepath.Join("upgrades", "op-s6", "original", "varlatch.db-wal")
			swapInputs := map[string]string{
				origDBRel: sha256Hex(origDBBytes),
			}
			if tc.recordedWAL {
				swapInputs[origWALRel] = sha256Hex(origWALBytes)
			}

			switch {
			case tc.symlinkOrigDB:
				outside := filepath.Join(t.TempDir(), "elsewhere.db")
				_ = os.WriteFile(outside, origDBBytes, 0o600)
				_ = os.Symlink(outside, origDBPath)
			case tc.tamperDB:
				_ = os.WriteFile(origDBPath, []byte("TAMPERED-DB"), 0o600)
			default:
				_ = os.WriteFile(origDBPath, origDBBytes, 0o600)
			}
			if tc.recordedWAL && !tc.dropWAL {
				if tc.tamperWAL {
					_ = os.WriteFile(origWALPath, []byte("TAMPERED-WAL"), 0o600)
				} else {
					_ = os.WriteFile(origWALPath, origWALBytes, 0o600)
				}
			}
			if tc.plantExtraWAL {
				_ = os.WriteFile(origWALPath, []byte("UNEXPECTED-WAL"), 0o600)
			}

			now := time.Now().UTC().Format(time.RFC3339)
			rec.Operation = &Operation{
				ID:              "op-s6",
				Kind:            OpKindUpgrade,
				RequestID:       "req-s6",
				RequestSHA256:   sha256Hex([]byte("req-s6")),
				From:            "0.60.0",
				To:              "0.61.0",
				ToRelease:       pub61,
				ToSchemaVersion: 18,
				Class:           OpClassBounded,
				EngineJournalID: "op-s6",
				Phase:           PhaseSwapped,
				StartedAt:       now,
				PhaseStartedAt:  now,
				SwapIntent:      true,
				DataSteps: []DataStepRecord{{
					Op:        "swap",
					Status:    "intent",
					Inputs:    swapInputs,
					StartedAt: now,
				}},
			}
			if err := writeRecordDurably(fx.paths.RuntimeDir, rec, "0.1.0", nil); err != nil {
				t.Fatal(err)
			}

			dh, err := openDataDir(fx.paths.DataDir)
			if err != nil {
				t.Fatal(err)
			}
			defer dh.Close()

			// Wrap real hostile-path HashDataFile with a fakeEngine that fails
			// immediately if put-back is ever invoked.
			realEng := &realOpEngine{paths: fx.paths, dataDir: dh}
			eng := newFakeEngine()
			eng.hashFileFn = realEng.HashDataFile
			putBackCalled := false
			eng.dataOpFn = func(req dataOpRequest) (dataOpResult, error) {
				if req.Op == "put-back" {
					putBackCalled = true
				}
				return dataOpResult{}, nil
			}
			starter := &fakeStarter{}
			m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, &fakeSnapshotter{}, starter, nil, nil)

			child, blockedRec, rerr := m.RecoverAtStart(context.Background())
			if !errors.Is(rerr, errUndoBlocked) {
				t.Fatalf("expected errUndoBlocked, got %v", rerr)
			}
			if !strings.Contains(rerr.Error(), tc.wantErrContain) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErrContain, rerr.Error())
			}
			if child != nil || len(starter.started) != 0 {
				t.Fatalf("blocked undo must start no child")
			}
			if putBackCalled {
				t.Fatalf("put-back MUST NOT be invoked when original hashes fail verification")
			}
			if blockedRec.Operation == nil || blockedRec.Operation.Phase != PhaseUndoBlocked {
				t.Fatalf("expected PhaseUndoBlocked in record, got %+v", blockedRec.Operation)
			}
			// Verify live DB and WAL were untouched.
			gotLive, _ := os.ReadFile(filepath.Join(fx.paths.DataDir, "varlatch.db"))
			gotLiveWAL, _ := os.ReadFile(filepath.Join(fx.paths.DataDir, "varlatch.db-wal"))
			if !bytes.Equal(gotLive, liveBytes) || !bytes.Equal(gotLiveWAL, liveWALBytes) {
				t.Fatalf("live pair was modified despite hash mismatch!")
			}
		})
	}
}

// --- S7: Real migration.json shape (`history[].phase == "switched"`) ---

func TestReviewExpiredMigrationWindow(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	dh, err := openDataDir(fx.paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dh.Close()
	engine := &realOpEngine{paths: fx.paths, dataDir: dh}

	// 1. Expired window (>30 days after switched).
	journal := []byte(`{"format":1,"id":"migration-review","phase":"open","history":[{"phase":"switched","at":"2026-10-01T10:00:00Z"},{"phase":"open","at":"2026-10-01T10:00:01Z"}]}`)
	if err := os.WriteFile(filepath.Join(fx.paths.DataDir, "migration.json"), journal, 0o600); err != nil {
		t.Fatal(err)
	}
	irreversible, err := engine.CheckMigrationWindowEnded(true, time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))
	if err != nil || irreversible {
		t.Fatalf("expired migration window: irreversible=%v, err=%v", irreversible, err)
	}

	// 2. Active window (within 30 days of switched, RFC3339Nano).
	activeJournal := []byte(`{"format":1,"id":"migration-review","phase":"open","history":[{"phase":"switched","at":"2026-11-20T10:00:00.123456Z"},{"phase":"open","at":"2026-11-20T10:00:01Z"}]}`)
	if err := os.WriteFile(filepath.Join(fx.paths.DataDir, "migration.json"), activeJournal, 0o600); err != nil {
		t.Fatal(err)
	}
	irreversible, err = engine.CheckMigrationWindowEnded(true, time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))
	if err != nil || !irreversible {
		t.Fatalf("active migration window should be irreversible: irreversible=%v, err=%v", irreversible, err)
	}

	// 3. Window already ended by an earlier upgrade -> not irreversible.
	endedJournal := []byte(`{"format":1,"id":"migration-review","phase":"open","windowEnded":{"release":"0.60.0","at":"2026-11-21T00:00:00Z"},"history":[{"phase":"switched","at":"2026-11-20T10:00:00Z"}]}`)
	if err := os.WriteFile(filepath.Join(fx.paths.DataDir, "migration.json"), endedJournal, 0o600); err != nil {
		t.Fatal(err)
	}
	irreversible, err = engine.CheckMigrationWindowEnded(true, time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))
	if err != nil || irreversible {
		t.Fatalf("already-ended window should not be irreversible: irreversible=%v, err=%v", irreversible, err)
	}

	// 4. Missing switched step in open journal -> fail closed with error.
	noSwitchJournal := []byte(`{"format":1,"id":"migration-review","phase":"open","history":[{"phase":"open","at":"2026-11-20T10:00:01Z"}]}`)
	if err := os.WriteFile(filepath.Join(fx.paths.DataDir, "migration.json"), noSwitchJournal, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.CheckMigrationWindowEnded(true, time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatalf("expected error when open migration journal lacks switched timestamp")
	}
}

// --- S8: Rollback refusal preserves committed pair's snapshot across failed attempts ---

func TestReviewRollbackSnapshotAfterRefusal(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	makeAdoptedRecord(t, fx)
	staged := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))
	eng := newFakeEngine()
	ctx := context.Background()
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", nil, eng, &fakeSnapshotter{}, &fakeStarter{}, nil, nil)
	child, rec, err := m.RunUpgrade(ctx, newFakeChild(100, "0.60.0", 18), StartUpgradeRequest{
		OperationID: "review", RequestID: "req-review", RequestSHA256: sha256Hex([]byte("req-review")), ReleaseDir: staged,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.PreviousSnapshot == nil || rec.PreviousSnapshot.ArchiveID != "arc-test-001" || rec.PreviousSnapshot.OperationID != "review" {
		t.Fatalf("expected PreviousSnapshot stored with committed pair, got %+v", rec.PreviousSnapshot)
	}
	child, _, err = m.RunUpgrade(ctx, child, StartUpgradeRequest{
		OperationID: "review-retry", RequestID: "req-retry", RequestSHA256: sha256Hex([]byte("req-retry")), ReleaseDir: staged,
	})
	if err == nil {
		t.Fatal("expected same-release upgrade refusal")
	}
	eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
		st, _ := newFakeEngine().SchemaStatus(ctx, rel, "")
		st.Opens = rel.Version != "0.60.0"
		return st, nil
	}
	_, _, err = m.RunRollback(ctx, child, StartRollbackRequest{
		OperationID: "review-rollback", RequestID: "req-rollback", RequestSHA256: sha256Hex([]byte("req-rollback")),
	})
	if err == nil || !strings.Contains(err.Error(), "arc-test-001") {
		t.Fatalf("refusal lost last committed upgrade's snapshot: %v", err)
	}
}

// --- S9: SIGTERM during preflight shuts down launcher cleanly ---

type cancellingReviewEngine struct{ *fakeEngine }

func (e cancellingReviewEngine) SchemaStatus(ctx context.Context, _ *RecordedRelease, _ string) (schemaStatusReport, error) {
	<-ctx.Done()
	return schemaStatusReport{}, ctx.Err()
}

func TestReviewStopDuringPreflight(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	rec := makeAdoptedRecord(t, fx)
	staged := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))
	log := newLogger(io.Discard)
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", nil, cancellingReviewEngine{newFakeEngine()}, &fakeSnapshotter{}, &fakeStarter{}, nil, log)
	sigCh := make(chan os.Signal, 1)
	sigCh <- syscall.SIGTERM
	serving := newFakeChild(100, "0.60.0", 18)
	child, _, _, exiting, code := handleDevOpCall(fx.paths, m, serving, rec, devOpCall{
		req:   devOpRequest{Kind: OpKindUpgrade, ReleaseDir: staged, Wait: true},
		reply: make(chan devOpResponse, 1),
	}, sigCh, log, io.Discard)
	if !exiting || code != exitOK {
		t.Fatalf("SIGTERM was consumed during preflight and launcher returned to serving loop: child=%v exiting=%v code=%d", child != nil, exiting, code)
	}
	if !serving.stopped {
		t.Fatalf("serving child must be stopped on SIGTERM during preflight")
	}
}
