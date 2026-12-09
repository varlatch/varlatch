// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

func setAcceptEnv(p *Paths, val string) {
	prev := p.Env
	p.Env = func(k string) string {
		if k == envReleasesAccept {
			return val
		}
		if prev != nil {
			return prev(k)
		}
		return ""
	}
}

// writeMatchingConfirmAsync polls hs.current() until the active operation
// enters PhaseAwaitingApproval, then writes a matching confirm.json.
func writeMatchingConfirmAsync(t *testing.T, dataDir string, hs *healthServer, now time.Time) <-chan struct{} {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			rep := hs.current()
			if rep.Operation != nil && rep.Operation.Phase == string(PhaseAwaitingApproval) {
				cm := upgraderequest.NewConfirmMarker(
					rep.Operation.RequestID,
					rep.Operation.ID,
					rep.Operation.From,
					rep.Operation.To,
					rep.Operation.FromDigest,
					rep.Operation.ToDigest,
					l3aTestIdentity,
					now,
				)
				_ = upgraderequest.WriteConfirmMarker(dataDir, cm)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	return done
}

func TestL4ClassificationCases(t *testing.T) {
	rev := release.LastTypeScriptRelease

	t.Run("normal_next_release_is_bounded", func(t *testing.T) {
		m, err := release.NewManifest("0.61.0", release.Declaration{
			SchemaVersion:  18,
			CompatibleFrom: 18,
			RollbackSafe:   true,
			Previous:       &release.Previous{Version: "0.60.0", SchemaVersion: 18},
			ReversibleTo:   &rev,
		})
		if err != nil {
			t.Fatal(err)
		}
		cls, reasons, err := classifyUpgradeStep("0.60.0", 18, m, false, "", "0.60.0-0", "0.60.0-0")
		if err != nil {
			t.Fatal(err)
		}
		if cls != OpClassBounded || len(reasons) != 0 {
			t.Fatalf("got (%s, %v), want bounded", cls, reasons)
		}
	})

	t.Run("endsRollbackWindow_without_open_window_stays_bounded", func(t *testing.T) {
		m, err := release.NewManifest("0.61.0", release.Declaration{
			SchemaVersion:      18,
			CompatibleFrom:     18,
			RollbackSafe:       true,
			Previous:           &release.Previous{Version: "0.60.0", SchemaVersion: 18},
			EndsRollbackWindow: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		cls, reasons, err := classifyUpgradeStep("0.60.0", 18, m, false, "", "0.60.0-0", "0.60.0-0")
		if err != nil {
			t.Fatal(err)
		}
		if cls != OpClassBounded || len(reasons) != 0 {
			t.Fatalf("got (%s, %v), want bounded when no migration window is open", cls, reasons)
		}
	})

	t.Run("not_declared_for_installed_is_irreversible", func(t *testing.T) {
		m, err := release.NewManifest("0.61.0", release.Declaration{
			SchemaVersion:      19,
			CompatibleFrom:     19,
			RollbackSafe:       false,
			Previous:           &release.Previous{Version: "0.60.0", SchemaVersion: 18},
			EndsRollbackWindow: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		cls, reasons, err := classifyUpgradeStep("0.60.0", 18, m, false, "", "0.60.0-0", "0.60.0-0")
		if err != nil {
			t.Fatal(err)
		}
		if cls != OpClassIrreversible || len(reasons) == 0 || !strings.Contains(reasons[0], "rollback-safe") {
			t.Fatalf("got (%s, %v), want irreversible not rollback-safe", cls, reasons)
		}
	})

	t.Run("not_safe_for_installed_schema_is_irreversible", func(t *testing.T) {
		m, err := release.NewManifest("0.61.0", release.Declaration{
			SchemaVersion:      19,
			CompatibleFrom:     19,
			RollbackSafe:       true,
			Previous:           &release.Previous{Version: "0.60.0", SchemaVersion: 19},
			EndsRollbackWindow: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		cls, reasons, err := classifyUpgradeStep("0.60.0", 18, m, false, "", "0.60.0-0", "0.60.0-0")
		if err != nil {
			t.Fatal(err)
		}
		if cls != OpClassIrreversible || len(reasons) == 0 || !strings.Contains(reasons[0], "compatibleFrom") {
			t.Fatalf("got (%s, %v), want irreversible compatibleFrom mismatch", cls, reasons)
		}
	})

	t.Run("endsRollbackWindow_while_migration_window_open_is_irreversible", func(t *testing.T) {
		m, err := release.NewManifest("0.61.0", release.Declaration{
			SchemaVersion:      18,
			CompatibleFrom:     18,
			RollbackSafe:       true,
			Previous:           &release.Previous{Version: "0.60.0", SchemaVersion: 18},
			EndsRollbackWindow: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		cls, reasons, err := classifyUpgradeStep("0.60.0", 18, m, true, "", "0.60.0-0", "0.60.0-0")
		if err != nil {
			t.Fatal(err)
		}
		if cls != OpClassIrreversible || len(reasons) == 0 || !strings.Contains(reasons[0], "rollback window") {
			t.Fatalf("got (%s, %v), want irreversible migration window", cls, reasons)
		}
	})

	t.Run("skips_releases_is_irreversible", func(t *testing.T) {
		m, err := release.NewManifest("0.62.0", release.Declaration{
			SchemaVersion:      18,
			CompatibleFrom:     18,
			RollbackSafe:       true,
			Previous:           &release.Previous{Version: "0.61.0", SchemaVersion: 18},
			EndsRollbackWindow: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		cls, reasons, err := classifyUpgradeStep("0.60.0", 18, m, false, "", "0.60.0-0", "0.60.0-0")
		if err != nil {
			t.Fatal(err)
		}
		if cls != OpClassIrreversible || len(reasons) == 0 || !strings.Contains(reasons[0], "skips releases") {
			t.Fatalf("got (%s, %v), want irreversible skips releases", cls, reasons)
		}
	})

	t.Run("raises_floor_above_from_is_irreversible", func(t *testing.T) {
		m, err := release.NewManifest("0.61.0", release.Declaration{
			SchemaVersion:      18,
			CompatibleFrom:     18,
			RollbackSafe:       true,
			Previous:           &release.Previous{Version: "0.60.0", SchemaVersion: 18},
			EndsRollbackWindow: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		cls, reasons, err := classifyUpgradeStep("0.60.0", 18, m, false, "0.61.0", "0.60.0-0", "0.60.0-0")
		if err != nil {
			t.Fatal(err)
		}
		if cls != OpClassIrreversible || len(reasons) == 0 || !strings.Contains(reasons[0], "security floor") {
			t.Fatalf("got (%s, %v), want irreversible floor raise", cls, reasons)
		}
	})
}

func TestL4AcceptOptionAAndStep8Recheck(t *testing.T) {
	t.Run("missing_and_wrong_version_refused_with_clear_instructions", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil {
			t.Fatal("expected refusal without VARLATCH_RELEASES_ACCEPT")
		}
		for _, want := range []string{"VARLATCH_RELEASES_ACCEPT=0.61.0", "a Coolify field or Compose variable, then restart"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("missing ACCEPT refusal %q missing %q", err.Error(), want)
			}
		}

		// Wrong version in VARLATCH_RELEASES_ACCEPT.
		setAcceptEnv(&fx.paths, "0.62.0")
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		m2 := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, _, err = m2.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "VARLATCH_RELEASES_ACCEPT=0.61.0") || !strings.Contains(err.Error(), "0.62.0") {
			t.Fatalf("wrong ACCEPT version refusal = %v", err)
		}
	})

	t.Run("matching_accept_commits_once_and_refuses_reuse_across_restart", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		fx.paths.Now = time.Now
		setAcceptEnv(&fx.paths, "0.61.0")
		hs.acceptEnv = "0.61.0"
		eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
			var st schemaStatusReport
			if rel.Version == "0.61.0" {
				st.Binary.SchemaVersion = 19
				st.Binary.CompatibleFrom = 19
			} else {
				st.Binary.SchemaVersion = 18
				st.Binary.CompatibleFrom = 18
			}
			st.Database = &struct {
				SchemaVersion    int64  `json:"schemaVersion"`
				CompatibleFrom   int64  `json:"compatibleFrom"`
				CreatedByRelease string `json:"createdByRelease"`
				UpdatedByRelease string `json:"updatedByRelease"`
			}{SchemaVersion: 18, CompatibleFrom: 18}
			st.Opens = true
			st.KeyRotationStatus = "idle"
			return st, nil
		}
		eng.upgradeFn = func(target *RecordedRelease, _ string) (int64, error) {
			return 19, nil
		}

		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})

		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		m.confirmPollInterval = 5 * time.Millisecond
		confirmDone := writeMatchingConfirmAsync(t, fx.paths.DataDir, hs, fx.paths.now())

		newChild, rec, err := m.RunClaimedRequest(context.Background(), curChild)
		<-confirmDone
		if err != nil {
			t.Fatalf("irreversible upgrade with matching ACCEPT + second approval failed: %v", err)
		}
		if rec.Current.Version != "0.61.0" || rec.Previous == nil || rec.Previous.Version != "0.60.0" {
			t.Fatalf("unexpected record after commit: current=%v prev=%v", rec.Current, rec.Previous)
		}
		used := findAcceptedUse(rec, "0.61.0")
		if used == nil {
			t.Fatalf("expected 0.61.0 recorded in rec.Accepted, got %+v", rec.Accepted)
		}
		if used.OperationID == "" || used.UsedAt == "" || used.SnapshotArchiveID == "" || !isHexSHA256(used.SnapshotSHA256) {
			t.Fatalf("AcceptedUse missing fields: %+v", used)
		}
		if rec.PreviousSnapshot == nil || rec.PreviousSnapshot.Class != OpClassIrreversible {
			t.Fatalf("expected PreviousSnapshot.Class=irreversible, got %+v", rec.PreviousSnapshot)
		}
		// Status text & JSON show ACCEPT set and used.
		rep := hs.current()
		if rep.Accept == nil || rep.Accept.Version != "0.61.0" || !rep.Accept.Valid || !rep.Accept.Used || rep.Accept.OperationID != used.OperationID {
			t.Fatalf("unexpected AcceptStatus: %+v", rep.Accept)
		}
		var statusBuf bytes.Buffer
		writeStatusText(&statusBuf, rep, "live")
		if !strings.Contains(statusBuf.String(), "VARLATCH_RELEASES_ACCEPT=0.61.0 (used by operation") {
			t.Fatalf("status text missing used ACCEPT line:\n%s", statusBuf.String())
		}

		// Simulate restart back on 0.60.0 (keeping rec.Accepted!) and a second
		// irreversible request to 0.61.0 with the same env var still set: MUST refuse!
		recOn60 := cloneRecord(rec)
		recOn60.Current = rec.Previous
		recOn60.Previous = nil
		if err := writeRecordDurably(fx.paths.RuntimeDir, recOn60, fx.paths.LauncherVersion, nil); err != nil {
			t.Fatal(err)
		}
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		mRestart := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, _, err = mRestart.RunClaimedRequest(context.Background(), newChild)
		if err == nil || !strings.Contains(err.Error(), "already used") {
			t.Fatalf("expected already-used refusal after restart, got: %v", err)
		}
	})

	t.Run("step8_recheck_detects_changed_archive_and_aborts_before_swap", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		fx.paths.Now = time.Now
		setAcceptEnv(&fx.paths, "0.61.0")
		hs.acceptEnv = "0.61.0"
		eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
			var st schemaStatusReport
			if rel.Version == "0.61.0" {
				st.Binary.SchemaVersion = 19
				st.Binary.CompatibleFrom = 19
			} else {
				st.Binary.SchemaVersion = 18
				st.Binary.CompatibleFrom = 18
			}
			st.Database = &struct {
				SchemaVersion    int64  `json:"schemaVersion"`
				CompatibleFrom   int64  `json:"compatibleFrom"`
				CreatedByRelease string `json:"createdByRelease"`
				UpdatedByRelease string `json:"updatedByRelease"`
			}{SchemaVersion: 18, CompatibleFrom: 18}
			st.Opens = true
			st.KeyRotationStatus = "idle"
			return st, nil
		}
		eng.upgradeFn = func(*RecordedRelease, string) (int64, error) { return 19, nil }
		eng.verifySnapErr = errors.New("kept snapshot SHA-256 changed before swap")

		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		m.confirmPollInterval = 5 * time.Millisecond
		confirmDone := writeMatchingConfirmAsync(t, fx.paths.DataDir, hs, fx.paths.now())

		childAfter, recAfter, err := m.RunClaimedRequest(context.Background(), curChild)
		<-confirmDone
		if err == nil || !strings.Contains(err.Error(), "step-8 irreversible re-check failed") {
			t.Fatalf("expected step-8 recheck failure, got: %v", err)
		}
		if childAfter == nil || recAfter.Current.Version != "0.60.0" {
			t.Fatalf("expected 0.60.0 serving after step-8 abort, got current=%v", recAfter.Current)
		}
		// Swap must NEVER have run!
		if slices.Contains(eng.opNames(), "swap") {
			t.Fatalf("swap ran despite step-8 recheck failure! dataOps=%v", eng.opNames())
		}
		// ACCEPT must remain recorded as used!
		if findAcceptedUse(recAfter, "0.61.0") == nil {
			t.Fatalf("ACCEPT was not kept in record.Accepted after step-8 abort: %+v", recAfter.Accepted)
		}
	})

	t.Run("child_env_strips_accept_and_adopt", func(t *testing.T) {
		got := childEnvWithFD([]string{
			"PATH=/usr/bin",
			envReleasesAccept + "=0.61.0",
			envReleasesAdopt + "=seed",
			launcherchan.EnvFD + "=99",
		}, "5")
		for _, kv := range got {
			if strings.HasPrefix(kv, envReleasesAccept+"=") || strings.HasPrefix(kv, envReleasesAdopt+"=") {
				t.Fatalf("child env leaked operator env var: %q", kv)
			}
		}
		if !slices.Contains(got, launcherchan.EnvFD+"=5") {
			t.Fatalf("child env missing launcher fd: %v", got)
		}
	})
}

func TestL4SecondApprovalWait(t *testing.T) {
	setupIrrev := func(t *testing.T) (seedFixture, *dataDirHandle, *fakeEngine, *fakeSnapshotter, *fakeStarter, *fakeChild, *healthServer, *opMachine) {
		t.Helper()
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		fx.paths.Now = time.Now
		setAcceptEnv(&fx.paths, "0.61.0")
		hs.acceptEnv = "0.61.0"
		fx.paths.Deadlines.AwaitingApproval = 80 * time.Millisecond
		eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
			var st schemaStatusReport
			if rel.Version == "0.61.0" {
				st.Binary.SchemaVersion = 19
				st.Binary.CompatibleFrom = 19
			} else {
				st.Binary.SchemaVersion = 18
				st.Binary.CompatibleFrom = 18
			}
			st.Database = &struct {
				SchemaVersion    int64  `json:"schemaVersion"`
				CompatibleFrom   int64  `json:"compatibleFrom"`
				CreatedByRelease string `json:"createdByRelease"`
				UpdatedByRelease string `json:"updatedByRelease"`
			}{SchemaVersion: 18, CompatibleFrom: 18}
			st.Opens = true
			st.KeyRotationStatus = "idle"
			return st, nil
		}
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		m.confirmPollInterval = 5 * time.Millisecond
		return fx, dh, eng, snap, starter, curChild, hs, m
	}

	t.Run("missing_second_approval_times_out_before_stopping_no_downtime", func(t *testing.T) {
		_, _, _, _, _, curChild, _, m := setupIrrev(t)
		childAfter, recAfter, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "timed out waiting for second approval") {
			t.Fatalf("expected timeout refusal, got: %v", err)
		}
		if childAfter != curChild {
			t.Fatal("expected original child handle untouched (zero downtime)")
		}
		if curChild.stopped {
			t.Fatal("child was stopped despite missing second approval!")
		}
		if recAfter.Operation != nil || recAfter.LastOperation == nil || recAfter.LastOperation.Outcome != "refused" {
			t.Fatalf("unexpected record after timeout: op=%+v last=%+v", recAfter.Operation, recAfter.LastOperation)
		}
		// ACCEPT remains consumed even after timeout so it is never reused.
		if findAcceptedUse(recAfter, "0.61.0") == nil {
			t.Fatalf("expected ACCEPT to remain recorded as used after timeout")
		}
	})

	t.Run("expired_or_wrong_operation_confirm_is_ignored_and_aborts_cleanly", func(t *testing.T) {
		fx, _, _, _, _, curChild, hs, m := setupIrrev(t)
		go func() {
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				rep := hs.current()
				if rep.Operation != nil && rep.Operation.Phase == string(PhaseAwaitingApproval) {
					// 1. Write confirm.json bound to a DIFFERENT operation id.
					wrongOp := upgraderequest.NewConfirmMarker(
						rep.Operation.RequestID,
						"other-op-id",
						rep.Operation.From,
						rep.Operation.To,
						rep.Operation.FromDigest,
						rep.Operation.ToDigest,
						l3aTestIdentity,
						fx.paths.now(),
					)
					_ = upgraderequest.WriteConfirmMarker(fx.paths.DataDir, wrongOp)
					time.Sleep(20 * time.Millisecond)
					// 2. Write an EXPIRED confirm.json for the right operation id.
					expired := upgraderequest.NewConfirmMarker(
						rep.Operation.RequestID,
						rep.Operation.ID,
						rep.Operation.From,
						rep.Operation.To,
						rep.Operation.FromDigest,
						rep.Operation.ToDigest,
						l3aTestIdentity,
						fx.paths.now().Add(-20*time.Minute),
					)
					_ = upgraderequest.WriteConfirmMarker(fx.paths.DataDir, expired)
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		_, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "timed out waiting for second approval") {
			t.Fatalf("expected timeout when confirm.json has wrong opId/expired, got: %v", err)
		}
		if curChild.stopped {
			t.Fatal("child was stopped despite invalid confirm.json")
		}
	})
}

func TestL4CrashRecoveryAtNewDurableSteps(t *testing.T) {
	crashPoints := []struct {
		name              string
		point             string
		needConfirm       bool
		wantOutcomeOnBoot string
	}{
		{name: "crash_after_accept_recorded", point: "accept-recorded", needConfirm: false, wantOutcomeOnBoot: "interrupted"},
		{name: "crash_while_awaiting_second_approval", point: "awaiting-approval", needConfirm: false, wantOutcomeOnBoot: "interrupted"},
		{name: "crash_after_step8_recheck", point: "step8-recheck", needConfirm: true, wantOutcomeOnBoot: "undone"},
	}

	for _, tc := range crashPoints {
		t.Run(tc.name, func(t *testing.T) {
			fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
			setAcceptEnv(&fx.paths, "0.61.0")
			hs.acceptEnv = "0.61.0"
			eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
				var st schemaStatusReport
				if rel.Version == "0.61.0" {
					st.Binary.SchemaVersion = 19
					st.Binary.CompatibleFrom = 19
				} else {
					st.Binary.SchemaVersion = 18
					st.Binary.CompatibleFrom = 18
				}
				st.Database = &struct {
					SchemaVersion    int64  `json:"schemaVersion"`
					CompatibleFrom   int64  `json:"compatibleFrom"`
					CreatedByRelease string `json:"createdByRelease"`
					UpdatedByRelease string `json:"updatedByRelease"`
				}{SchemaVersion: 18, CompatibleFrom: 18}
				st.Opens = true
				st.KeyRotationStatus = "idle"
				return st, nil
			}
			eng.upgradeFn = func(*RecordedRelease, string) (int64, error) { return 19, nil }

			var once sync.Once
			fx.paths.CrashHook = func(pt string) bool {
				if pt == tc.point {
					hit := false
					once.Do(func() { hit = true })
					return hit
				}
				return false
			}

			stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
				version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
			})
			m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
			m.confirmPollInterval = 5 * time.Millisecond
			var confirmDone <-chan struct{}
			if tc.needConfirm {
				confirmDone = writeMatchingConfirmAsync(t, fx.paths.DataDir, hs, fx.paths.now())
			}

			_, _, err := m.RunClaimedRequest(context.Background(), curChild)
			if confirmDone != nil {
				<-confirmDone
			}
			if !errors.Is(err, errSimulatedCrash) {
				t.Fatalf("expected errSimulatedCrash at %s, got: %v", tc.point, err)
			}

			// Restart: RecoverAtStart recovers cleanly to serving 0.60.0.
			fx.paths.CrashHook = nil
			m2 := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
			recoveredChild, recAfter, rerr := m2.RecoverAtStart(context.Background())
			if rerr != nil {
				t.Fatalf("RecoverAtStart after crash at %s failed: %v", tc.point, rerr)
			}
			if recAfter.Operation != nil {
				t.Fatalf("expected active operation cleared after recovery, got %+v", recAfter.Operation)
			}
			if recAfter.Current.Version != "0.60.0" {
				t.Fatalf("expected current=0.60.0 after recovery, got %s", recAfter.Current.Version)
			}
			if recAfter.LastOperation == nil || recAfter.LastOperation.Outcome != tc.wantOutcomeOnBoot {
				t.Fatalf("lastOperation=%+v, want outcome=%s", recAfter.LastOperation, tc.wantOutcomeOnBoot)
			}
			if tc.wantOutcomeOnBoot == "undone" && recoveredChild == nil {
				t.Fatal("expected recovered serving child after post-stop undo")
			}

			// Critical: ACCEPT must STILL be recorded as used after crash+restart,
			// so a second request for 0.61.0 is refused!
			if findAcceptedUse(recAfter, "0.61.0") == nil {
				t.Fatalf("ACCEPT lost after crash at %s + recovery: %+v", tc.point, recAfter.Accepted)
			}
			stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
				version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
			})
			_, _, retryErr := m2.RunClaimedRequest(context.Background(), curChild)
			if retryErr == nil || (!strings.Contains(retryErr.Error(), "already used") && !strings.Contains(retryErr.Error(), "undone")) {
				t.Fatalf("expected refusal after crash+recovery (already used or undone), got: %v", retryErr)
			}
		})
	}
}

func TestL4RollbackRefusalNamesSnapshotAndWarnings(t *testing.T) {
	t.Run("rollback_after_irreversible_upgrade_refuses_and_names_snapshot", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		fx.paths.Now = time.Now
		setAcceptEnv(&fx.paths, "0.61.0")
		hs.acceptEnv = "0.61.0"
		eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
			var st schemaStatusReport
			if rel.Version == "0.61.0" {
				st.Binary.SchemaVersion = 19
				st.Binary.CompatibleFrom = 19
			} else {
				st.Binary.SchemaVersion = 18
				st.Binary.CompatibleFrom = 18
			}
			st.Database = &struct {
				SchemaVersion    int64  `json:"schemaVersion"`
				CompatibleFrom   int64  `json:"compatibleFrom"`
				CreatedByRelease string `json:"createdByRelease"`
				UpdatedByRelease string `json:"updatedByRelease"`
			}{SchemaVersion: 18, CompatibleFrom: 18}
			st.Opens = true
			st.KeyRotationStatus = "idle"
			return st, nil
		}
		eng.upgradeFn = func(*RecordedRelease, string) (int64, error) { return 19, nil }

		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		m.confirmPollInterval = 5 * time.Millisecond
		confirmDone := writeMatchingConfirmAsync(t, fx.paths.DataDir, hs, fx.paths.now())
		newChild, rec, err := m.RunClaimedRequest(context.Background(), curChild)
		<-confirmDone
		if err != nil {
			t.Fatalf("irreversible upgrade failed: %v", err)
		}

		// Now file a rollback request: MUST refuse and name snapshot archive id,
		// SHA-256, snapshots/ path, and launcher restore <opID>!
		rbReq := upgraderequest.NewContainerRollbackRequest(nextL3aReqID(), "", l3aTestIdentity, fx.paths.now())
		_ = os.Remove(filepath.Join(fx.paths.DataDir, upgraderequest.Dir, upgraderequest.RequestFile))
		if err := upgraderequest.WriteContainerRequest(fx.paths.DataDir, rbReq); err != nil {
			t.Fatal(err)
		}
		_, recAfter, err := m.RunClaimedRequest(context.Background(), newChild)
		if err == nil {
			t.Fatal("expected rollback refusal after irreversible upgrade")
		}
		for _, want := range []string{
			rec.PreviousSnapshot.ArchiveID,
			rec.PreviousSnapshot.SHA256,
			"snapshots/" + rec.PreviousSnapshot.OperationID + "/snapshot.vltbak",
			"launcher restore " + rec.PreviousSnapshot.OperationID,
			containerRestoreDocsURL,
		} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("rollback refusal %q missing %q", err.Error(), want)
			}
		}
		if recAfter.LastOperation == nil || recAfter.LastOperation.Outcome != "refused" ||
			recAfter.LastOperation.SnapshotArchiveID != rec.PreviousSnapshot.ArchiveID ||
			recAfter.LastOperation.SnapshotSHA256 != rec.PreviousSnapshot.SHA256 ||
			recAfter.LastOperation.SnapshotPath != "snapshots/"+rec.PreviousSnapshot.OperationID+"/snapshot.vltbak" {
			t.Fatalf("LastOperation missing snapshot metadata: %+v", recAfter.LastOperation)
		}
	})

	t.Run("root_kek_warning_past_schema_10_and_limited_oidc_refusal", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		// Upgrade 0.60.0 -> 0.61.0 (bounded) first.
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		newChild, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if err != nil {
			t.Fatalf("bounded upgrade failed: %v", err)
		}

		// Simulate rotated Root KEK (version 2) rolling back to a pre-schema-10 release.
		eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
			var st schemaStatusReport
			st.Binary.SchemaVersion = 9
			st.Binary.CompatibleFrom = 9
			st.Database = &struct {
				SchemaVersion    int64  `json:"schemaVersion"`
				CompatibleFrom   int64  `json:"compatibleFrom"`
				CreatedByRelease string `json:"createdByRelease"`
				UpdatedByRelease string `json:"updatedByRelease"`
			}{SchemaVersion: 9, CompatibleFrom: 9}
			st.Opens = true
			st.KeyRotationStatus = "idle"
			return st, nil
		}
		eng.identityFn = func(*RecordedRelease, string) (schemaIdentityReport, error) {
			return schemaIdentityReport{
				Installation:      "ins_test",
				History:           10,
				Release:           "0.61.0",
				RootKEKVersion:    2,
				KeyRotationStatus: "idle",
			}, nil
		}

		rbReq := upgraderequest.NewContainerRollbackRequest(nextL3aReqID(), "", l3aTestIdentity, fx.paths.now())
		_ = os.Remove(filepath.Join(fx.paths.DataDir, upgraderequest.Dir, upgraderequest.RequestFile))
		if err := upgraderequest.WriteContainerRequest(fx.paths.DataDir, rbReq); err != nil {
			t.Fatal(err)
		}
		_, recAfter, err := m.RunClaimedRequest(context.Background(), newChild)
		if err != nil {
			t.Fatalf("fast-path rollback with rotated KEK warning failed: %v", err)
		}
		if recAfter.LastOperation == nil || !strings.Contains(recAfter.LastOperation.Warning, "rotated its Root KEK") {
			t.Fatalf("expected Root KEK warning in LastOperation.Warning, got %+v", recAfter.LastOperation)
		}

		// Verify limited-OIDC-binding refusal for target < 0.51.0.
		nBindings := int64(2)
		err = m.checkIdentityGates(schemaIdentityReport{
			KeyRotationStatus:   "idle",
			LimitedOIDCBindings: &nBindings,
		}, "0.50.0", "0.51.0")
		if err == nil || !strings.Contains(err.Error(), "limited OIDC binding") {
			t.Fatalf("expected limited OIDC binding refusal for < 0.51.0, got: %v", err)
		}
	})

	t.Run("real_verify_kept_snapshot_detects_tamper_and_symlink", func(t *testing.T) {
		rt := t.TempDir()
		snapDir := filepath.Join(rt, "snapshots", "op-123")
		if err := os.MkdirAll(snapDir, 0o700); err != nil {
			t.Fatal(err)
		}
		snapPath := filepath.Join(snapDir, "snapshot.vltbak")
		origBytes := []byte("verified-offline-archive-bytes")
		if err := os.WriteFile(snapPath, origBytes, 0o400); err != nil {
			t.Fatal(err)
		}
		wantSHA := sha256Hex(origBytes)
		eng := &realOpEngine{paths: Paths{RuntimeDir: rt}}
		if err := eng.VerifyKeptSnapshot("op-123", "arc_1", wantSHA); err != nil {
			t.Fatalf("matching kept snapshot failed: %v", err)
		}
		// Change archive bytes -> must fail!
		if err := os.Chmod(snapPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(snapPath, []byte("tampered-archive-bytes"), 0o400); err != nil {
			t.Fatal(err)
		}
		if err := eng.VerifyKeptSnapshot("op-123", "arc_1", wantSHA); err == nil || !strings.Contains(err.Error(), "SHA-256 changed") {
			t.Fatalf("expected SHA-256 mismatch error, got: %v", err)
		}
		// Symlink -> must fail!
		decoy := filepath.Join(rt, "decoy.vltbak")
		if err := os.WriteFile(decoy, origBytes, 0o400); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(snapPath)
		if err := os.Symlink(decoy, snapPath); err != nil {
			t.Fatal(err)
		}
		if err := eng.VerifyKeptSnapshot("op-123", "arc_1", wantSHA); err == nil {
			t.Fatal("expected symlink snapshot to be refused")
		}
	})
}

func TestL4ClearAccept(t *testing.T) {
	setupIrrev := func(t *testing.T, timeout time.Duration) (seedFixture, *dataDirHandle, *fakeEngine, *fakeSnapshotter, *fakeStarter, *fakeChild, *healthServer, *opMachine) {
		t.Helper()
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		fx.paths.Now = time.Now
		setAcceptEnv(&fx.paths, "0.61.0")
		hs.acceptEnv = "0.61.0"
		fx.paths.Deadlines.AwaitingApproval = timeout
		eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
			var st schemaStatusReport
			if rel.Version == "0.61.0" {
				st.Binary.SchemaVersion = 19
				st.Binary.CompatibleFrom = 19
			} else {
				st.Binary.SchemaVersion = 18
				st.Binary.CompatibleFrom = 18
			}
			st.Database = &struct {
				SchemaVersion    int64  `json:"schemaVersion"`
				CompatibleFrom   int64  `json:"compatibleFrom"`
				CreatedByRelease string `json:"createdByRelease"`
				UpdatedByRelease string `json:"updatedByRelease"`
			}{SchemaVersion: 18, CompatibleFrom: 18}
			st.Opens = true
			st.KeyRotationStatus = "idle"
			return st, nil
		}
		eng.upgradeFn = func(*RecordedRelease, string) (int64, error) { return 19, nil }
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		m.confirmPollInterval = 5 * time.Millisecond
		return fx, dh, eng, snap, starter, curChild, hs, m
	}

	t.Run("clear_after_pre_stop_abort_then_retry_commits", func(t *testing.T) {
		fx, _, _, _, _, curChild, hs, m := setupIrrev(t, 80*time.Millisecond)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		// Attempt 1: times out waiting for second approval before stopping.
		_, recAfter, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "timed out waiting for second approval") {
			t.Fatalf("expected timeout refusal, got: %v", err)
		}
		used := findAcceptedUse(recAfter, "0.61.0")
		if used == nil || used.Outcome != AcceptedOutcomeAbortedPreStop {
			t.Fatalf("accepted use after pre-stop abort = %+v, want outcome=%s", used, AcceptedOutcomeAbortedPreStop)
		}

		// Retrying before clear-accept MUST be refused and explain clear-accept.
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		_, _, retryErr := m.RunClaimedRequest(context.Background(), curChild)
		if retryErr == nil {
			t.Fatal("expected retry before clear-accept to be refused")
		}
		for _, want := range []string{"stays spent", "removing the variable does not retry", "launcher clear-accept 0.61.0"} {
			if !strings.Contains(retryErr.Error(), want) {
				t.Fatalf("refusal %q missing %q", retryErr.Error(), want)
			}
		}

		// Clear the pre-stop aborted entry via `launcher clear-accept 0.61.0`.
		var stdout, stderr bytes.Buffer
		if code := runLauncher(fx.paths, []string{"clear-accept", "0.61.0"}, &stdout, &stderr); code != exitOK {
			t.Fatalf("clear-accept exited %d: stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "cleared 0.61.0 from accepted") {
			t.Fatalf("unexpected clear-accept stdout: %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), `"event":"launcher.clear_accept"`) {
			t.Fatalf("expected structured audit log on stderr, got: %q", stderr.String())
		}
		if rep := hs.current(); rep.Accept == nil || rep.Accept.Used {
			t.Fatalf("expected health report Accept.Used=false immediately after clear-accept, got: %+v", rep.Accept)
		}

		// Attempt 2: same version is accepted again and commits when approved.
		fx.paths.Deadlines.AwaitingApproval = 5 * time.Second
		m.paths = fx.paths
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		confirmDone := writeMatchingConfirmAsync(t, fx.paths.DataDir, hs, fx.paths.now())
		_, recCommitted, err := m.RunClaimedRequest(context.Background(), curChild)
		<-confirmDone
		if err != nil {
			t.Fatalf("retry after clear-accept failed: %v", err)
		}
		if recCommitted.Current.Version != "0.61.0" {
			t.Fatalf("current = %s, want 0.61.0", recCommitted.Current.Version)
		}
		usedAfterCommit := findAcceptedUse(recCommitted, "0.61.0")
		if usedAfterCommit == nil || usedAfterCommit.Outcome != AcceptedOutcomeReachedStopping {
			t.Fatalf("accepted use after commit = %+v, want outcome=%s", usedAfterCommit, AcceptedOutcomeReachedStopping)
		}
	})

	t.Run("clear_refused_after_commit", func(t *testing.T) {
		fx, _, _, _, _, curChild, hs, m := setupIrrev(t, 5*time.Second)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		confirmDone := writeMatchingConfirmAsync(t, fx.paths.DataDir, hs, fx.paths.now())
		_, recCommitted, err := m.RunClaimedRequest(context.Background(), curChild)
		<-confirmDone
		if err != nil {
			t.Fatalf("commit failed: %v", err)
		}
		if recCommitted.Current.Version != "0.61.0" {
			t.Fatalf("current = %s, want 0.61.0", recCommitted.Current.Version)
		}

		var stdout, stderr bytes.Buffer
		if code := runLauncher(fx.paths, []string{"clear-accept", "0.61.0"}, &stdout, &stderr); code != exitFail {
			t.Fatalf("expected clear-accept after commit to fail (exitFail), got %d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stderr.String(), "cannot clear 0.61.0") || !strings.Contains(stderr.String(), string(AcceptedOutcomeReachedStopping)) {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
		diskRec, rerr := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		if rerr != nil || findAcceptedUse(diskRec, "0.61.0") == nil {
			t.Fatalf("expected 0.61.0 to remain in accepted after refused clear-accept: rec=%+v err=%v", diskRec, rerr)
		}
	})

	t.Run("clear_refused_after_post_stop_undo_and_legacy_empty_outcome", func(t *testing.T) {
		fx, _, eng, _, _, curChild, hs, m := setupIrrev(t, 5*time.Second)
		eng.upgradeFn = func(*RecordedRelease, string) (int64, error) {
			return 0, errors.New("simulated schema failure after stopping")
		}
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		confirmDone := writeMatchingConfirmAsync(t, fx.paths.DataDir, hs, fx.paths.now())
		_, recUndone, err := m.RunClaimedRequest(context.Background(), curChild)
		<-confirmDone
		if err == nil {
			t.Fatal("expected schema failure undo error")
		}
		used := findAcceptedUse(recUndone, "0.61.0")
		if used == nil || used.Outcome != AcceptedOutcomeReachedStopping {
			t.Fatalf("accepted use after post-stop undo = %+v, want outcome=%s", used, AcceptedOutcomeReachedStopping)
		}

		var stdout, stderr bytes.Buffer
		if code := runLauncher(fx.paths, []string{"clear-accept", "0.61.0"}, &stdout, &stderr); code != exitFail {
			t.Fatalf("expected clear-accept after post-stop undo to fail, got %d stderr=%q", code, stderr.String())
		}

		// Legacy record without Outcome ("") must also fail closed.
		recUndone.Accepted[0].Outcome = ""
		if err := writeRecordDurably(fx.paths.RuntimeDir, recUndone, fx.paths.LauncherVersion, nil); err != nil {
			t.Fatal(err)
		}
		stdout.Reset()
		stderr.Reset()
		if code := runLauncher(fx.paths, []string{"clear-accept", "0.61.0"}, &stdout, &stderr); code != exitFail {
			t.Fatalf("expected clear-accept on legacy empty outcome to fail closed, got %d stderr=%q", code, stderr.String())
		}
	})

	t.Run("clear_refused_during_operation", func(t *testing.T) {
		fx, _, _, _, _, _, _, _ := setupIrrev(t, 5*time.Second)
		rec, rerr := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		if rerr != nil || rec == nil {
			t.Fatalf("readRecord: %v", rerr)
		}
		recordAcceptedUse(rec, AcceptedUse{
			Version:     "0.61.0",
			OperationID: "op-in-flight",
			UsedAt:      fx.paths.now().UTC().Format(time.RFC3339),
			Outcome:     AcceptedOutcomeAbortedPreStop,
		})
		rec.Operation = &Operation{
			ID:             "op-in-flight",
			Kind:           OpKindUpgrade,
			RequestID:      "req-1",
			From:           rec.Current.Version,
			To:             "0.61.0",
			Class:          OpClassIrreversible,
			Phase:          PhaseAwaitingApproval,
			StartedAt:      fx.paths.now().UTC().Format(time.RFC3339),
			PhaseStartedAt: fx.paths.now().UTC().Format(time.RFC3339),
		}
		if err := writeRecordDurably(fx.paths.RuntimeDir, rec, fx.paths.LauncherVersion, nil); err != nil {
			t.Fatal(err)
		}

		// 1. Refused when rec.Operation != nil.
		var stdout, stderr bytes.Buffer
		if code := runLauncher(fx.paths, []string{"clear-accept", "0.61.0"}, &stdout, &stderr); code != exitFail {
			t.Fatalf("expected clear-accept while op active to fail, got %d stderr=%q", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "is in progress") {
			t.Fatalf("expected 'is in progress' error, got: %q", stderr.String())
		}

		// 2. Clear rec.Operation but hold operation.lock -> still refused.
		rec.Operation = nil
		if err := writeRecordDurably(fx.paths.RuntimeDir, rec, fx.paths.LauncherVersion, nil); err != nil {
			t.Fatal(err)
		}
		lock, err := acquireExclusiveOpLock(fx.paths.RuntimeDir)
		if err != nil {
			t.Fatalf("acquireExclusiveOpLock: %v", err)
		}
		stdout.Reset()
		stderr.Reset()
		code := runLauncher(fx.paths, []string{"clear-accept", "0.61.0"}, &stdout, &stderr)
		_ = lock.Close()
		if code != exitFail {
			t.Fatalf("expected clear-accept while operation.lock held to fail, got %d stderr=%q", code, stderr.String())
		}
		diskRec, rerr := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		if rerr != nil || findAcceptedUse(diskRec, "0.61.0") == nil {
			t.Fatalf("expected accepted row preserved while lock held")
		}

		// 3. After lock release, clear-accept succeeds.
		stdout.Reset()
		stderr.Reset()
		if code := runLauncher(fx.paths, []string{"clear-accept", "0.61.0"}, &stdout, &stderr); code != exitOK {
			t.Fatalf("expected clear-accept after lock release to succeed, got %d stderr=%q", code, stderr.String())
		}
	})

	t.Run("crash_after_accept_outcome_recorded", func(t *testing.T) {
		fx, dh, eng, snap, starter, curChild, hs, m := setupIrrev(t, 80*time.Millisecond)
		var once sync.Once
		fx.paths.CrashHook = func(pt string) bool {
			if pt == "accept-outcome-recorded" {
				hit := false
				once.Do(func() { hit = true })
				return hit
			}
			return false
		}
		m.paths = fx.paths

		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		_, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected errSimulatedCrash at accept-outcome-recorded, got: %v", err)
		}

		// Restart: RecoverAtStart recovers cleanly to 0.60.0 with Outcome=aborted-pre-stop intact.
		fx.paths.CrashHook = nil
		fx.paths.Deadlines.AwaitingApproval = 5 * time.Second
		m2 := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		m2.confirmPollInterval = 5 * time.Millisecond
		_, recAfter, rerr := m2.RecoverAtStart(context.Background())
		if rerr != nil {
			t.Fatalf("RecoverAtStart failed: %v", rerr)
		}
		if recAfter.Operation != nil || recAfter.Current.Version != "0.60.0" {
			t.Fatalf("unexpected record after crash recovery: op=%+v cur=%s", recAfter.Operation, recAfter.Current.Version)
		}
		used := findAcceptedUse(recAfter, "0.61.0")
		if used == nil || used.Outcome != AcceptedOutcomeAbortedPreStop {
			t.Fatalf("accepted use after crash recovery = %+v, want outcome=%s", used, AcceptedOutcomeAbortedPreStop)
		}

		// Retry before clear-accept is still refused.
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		if _, _, retryErr := m2.RunClaimedRequest(context.Background(), curChild); retryErr == nil || !strings.Contains(retryErr.Error(), "launcher clear-accept 0.61.0") {
			t.Fatalf("expected refusal naming clear-accept after crash recovery, got: %v", retryErr)
		}

		// Clear-accept re-arms 0.61.0, and retry commits.
		var stdout, stderr bytes.Buffer
		if code := runLauncher(fx.paths, []string{"clear-accept", "0.61.0"}, &stdout, &stderr); code != exitOK {
			t.Fatalf("clear-accept failed: code=%d stderr=%q", code, stderr.String())
		}
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		confirmDone := writeMatchingConfirmAsync(t, fx.paths.DataDir, hs, fx.paths.now())
		_, recCommitted, err := m2.RunClaimedRequest(context.Background(), curChild)
		<-confirmDone
		if err != nil {
			t.Fatalf("retry after crash + clear-accept failed: %v", err)
		}
		if recCommitted.Current.Version != "0.61.0" {
			t.Fatalf("current = %s, want 0.61.0", recCommitted.Current.Version)
		}
	})
}
